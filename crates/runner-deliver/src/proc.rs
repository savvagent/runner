//! Running git and gh as the runner: argv only (never a shell), an environment the caller builds
//! from nothing, input on stdin, capped output and a timeout that kills the whole process group.

use std::io::{Read as _, Write as _};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The most of each output stream kept.
pub(crate) const MAX_OUTPUT: u64 = 8 << 20;
/// How long the output streams may take to finish once the program has exited.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// How a program ended.
#[derive(Debug)]
pub(crate) struct Output {
    /// The exit code; `None` when a signal ended it.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl Output {
    pub(crate) fn success(&self) -> bool {
        self.code == Some(0)
    }
}

/// Why a program could not be run to its end.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ProcError {
    #[error("cannot start {program}: {source}")]
    Spawn {
        program: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{program} did not finish within {} s", timeout.as_secs())]
    TimedOut { program: String, timeout: Duration },
    #[error("{program}: {source}")]
    Io {
        program: String,
        #[source]
        source: std::io::Error,
    },
}

/// Runs `cmd` (its environment already cleared and rebuilt by the caller) in its own process
/// group, writes `stdin` to it and closes it, and waits at most `timeout`. On a timeout the whole
/// group is killed.
pub(crate) fn run(
    mut cmd: Command,
    stdin: Option<&[u8]>,
    timeout: Duration,
) -> Result<Output, ProcError> {
    let program = cmd.get_program().to_string_lossy().into_owned();
    cmd.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .process_group(0);
    // ETXTBSY: another thread of this process was writing the executable when a fork inherited
    // the descriptor; it goes away once that child execs, so try again shortly.
    let mut tries = 0;
    let mut child = loop {
        match cmd.spawn() {
            Ok(child) => break child,
            Err(err)
                if err.raw_os_error() == Some(rustix::io::Errno::TXTBSY.raw_os_error())
                    && tries < 20 =>
            {
                tries += 1;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(source) => {
                return Err(ProcError::Spawn {
                    program: program.clone(),
                    source,
                });
            }
        }
    };
    // The writer is never joined: a grandchild holding the pipe open must not hang the runner.
    // It ends when the pipe's last reader goes, which the group kill below ensures.
    if let Some(bytes) = stdin {
        let mut pipe = child.stdin.take();
        let bytes = bytes.to_vec();
        std::thread::spawn(move || {
            if let Some(pipe) = pipe.as_mut() {
                // A program that exits without reading its input closes the pipe: not an error
                // of ours, its exit status says what happened.
                let _ = pipe.write_all(&bytes);
            }
        });
    }
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());
    let waited = wait_unreaped(&child, Instant::now() + timeout);
    // Whatever the program left running in its group (a credential helper, an ssh master)
    // goes with it, so it can't hold the output pipes open; only then is the program reaped.
    kill_group(&child);
    let status = child.wait();
    match waited {
        Ok(()) => {}
        Err(None) => return Err(ProcError::TimedOut { program, timeout }),
        Err(Some(source)) => return Err(ProcError::Io { program, source }),
    }
    let status = status.map_err(|source| ProcError::Io {
        program: program.clone(),
        source,
    })?;
    let collect =
        |rx: mpsc::Receiver<std::io::Result<Vec<u8>>>| match rx.recv_timeout(DRAIN_TIMEOUT) {
            Ok(result) => result.map_err(|source| ProcError::Io {
                program: program.clone(),
                source,
            }),
            Err(_) => Err(ProcError::Io {
                program: program.clone(),
                source: std::io::Error::other("its output did not end after it exited"),
            }),
        };
    let stdout = collect(out)?;
    let stderr = collect(err)?;
    Ok(Output {
        code: status.code(),
        stdout,
        stderr,
    })
}

/// Waits for the program to exit without reaping it (`WNOWAIT`), so its process group id stays
/// its own until the caller has killed the group. `Err(None)` at the deadline.
fn wait_unreaped(child: &Child, deadline: Instant) -> Result<(), Option<std::io::Error>> {
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
    let pid = Pid::from_child(child);
    loop {
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        match waitid(WaitId::Pid(pid), options) {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if Instant::now() >= deadline => return Err(None),
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(rustix::io::Errno::INTR) => {}
            Err(err) => return Err(Some(err.into())),
        }
    }
}

/// Reads a stream to the end on its own thread, keeping at most [`MAX_OUTPUT`] bytes and
/// discarding the rest, so the program never blocks on a full pipe.
fn drain(
    stream: Option<impl std::io::Read + Send + 'static>,
) -> mpsc::Receiver<std::io::Result<Vec<u8>>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let result = match stream {
            Some(s) => {
                let mut limited = s.take(MAX_OUTPUT);
                limited.read_to_end(&mut buf).and_then(|_| {
                    std::io::copy(&mut limited.into_inner(), &mut std::io::sink()).map(drop)
                })
            }
            None => Ok(()),
        };
        let _ = tx.send(result.map(|()| buf));
    });
    rx
}

/// SIGKILL to the process group the child leads (started with `process_group(0)`); only called
/// while the child is unreaped, so the group id still names its group.
fn kill_group(child: &Child) {
    let pid = rustix::process::Pid::from_child(child);
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
}

/// Program output for a person: lossy UTF-8, control characters other than newline and tab
/// replaced, at most `max` characters from the end (where errors are).
pub(crate) fn printable_tail(bytes: &[u8], max: usize) -> String {
    let text: Vec<char> = String::from_utf8_lossy(bytes)
        .chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let start = text.len().saturating_sub(max);
    text[start..].iter().collect::<String>().trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_reaches_the_program_and_output_comes_back() {
        let mut cmd = Command::new("cat");
        cmd.env_clear();
        let out = run(cmd, Some(b"hello"), Duration::from_secs(10)).expect("runs");
        assert!(out.success());
        assert_eq!(out.stdout, b"hello");
    }

    #[test]
    fn a_program_past_its_timeout_is_killed() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30");
        let started = Instant::now();
        let err = run(cmd, None, Duration::from_millis(200)).expect_err("times out");
        assert!(matches!(err, ProcError::TimedOut { .. }), "{err}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_grandchild_holding_the_pipes_is_killed_with_the_program() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30 & echo started"]);
        let started = Instant::now();
        let out = run(cmd, Some(&[b'x'; 200_000]), Duration::from_secs(20)).expect("runs");
        assert!(out.success());
        assert_eq!(out.stdout, b"started\n");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_grandchild_past_the_timeout_is_killed_too() {
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 30 & wait"]);
        let started = Instant::now();
        let err = run(cmd, None, Duration::from_millis(300)).expect_err("times out");
        assert!(matches!(err, ProcError::TimedOut { .. }), "{err}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn printable_tail_keeps_the_end_without_control_characters() {
        assert_eq!(printable_tail(b"abc\x1b[31mdef\n", 5), "mdef");
        assert_eq!(printable_tail(b"a\x07b", 10), "a b");
    }
}
