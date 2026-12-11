//! Test helpers shared by the workspace's tests (RUN-37). A dev-dependency only: nothing the
//! runner ships depends on this crate.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

/// Writes `text` to `path` as an executable script (mode 0755), from a child process, so the
/// test process never holds a write descriptor to it.
///
/// A test that writes a script with `fs::write` and then runs it (directly, or as a git hook)
/// races every other test thread of the process: one that forks while the descriptor is open
/// gives its child a copy, and until that child execs, an exec of the script fails with ETXTBSY.
///
/// # Panics
///
/// When `/bin/sh` cannot be run or fails to write the file.
pub fn write_script(path: &Path, text: &str) {
    let mut child = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("sh runs");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(text.as_bytes())
        .expect("write the script");
    assert!(
        child.wait().expect("sh").success(),
        "wrote {}",
        path.display()
    );
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use super::write_script;

    #[test]
    fn writes_an_executable_script_that_runs() {
        let tmp = std::env::temp_dir().join(format!("test-support-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).expect("dir");
        let script = tmp.join("hello");
        write_script(&script, "#!/bin/sh\necho hi\n");
        let mode = std::fs::metadata(&script)
            .expect("stat")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o755);
        let out = std::process::Command::new(&script).output().expect("runs");
        assert_eq!(out.stdout, b"hi\n");
        // A second write replaces the content.
        write_script(&script, "#!/bin/sh\necho bye\n");
        let out = std::process::Command::new(&script).output().expect("runs");
        assert_eq!(out.stdout, b"bye\n");
        std::fs::remove_dir_all(&tmp).expect("cleanup");
    }
}
