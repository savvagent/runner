//! [`GitWorktree`]: the real [`Worktree`], read with git and written with [`crate::safefs`].

use std::ffi::OsStr;
use std::io::Read as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::path::RepoPath;
use crate::safefs;
use crate::worktree::{Worktree, WorktreeError};

/// How long one git command may take.
const GIT_TIMEOUT: Duration = Duration::from_secs(120);
/// The most git output read (status of a big tree, or one base blob).
const MAX_GIT_STDOUT: u64 = 64 << 20;
const MAX_GIT_STDERR: u64 = 16 << 10;
/// How much of git's stderr an error keeps.
const MAX_DETAIL: usize = 500;
/// How long to wait for git's output to finish once git has exited.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// The agent's worktree and the commit its branch started from.
///
/// git runs as the runner with a cleared environment (no `HOME`), no system or global
/// configuration and no host attributes or excludes file, with hooks, fsmonitor and optional
/// locks off and pathspecs taken literally, so nothing in the host's configuration can make it
/// run a program or match more than the named path. It never enters a submodule (an agent could
/// plant a configuration with filter drivers there), and a base commit that has submodules is
/// refused: v1 does not supervise such repositories. Each git runs in its own process group,
/// killed whole on a timeout.
#[derive(Debug, Clone)]
pub struct GitWorktree {
    root: PathBuf,
    base: String,
}

/// A base-commit tree entry: `<mode> <type> <oid>`.
struct TreeEntry {
    mode: String,
    kind: String,
    oid: String,
}

impl GitWorktree {
    /// `base` must be a full commit id (40 or 64 lowercase hex digits) of a tree with no
    /// submodules.
    pub fn new(root: impl Into<PathBuf>, base: &str) -> Result<Self, WorktreeError> {
        let valid = (base.len() == 40 || base.len() == 64)
            && base
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !valid {
            return Err(WorktreeError::Git {
                action: "base",
                detail: "the base must be a full commit id".to_owned(),
            });
        }
        let tree = Self {
            root: root.into(),
            base: base.to_owned(),
        };
        let listing = tree.output(
            "ls-tree",
            &["ls-tree", "-r", "-z", "--full-tree", &tree.base],
        )?;
        let has_submodule = listing
            .split(|b| *b == 0)
            .any(|record| record.starts_with(b"160000 "));
        if has_submodule {
            return Err(WorktreeError::Unsupported("a base commit with submodules"));
        }
        Ok(tree)
    }

    /// The worktree root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new("git");
        cmd.env_clear();
        if let Some(path) = std::env::var_os("PATH") {
            cmd.env("PATH", path);
        }
        cmd.env("LC_ALL", "C")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .env("GIT_LITERAL_PATHSPECS", "1")
            .arg("-C")
            .arg(&self.root)
            .args([
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.untrackedCache=false",
                "-c",
                "core.quotePath=false",
                "-c",
                "core.attributesFile=/dev/null",
                "-c",
                "core.excludesFile=/dev/null",
                "--no-optional-locks",
            ])
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd
    }

    /// Runs git, which must succeed; its stdout. Output past the cap, or output that did not
    /// finish, is an error.
    fn output<S: AsRef<OsStr>>(
        &self,
        action: &'static str,
        args: &[S],
    ) -> Result<Vec<u8>, WorktreeError> {
        let mut child = self
            .command()
            .args(args)
            .spawn()
            .map_err(|source| WorktreeError::Io {
                action: "start git",
                source,
            })?;
        let stdout = drain(child.stdout.take(), MAX_GIT_STDOUT);
        let stderr = drain(child.stderr.take(), MAX_GIT_STDERR);
        let status = wait(&mut child, action);
        let out = stdout.recv_timeout(DRAIN_TIMEOUT);
        let err = stderr.recv_timeout(DRAIN_TIMEOUT);
        // Anything git left running in its group goes now.
        kill_group(&child);
        let status = status?;
        let unfinished = || WorktreeError::Git {
            action,
            detail: "its output did not finish".to_owned(),
        };
        let out = out.map_err(|_| unfinished())?.map_err(|_| unfinished())?;
        let err = err.ok().and_then(Result::ok).unwrap_or_default();
        if !status.success() {
            return Err(WorktreeError::Git {
                action,
                detail: detail(&err),
            });
        }
        if out.len() as u64 > MAX_GIT_STDOUT {
            return Err(WorktreeError::Git {
                action,
                detail: "output too large".to_owned(),
            });
        }
        Ok(out)
    }

    fn status(&self) -> Result<Vec<u8>, WorktreeError> {
        self.output(
            "status",
            &[
                "status",
                "--porcelain=v1",
                "-z",
                "--untracked-files=all",
                "--no-renames",
                "--ignore-submodules=all",
            ],
        )
    }

    fn base_entry(&self, path: &str) -> Result<Option<TreeEntry>, WorktreeError> {
        let out = self.output(
            "ls-tree",
            &["ls-tree", "-z", "--full-tree", &self.base, "--", path],
        )?;
        let Some(record) = out.split(|b| *b == 0).find(|r| !r.is_empty()) else {
            return Ok(None);
        };
        let text = std::str::from_utf8(record).map_err(|_| WorktreeError::Git {
            action: "ls-tree",
            detail: "unreadable output".to_owned(),
        })?;
        let (meta, name) = text.split_once('\t').ok_or(WorktreeError::Git {
            action: "ls-tree",
            detail: "unreadable output".to_owned(),
        })?;
        if name != path {
            return Ok(None);
        }
        let mut fields = meta.split(' ');
        match (fields.next(), fields.next(), fields.next()) {
            (Some(mode), Some(kind), Some(oid)) => Ok(Some(TreeEntry {
                mode: mode.to_owned(),
                kind: kind.to_owned(),
                oid: oid.to_owned(),
            })),
            _ => Err(WorktreeError::Git {
                action: "ls-tree",
                detail: "unreadable output".to_owned(),
            }),
        }
    }

    /// Every blob under `dir` in the base commit, as (path, entry).
    fn base_tree(&self, dir: &str) -> Result<Vec<(String, TreeEntry)>, WorktreeError> {
        let out = self.output(
            "ls-tree",
            &["ls-tree", "-r", "-z", "--full-tree", &self.base, "--", dir],
        )?;
        let mut entries = Vec::new();
        for record in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let text = std::str::from_utf8(record).map_err(|_| WorktreeError::Git {
                action: "ls-tree",
                detail: "unreadable output".to_owned(),
            })?;
            let Some((meta, name)) = text.split_once('\t') else {
                continue;
            };
            let mut fields = meta.split(' ');
            if let (Some(mode), Some(kind), Some(oid)) =
                (fields.next(), fields.next(), fields.next())
            {
                entries.push((
                    name.to_owned(),
                    TreeEntry {
                        mode: mode.to_owned(),
                        kind: kind.to_owned(),
                        oid: oid.to_owned(),
                    },
                ));
            }
        }
        Ok(entries)
    }

    fn blob(&self, oid: &str) -> Result<Vec<u8>, WorktreeError> {
        self.output("cat-file", &["cat-file", "blob", oid])
    }

    /// Writes one base entry at `path` (which must be a blob or symlink).
    fn restore(
        &self,
        root: &std::os::fd::OwnedFd,
        path: &RepoPath,
        entry: &TreeEntry,
    ) -> Result<(), WorktreeError> {
        let io = |action| move |source| WorktreeError::Io { action, source };
        if entry.kind != "blob" {
            return Err(WorktreeError::Unsupported("a submodule or tree entry"));
        }
        let contents = self.blob(&entry.oid)?;
        let (dir, leaf) = safefs::open_parent(root, path, true)
            .map_err(io("open the parent directory"))?
            .ok_or(WorktreeError::Unsupported("a missing parent directory"))?;
        match entry.mode.as_str() {
            "100644" => safefs::restore_file(&dir, &leaf, &contents, false),
            "100755" => safefs::restore_file(&dir, &leaf, &contents, true),
            "120000" => safefs::restore_symlink(&dir, &leaf, &contents),
            _ => return Err(WorktreeError::Unsupported("an unknown file mode")),
        }
        .map_err(io("restore the file"))
    }
}

impl Worktree for GitWorktree {
    fn fingerprint(&mut self) -> Result<[u8; 32], WorktreeError> {
        let status = self.status()?;
        let root = safefs::open_root(&self.root).map_err(|source| WorktreeError::Io {
            action: "open the worktree",
            source,
        })?;
        let mut hasher = Sha256::new();
        hasher.update((status.len() as u64).to_le_bytes());
        hasher.update(&status);
        for record in status.split(|b| *b == 0).filter(|r| r.len() > 3) {
            // A record is `XY path`.
            let Ok(path) = RepoPath::parse_bytes(&record[3..]) else {
                continue;
            };
            if path.is_dir_entry() {
                continue;
            }
            match safefs::digest_entry(&root, &path) {
                Ok(Some(digest)) => hasher.update(digest),
                Ok(None) => hasher.update([0u8; 32]),
                // Unreadable to the runner mid-run (the slot owns it): its status line still
                // counts.
                Err(_) => hasher.update([1u8; 32]),
            }
        }
        Ok(hasher.finalize().into())
    }

    fn changed_paths(&mut self) -> Result<Vec<RepoPath>, WorktreeError> {
        let tracked = self.output(
            "diff",
            &[
                "diff",
                "--name-only",
                "-z",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
                &self.base,
                "--",
            ],
        )?;
        let untracked = self.output(
            "ls-files",
            &["ls-files", "-z", "--others", "--exclude-standard"],
        )?;
        let mut paths = Vec::new();
        for record in tracked
            .split(|b| *b == 0)
            .chain(untracked.split(|b| *b == 0))
            .filter(|r| !r.is_empty())
        {
            paths.push(RepoPath::parse_bytes(record)?);
        }
        paths.sort();
        paths.dedup();
        Ok(paths)
    }

    fn ignored_paths(&mut self) -> Result<Vec<RepoPath>, WorktreeError> {
        let out = self.output(
            "ls-files",
            &[
                "ls-files",
                "-z",
                "--others",
                "--ignored",
                "--exclude-standard",
                "--directory",
            ],
        )?;
        out.split(|b| *b == 0)
            .filter(|r| !r.is_empty())
            .map(|record| {
                // A trailing `/` here means "a wholly ignored directory", not a nested repository.
                let record = record.strip_suffix(b"/").unwrap_or(record);
                RepoPath::parse_bytes(record).map_err(WorktreeError::from)
            })
            .collect()
    }

    fn nested_git_entries(&mut self) -> Result<Vec<RepoPath>, WorktreeError> {
        let io = |action| move |source| WorktreeError::Io { action, source };
        let root = safefs::open_root(&self.root).map_err(io("open the worktree"))?;
        safefs::find_git_entries(&root)
            .map_err(io("search the worktree"))?
            .iter()
            .map(|p| RepoPath::parse(p).map_err(WorktreeError::from))
            .collect()
    }

    fn exists_at_base(&mut self, path: &RepoPath) -> Result<bool, WorktreeError> {
        Ok(self.base_entry(path.as_str())?.is_some())
    }

    fn revert(&mut self, path: &RepoPath) -> Result<(), WorktreeError> {
        let io = |action| move |source| WorktreeError::Io { action, source };
        let root = safefs::open_root(&self.root).map_err(io("open the worktree"))?;
        let base = self.base_entry(path.as_str())?;
        let whole_entry =
            path.is_dir_entry() || base.as_ref().is_none_or(|entry| entry.kind == "tree");
        if whole_entry {
            if let Some((dir, leaf)) =
                safefs::open_parent(&root, path, false).map_err(io("open the parent directory"))?
            {
                safefs::remove_entry(&dir, &leaf).map_err(io("remove the entry"))?;
            }
            // A directory that existed at the base gets its base files back.
            if base.is_some() {
                for (name, entry) in self.base_tree(path.as_str())? {
                    self.restore(&root, &RepoPath::parse(&name)?, &entry)?;
                }
            }
            return Ok(());
        }
        match base {
            Some(entry) => self.restore(&root, path, &entry),
            None => Ok(()),
        }
    }
}

/// Reads a stream to the end on its own thread, keeping at most `max + 1` bytes (so the caller
/// can tell it overflowed). A read error is reported, never passed off as complete output.
fn drain(
    stream: Option<impl std::io::Read + Send + 'static>,
    max: u64,
) -> mpsc::Receiver<std::io::Result<Vec<u8>>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let result = match stream {
            Some(s) => {
                let mut limited = s.take(max + 1);
                limited.read_to_end(&mut buf).and_then(|_| {
                    // Keep reading past the cap so git never blocks on a full pipe.
                    std::io::copy(&mut limited.into_inner(), &mut std::io::sink())
                })
            }
            None => Ok(0),
        };
        let _ = tx.send(result.map(|_| buf));
    });
    rx
}

/// SIGKILL to the process group git leads (it was started with `process_group(0)`).
fn kill_group(child: &Child) {
    if let Some(pid) = rustix::process::Pid::from_raw(child.id() as i32) {
        let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
    }
}

fn wait(
    child: &mut Child,
    action: &'static str,
) -> Result<std::process::ExitStatus, WorktreeError> {
    let deadline = Instant::now() + GIT_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if Instant::now() >= deadline => {
                kill_group(child);
                let _ = child.wait();
                return Err(WorktreeError::Git {
                    action,
                    detail: "timed out".to_owned(),
                });
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(source) => {
                return Err(WorktreeError::Io {
                    action: "wait for git",
                    source,
                });
            }
        }
    }
}

/// git's stderr, trimmed and with control characters replaced: it can quote the agent's paths.
fn detail(stderr: &[u8]) -> String {
    let text: String = String::from_utf8_lossy(stderr)
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_DETAIL)
        .collect();
    if text.is_empty() {
        "no output".to_owned()
    } else {
        text
    }
}
