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

/// Who the runner commits the agent's work as (design §6.4: the agent never commits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitIdentity {
    name: String,
    email: String,
}

impl CommitIdentity {
    /// Refuses an empty name or email, and either holding a control character, `<` or `>`
    /// (git would reject or misparse them in the commit header).
    pub fn new(name: &str, email: &str) -> Result<Self, WorktreeError> {
        let ok = |v: &str| {
            !v.trim().is_empty()
                && v.len() <= 256
                && !v.chars().any(|c| c.is_control() || c == '<' || c == '>')
        };
        if !ok(name) || !ok(email) {
            return Err(WorktreeError::Git {
                action: "commit",
                detail: "the commit identity must be a plain name and email".to_owned(),
            });
        }
        Ok(Self {
            name: name.to_owned(),
            email: email.to_owned(),
        })
    }

    /// The email the runner commits as: the deliver step checks every commit it pushes carries
    /// it.
    pub fn email(&self) -> &str {
        &self.email
    }
}

/// One file's line count in a diff (added plus removed; a binary file counts as one line).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffStat {
    pub path: RepoPath,
    pub lines: u64,
}

/// Whether `rev` is a full commit id (40 or 64 lowercase hex digits).
fn is_full_id(rev: &str) -> bool {
    (rev.len() == 40 || rev.len() == 64)
        && rev
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn full_id(rev: &str) -> Result<&str, WorktreeError> {
    if is_full_id(rev) {
        Ok(rev)
    } else {
        Err(WorktreeError::Git {
            action: "rev",
            detail: "a revision must be a full commit id".to_owned(),
        })
    }
}

/// A base-commit tree entry: `<mode> <type> <oid>`.
struct TreeEntry {
    mode: String,
    kind: String,
    oid: String,
}

impl GitWorktree {
    /// `base` must be a full commit id (40 or 64 lowercase hex digits) of a tree with no
    /// submodules. This runs git once (`ls-tree -r`) to check the latter.
    pub fn new(root: impl Into<PathBuf>, base: &str) -> Result<Self, WorktreeError> {
        if !is_full_id(base) {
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

    /// The base commit.
    pub fn base(&self) -> &str {
        &self.base
    }

    /// Removes every file git ignores (`git clean -ffdX`), nested repositories in ignored
    /// directories included, so nothing the agent planted out of git's sight feeds a gate. The
    /// tree must be the runner's (reclaimed).
    pub fn clean_ignored(&self) -> Result<(), WorktreeError> {
        self.output("clean", &["clean", "-q", "-ffdX"]).map(drop)
    }

    /// Removes every cargo configuration git does not track, ignored or not: a `.cargo/config`
    /// or `.cargo/config.toml` in any directory, and a `.cargo` that is not a directory (a
    /// symlink to one elsewhere). Cargo reads them from the gate's working directory up, so one
    /// the agent or an earlier gate left out of the commit would steer the next gate unseen. A
    /// tracked one stays: it is in the diff, for review. Build output under ignored directories
    /// is kept. The tree must be the runner's (reclaimed). The removed paths, sorted.
    pub fn remove_untracked_cargo_config(&self) -> Result<Vec<RepoPath>, WorktreeError> {
        // No exclude options: `--others` then lists ignored files too. The pathspecs are the
        // runner's own, so their glob magic is turned back on for this one call.
        let listing = self.output_with(
            "ls-files",
            &[
                "ls-files",
                "-z",
                "--others",
                "--",
                ":(glob)**/.cargo",
                ":(glob)**/.cargo/config",
                ":(glob)**/.cargo/config.toml",
            ],
            &[("GIT_LITERAL_PATHSPECS", "0")],
        )?;
        let mut paths = listing
            .split(|b| *b == 0)
            .filter(|raw| !raw.is_empty())
            .map(RepoPath::parse_bytes)
            .collect::<Result<Vec<_>, _>>()?;
        // A pathspec naming a directory matches what is under it: keep only the names above.
        paths.retain(|path| {
            let parts: Vec<&str> = path.components().collect();
            match parts.as_slice() {
                [.., ".cargo"] => true,
                [.., ".cargo", leaf] => matches!(*leaf, "config" | "config.toml"),
                _ => false,
            }
        });
        paths.sort();
        paths.dedup();
        let io = |action| move |source| WorktreeError::Io { action, source };
        let root = safefs::open_root(&self.root).map_err(io("open the worktree"))?;
        for path in &paths {
            if let Some((dir, leaf)) =
                safefs::open_parent(&root, path, false).map_err(io("open the parent directory"))?
            {
                safefs::remove_entry(&dir, &leaf).map_err(io("remove the entry"))?;
            }
        }
        Ok(paths)
    }

    /// The cargo configuration entries commit `rev` tracks that are not plain: a `.cargo` that
    /// is not a directory, or a `.cargo/config` or `.cargo/config.toml` that is not a regular
    /// file (a symlink, say). Through a tracked symlink a gate would read a configuration from
    /// outside the tree, which no review of the diff shows. Sorted.
    pub fn tracked_non_regular_cargo_config(
        &self,
        rev: &str,
    ) -> Result<Vec<RepoPath>, WorktreeError> {
        let rev = full_id(rev)?;
        let listing = self.output(
            "ls-tree",
            &["ls-tree", "-r", "-t", "-z", "--full-tree", rev],
        )?;
        let mut found = Vec::new();
        for record in listing.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            let Some(tab) = record.iter().position(|b| *b == b'\t') else {
                continue;
            };
            let (meta, path) = (&record[..tab], &record[tab + 1..]);
            let mode = meta.split(|b| *b == b' ').next().unwrap_or_default();
            let name = path.rsplit(|b| *b == b'/').next().unwrap_or_default();
            let parent = path
                .len()
                .checked_sub(name.len() + 1)
                .map(|end| &path[..end]);
            let parent_is_cargo = parent
                .is_some_and(|p| p.rsplit(|b| *b == b'/').next() == Some(b".cargo".as_slice()));
            let bad = match name {
                b".cargo" => mode != b"040000",
                b"config" | b"config.toml" if parent_is_cargo => {
                    mode != b"100644" && mode != b"100755"
                }
                _ => false,
            };
            if bad {
                found.push(RepoPath::parse_bytes(path)?);
            }
        }
        found.sort();
        Ok(found)
    }

    /// Stages everything (`add -A`) and commits it as `identity`, with hooks off and no signing;
    /// the new commit's full id. An unchanged tree still gets a commit, so every verify step has
    /// its own. `message` is the runner's text.
    pub fn commit_all(
        &self,
        identity: &CommitIdentity,
        message: &str,
    ) -> Result<String, WorktreeError> {
        if message.contains('\0') {
            return Err(WorktreeError::Git {
                action: "commit",
                detail: "the message contains NUL".to_owned(),
            });
        }
        self.output("add", &["add", "-A"])?;
        let envs = [
            ("GIT_AUTHOR_NAME", identity.name.as_str()),
            ("GIT_AUTHOR_EMAIL", identity.email.as_str()),
            ("GIT_COMMITTER_NAME", identity.name.as_str()),
            ("GIT_COMMITTER_EMAIL", identity.email.as_str()),
        ];
        self.output_with(
            "commit",
            &[
                "commit",
                "-q",
                "--no-verify",
                "--no-gpg-sign",
                "--allow-empty",
                "-m",
                message,
            ],
            &envs,
        )?;
        self.head()
    }

    /// The full id of `HEAD`.
    pub fn head(&self) -> Result<String, WorktreeError> {
        let out = self.output("rev-parse", &["rev-parse", "--verify", "HEAD^{commit}"])?;
        let id = String::from_utf8_lossy(&out).trim().to_owned();
        full_id(&id)?;
        Ok(id)
    }

    /// Puts the tree back to `commit` (a full id): `reset --hard`, then every untracked file
    /// that isn't ignored is removed. Ignored files stay (build output); [`Self::clean_ignored`]
    /// removes those.
    pub fn reset_to(&self, commit: &str) -> Result<(), WorktreeError> {
        let commit = full_id(commit)?;
        self.output("reset", &["reset", "-q", "--hard", commit])?;
        self.output("clean", &["clean", "-q", "-ffd"]).map(drop)
    }

    /// Each file that differs between commits `from` and `to`, with its line count.
    pub fn diff_stat(&self, from: &str, to: &str) -> Result<Vec<DiffStat>, WorktreeError> {
        let (from, to) = (full_id(from)?, full_id(to)?);
        let out = self.output(
            "diff",
            &[
                "diff",
                "--numstat",
                "-z",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
                from,
                to,
                "--",
            ],
        )?;
        let unreadable = || WorktreeError::Git {
            action: "diff",
            detail: "unreadable output".to_owned(),
        };
        let mut stats = Vec::new();
        for record in out.split(|b| *b == 0).filter(|r| !r.is_empty()) {
            // `<added>\t<removed>\t<path>`, `-` for both counts on a binary file.
            let mut fields = record.splitn(3, |b| *b == b'\t');
            let (Some(added), Some(removed), Some(path)) =
                (fields.next(), fields.next(), fields.next())
            else {
                return Err(unreadable());
            };
            let count = |field: &[u8]| -> Result<Option<u64>, WorktreeError> {
                if field == b"-" {
                    return Ok(None);
                }
                std::str::from_utf8(field)
                    .ok()
                    .and_then(|t| t.parse().ok())
                    .map(Some)
                    .ok_or_else(unreadable)
            };
            let lines = match (count(added)?, count(removed)?) {
                (Some(a), Some(r)) => a.saturating_add(r),
                _ => 1,
            };
            stats.push(DiffStat {
                path: RepoPath::parse_bytes(path)?,
                lines,
            });
        }
        Ok(stats)
    }

    /// The lines `to` adds to `path` relative to `from` (text after the `+`), from a
    /// zero-context diff. Empty for a binary file or an unchanged one.
    pub fn added_lines(
        &self,
        from: &str,
        to: &str,
        path: &RepoPath,
    ) -> Result<Vec<String>, WorktreeError> {
        let (from, to) = (full_id(from)?, full_id(to)?);
        let out = self.output(
            "diff",
            &[
                "diff",
                "-U0",
                "--no-color",
                "--no-renames",
                "--no-ext-diff",
                "--no-textconv",
                "--ignore-submodules=all",
                from,
                to,
                "--",
                path.as_str(),
            ],
        )?;
        let mut lines = Vec::new();
        let mut in_hunk = false;
        for line in out.split(|b| *b == b'\n') {
            if line.starts_with(b"@@") {
                in_hunk = true;
            } else if in_hunk && let Some(added) = line.strip_prefix(b"+") {
                lines.push(String::from_utf8_lossy(added).into_owned());
            }
        }
        Ok(lines)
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
            // Attributes come from the base commit, not the agent's `.gitattributes`, so the
            // agent can't route its files through a filter the repository configures.
            .env("GIT_ATTR_SOURCE", &self.base)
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
        self.output_with(action, args, &[])
    }

    /// [`Self::output`], with extra environment variables (the commit identity).
    fn output_with<S: AsRef<OsStr>>(
        &self,
        action: &'static str,
        args: &[S],
        envs: &[(&str, &str)],
    ) -> Result<Vec<u8>, WorktreeError> {
        let mut child = self
            .command()
            .envs(envs.iter().copied())
            .args(args)
            .spawn()
            .map_err(|source| WorktreeError::Io {
                action: "start git",
                source,
            })?;
        let stdout = drain(child.stdout.take(), MAX_GIT_STDOUT);
        let stderr = drain(child.stderr.take(), MAX_GIT_STDERR);
        // git has exited but is not reaped yet, so its pid (the group's id) can't be reused:
        // anything git left running in its group can be killed safely.
        let exited = wait_unreaped(&child, action);
        kill_group(&child);
        let status = child.wait().map_err(|source| WorktreeError::Io {
            action: "reap git",
            source,
        });
        exited?;
        let status = status?;
        let out = match stdout.recv_timeout(DRAIN_TIMEOUT) {
            Ok(Ok(out)) => out,
            Ok(Err(source)) => {
                return Err(WorktreeError::Io {
                    action: "read git's output",
                    source,
                });
            }
            Err(_) => {
                return Err(WorktreeError::Git {
                    action,
                    detail: "its output did not finish".to_owned(),
                });
            }
        };
        let err = stderr.recv_timeout(DRAIN_TIMEOUT);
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
            ],
        )?;
        // Every ignored file on its own (no `--directory`), so a deny rule naming files (`*.pem`)
        // sees each one. A tree too big to list fails the check rather than passing it.
        out.split(|b| *b == 0)
            .filter(|r| !r.is_empty())
            .map(|record| {
                // A trailing `/` is a nested repository git won't enter; the `.git` walk
                // judges those.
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

/// SIGKILL to the process group git leads (it was started with `process_group(0)`). Only
/// called while git is unreaped, so the group id still names git's group.
fn kill_group(child: &Child) {
    let pid = rustix::process::Pid::from_child(child);
    let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
}

/// Waits for git to exit without reaping it (`WNOWAIT`); an error after [`GIT_TIMEOUT`]. The
/// caller kills the group and reaps git either way.
fn wait_unreaped(child: &Child, action: &'static str) -> Result<(), WorktreeError> {
    use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
    let pid = Pid::from_child(child);
    let deadline = Instant::now() + GIT_TIMEOUT;
    loop {
        let options = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        match waitid(WaitId::Pid(pid), options) {
            Ok(Some(_)) => return Ok(()),
            Ok(None) if Instant::now() >= deadline => {
                return Err(WorktreeError::Git {
                    action,
                    detail: "timed out".to_owned(),
                });
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(rustix::io::Errno::INTR) => {}
            Err(err) => {
                return Err(WorktreeError::Io {
                    action: "wait for git",
                    source: err.into(),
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
