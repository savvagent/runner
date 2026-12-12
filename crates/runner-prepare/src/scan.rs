//! The pre-push secret scan (RUN-16): before the runner pushes a job's branch, every object the
//! push would send is checked for registered secrets and known token shapes.
//!
//! [`scan_push`] lists the objects reachable from the commit to push and not from the commits the
//! remote already has (`git rev-list --objects <head> --not <exclude>...`), and reads each one raw
//! (commits with their messages, trees with their file names, blobs, tags) through `git cat-file`
//! batches. Every commit in the branch's history is covered, so a secret added in one commit and
//! removed in a later one is still found.
//!
//! How the deliver step uses it:
//!
//! 1. Pass the commit it is about to push as `head` and the commits the remote already has
//!    (the job's base, `Prepared::base`) as `exclude`, all as full SHAs the runner recorded. Ref
//!    names are refused: the slot can't move the runner's refs, but a name is resolved again at
//!    push time, and the scan must cover exactly what is pushed.
//! 2. Push exactly that SHA (`git push <remote> <sha>:refs/heads/<branch>`). The objects a push
//!    sends are then a subset of the scanned ones, because the remote has every excluded commit.
//! 3. Push only when the result is `Ok` and empty. A finding, or any error (an object too large
//!    or too many objects to scan, a git failure), means "do not push": hand the job to a human
//!    with the findings, which name the object and kind of secret, never the secret itself.
//!
//! Nothing may run in the sandbox between the scan and the push: the slot can write the worktree's
//! object store, and the push must send what was scanned.
//!
//! A registered secret is a finding in any object. A token shape in a blob is a finding only when
//! the change introduces it: for each path the blob is written to in the pushed commits, the
//! shape's string must occur there more often than on the same path in the commits the remote
//! has (`exclude`). A file that already holds a fixture on the base can be edited; a new string,
//! another copy of an old one, or a shape in a new path (a rename counts as one) is refused.
//! Commits, trees and tags are checked as they always were.
//!
//! Matching is on raw bytes only: a secret that is encoded (base64, say), split or compressed
//! inside a file passes, so an empty result means "no known secret in plain sight", not "no
//! secret". A new file that holds a sample key (a test of a redactor, say) is a finding; that is
//! for the human to judge.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

use savvagent_run_store::redact::{SecretKind, SecretMatch};

use crate::error::PrepareError;
use crate::git::Git;

/// The most objects one scan reads; past it the scan fails rather than push unscanned objects.
pub const MAX_SCAN_OBJECTS: usize = 100_000;
/// The largest object one scan reads; a larger one fails the scan.
pub const MAX_SCAN_OBJECT_BYTES: u64 = 8 << 20;
/// The most object content one scan reads in all; past it the scan fails.
pub const MAX_SCAN_TOTAL_BYTES: u64 = 512 << 20;
/// How long one scan may take in all; past it the scan fails.
pub const SCAN_DEADLINE: Duration = Duration::from_secs(10 * 60);
/// Objects are read in batches of at most this many bytes of output (content plus each object's
/// header line), well inside what one git call may print.
const BATCH_BYTES: u64 = 8 << 20;
/// Room for one object's `--batch` header line and trailing newline (a SHA-256 header is about 85
/// bytes).
const BATCH_HEADER_BYTES: u64 = 128;
/// The longest path kept in a finding.
const MAX_PATH_CHARS: usize = 300;

/// A git object's type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    Commit,
    Tree,
    Blob,
    Tag,
}

impl ObjectKind {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "commit" => Self::Commit,
            "tree" => Self::Tree,
            "blob" => Self::Blob,
            "tag" => Self::Tag,
            _ => return None,
        })
    }
}

/// One object that holds a secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretFinding {
    /// The object's SHA.
    pub object: String,
    pub kind: ObjectKind,
    /// The path git listed the object under (for blobs and trees), made printable; repo text.
    pub path: Option<String>,
    /// What kind of secret it holds.
    pub secret: SecretKind,
}

fn is_full_sha(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// A path as a finding shows it: printable ASCII and non-ASCII letters and digits are kept;
/// everything else (controls, bidi and zero-width characters, line separators, tag characters,
/// variation selectors, fillers) becomes `?`, so repo text can't reorder, hide or forge what a
/// human or an agent reads.
fn printable(path: &str) -> String {
    path.chars()
        .take(MAX_PATH_CHARS)
        .map(|c| {
            let fillers = matches!(c, '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}');
            if c.is_ascii_graphic()
                || c == ' '
                || (!c.is_ascii() && c.is_alphanumeric() && !fillers)
            {
                c
            } else {
                '?'
            }
        })
        .collect()
}

fn scan_error(detail: impl Into<String>) -> PrepareError {
    PrepareError::Git {
        action: "secret scan",
        detail: detail.into(),
    }
}

/// Scan every object a push of `head` would send to a remote that has `exclude`; see the module
/// docs. `find` lists the secrets bytes hold (normally `Run::find_secrets`). An empty result
/// means clean; anything else, or an error, means do not push.
pub fn scan_push(
    repo: &Path,
    head: &str,
    exclude: &[&str],
    find: &dyn Fn(&[u8]) -> Vec<SecretMatch>,
) -> Result<Vec<SecretFinding>, PrepareError> {
    let started = Instant::now();
    let git = Git::new(repo);
    // A shallow repository hides history from rev-list the way grafts would.
    // Every git call gets what is left of the scan's deadline, so the deadline holds.
    let left = || {
        SCAN_DEADLINE
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| {
                scan_error(format!(
                    "the scan took longer than {} s",
                    SCAN_DEADLINE.as_secs()
                ))
            })
    };
    let shallow = git.run_input(
        "rev-parse",
        ["rev-parse", "--is-shallow-repository"],
        left()?,
        None,
    )?;
    if String::from_utf8_lossy(&shallow).trim() != "false" {
        return Err(scan_error(
            "the repository is shallow, so its history can't be listed",
        ));
    }
    for sha in std::iter::once(&head).chain(exclude) {
        if !is_full_sha(sha) {
            return Err(PrepareError::invalid(
                "commit to scan",
                "head and exclude must be full commit SHAs the runner recorded",
            ));
        }
        git.commit_sha(sha)?;
    }
    let mut args = vec!["rev-list", "--objects", head];
    if !exclude.is_empty() {
        args.push("--not");
        args.extend(exclude.iter().copied());
    }
    let listing = git.run_input("rev-list", args, left()?, None)?;
    let listing = String::from_utf8_lossy(&listing);
    // "<sha>" for commits, "<sha> <path>" for trees and blobs. A file name can hold a newline, so
    // a line that doesn't start with a SHA belongs to the previous path; every real object still
    // has its own line.
    let mut objects: Vec<(String, Option<String>)> = Vec::new();
    for line in listing.split('\n') {
        let (sha, path) = line.split_once(' ').unwrap_or((line, ""));
        if is_full_sha(sha) {
            objects.push((sha.to_owned(), (!path.is_empty()).then(|| printable(path))));
        }
    }
    objects.dedup_by(|a, b| a.0 == b.0);
    if objects.len() > MAX_SCAN_OBJECTS {
        return Err(scan_error(format!(
            "{} objects to push, more than the {MAX_SCAN_OBJECTS} a scan reads",
            objects.len()
        )));
    }

    // Types and sizes first, so nothing too large is ever read.
    let input: String = objects.iter().map(|(sha, _)| format!("{sha}\n")).collect();
    let check = git.run_input(
        "cat-file",
        ["cat-file", "--batch-check"],
        left()?,
        Some(input.into_bytes()),
    )?;
    let check = String::from_utf8_lossy(&check);
    // One line per object asked for, no more and no fewer: zip alone would drop the tail.
    let lines: Vec<&str> = check
        .strip_suffix('\n')
        .unwrap_or(&check)
        .split('\n')
        .collect();
    if lines.len() != objects.len() {
        return Err(scan_error(format!(
            "git described {} objects of the {} asked for",
            lines.len(),
            objects.len()
        )));
    }
    let mut sized = Vec::with_capacity(objects.len());
    let mut total: u64 = 0;
    for ((sha, path), line) in objects.into_iter().zip(lines) {
        let mut f = line.split(' ');
        let (Some(got), Some(kind), Some(size), None) = (f.next(), f.next(), f.next(), f.next())
        else {
            return Err(scan_error(format!("cannot read object {sha}")));
        };
        let kind = ObjectKind::parse(kind).filter(|_| got == sha);
        let size: Option<u64> = size.parse().ok();
        let (Some(kind), Some(size)) = (kind, size) else {
            return Err(scan_error(format!("cannot read object {sha}")));
        };
        if size > MAX_SCAN_OBJECT_BYTES {
            return Err(scan_error(format!(
                "object {sha} is {size} bytes, more than the {MAX_SCAN_OBJECT_BYTES} a scan reads"
            )));
        }
        total = total.saturating_add(size);
        if total > MAX_SCAN_TOTAL_BYTES {
            return Err(scan_error(format!(
                "more than {MAX_SCAN_TOTAL_BYTES} bytes of objects to push, more than a scan reads"
            )));
        }
        sized.push((sha, path, kind, size));
    }

    let mut findings = Vec::new();
    // Where each new blob sits in the pushed commits, read only when a blob holds a token shape.
    let mut blob_paths: Option<ChangedBlobs> = None;
    let mut start = 0;
    while start < sized.len() {
        let mut end = start;
        let mut bytes = 0;
        while end < sized.len()
            && (end == start || bytes + sized[end].3 + BATCH_HEADER_BYTES <= BATCH_BYTES)
        {
            bytes += sized[end].3 + BATCH_HEADER_BYTES;
            end += 1;
        }
        let batch = &sized[start..end];
        let input: String = batch.iter().map(|(sha, ..)| format!("{sha}\n")).collect();
        let out = git.run_input(
            "cat-file",
            ["cat-file", "--batch"],
            left()?,
            Some(input.into_bytes()),
        )?;
        // "<sha> <type> <size>\n<content>\n" per object, in order.
        let mut rest = out.as_slice();
        for (sha, path, kind, size) in batch {
            let nl = rest
                .iter()
                .position(|b| *b == b'\n')
                .ok_or_else(|| scan_error(format!("short read of object {sha}")))?;
            let header = String::from_utf8_lossy(&rest[..nl]);
            if header != format!("{sha} {} {size}", kind_name(*kind)) {
                return Err(scan_error(format!(
                    "unexpected batch header for object {sha}"
                )));
            }
            let len = usize::try_from(*size).map_err(|_| scan_error("object size"))?;
            let content = rest
                .get(nl + 1..nl + 1 + len)
                .ok_or_else(|| scan_error(format!("short read of object {sha}")))?;
            let found = find(content);
            let secret = if *kind == ObjectKind::Blob {
                if found.is_empty() {
                    None
                } else {
                    if blob_paths.is_none() {
                        left()?;
                        blob_paths = Some(changed_blob_paths(&git, head, exclude));
                    }
                    let changed = blob_paths
                        .as_ref()
                        .map(|c| (c.paths.get(sha), c.unlocated.contains(sha)));
                    let (paths, unlocated) = changed.unwrap_or((None, true));
                    let paths = if unlocated {
                        &[][..]
                    } else {
                        paths.map_or(&[][..], Vec::as_slice)
                    };
                    introduced_secret(&git, exclude, paths, &found, find, &left)?
                }
            } else {
                found.first().map(|m| m.kind)
            };
            if let Some(secret) = secret {
                findings.push(SecretFinding {
                    object: sha.clone(),
                    kind: *kind,
                    path: path.clone(),
                    secret,
                });
            }
            rest = rest.get(nl + 2 + len..).unwrap_or_default();
        }
        start = end;
    }
    left()?;
    Ok(findings)
}

/// The blobs the pushed commits write: where each is written, and the ones with a path that
/// can't be compared.
#[derive(Default)]
struct ChangedBlobs {
    /// Blob SHA to the paths it is written to.
    paths: HashMap<String, Vec<String>>,
    /// Blobs written to a path that isn't UTF-8: no base to compare with, so everything counts,
    /// whatever other paths the blob has.
    unlocated: HashSet<String>,
}

/// Every blob the pushed commits change, with the paths it is written to (`git log --raw`, so
/// each commit's own changes, merges against each parent). A listing failure gives an empty
/// result, which makes every token shape count as introduced.
fn changed_blob_paths(git: &Git, head: &str, exclude: &[&str]) -> ChangedBlobs {
    let mut args = vec![
        "log",
        "--format=",
        "--raw",
        "-r",
        "-m",
        "--no-renames",
        "--no-abbrev",
        "--no-ext-diff",
        "-z",
        head,
    ];
    if !exclude.is_empty() {
        args.push("--not");
        args.extend(exclude.iter().copied());
    }
    let mut changed = ChangedBlobs::default();
    let Ok(out) = git.run("log", args) else {
        return changed;
    };
    // ":<mode> <mode> <old> <new> <status>\0<path>\0" per changed path.
    let mut parts = out.split(|b| *b == 0);
    while let Some(meta) = parts.next() {
        let Some(meta) = meta.strip_prefix(b":") else {
            continue;
        };
        let Some(path) = parts.next() else { break };
        let meta = String::from_utf8_lossy(meta);
        let Some(new) = meta.split(' ').nth(3).filter(|sha| is_full_sha(sha)) else {
            continue;
        };
        match std::str::from_utf8(path) {
            Ok(path) => {
                let paths = changed.paths.entry(new.to_owned()).or_default();
                if !paths.iter().any(|p| p == path) {
                    paths.push(path.to_owned());
                }
            }
            Err(_) => {
                changed.unlocated.insert(new.to_owned());
            }
        }
    }
    changed
}

/// The kind of the first secret in `found` (what a new blob holds) that the change introduces, or
/// `None` when every token shape was already in the same path on a commit the remote has.
///
/// A registered secret is always introduced. A token shape is introduced when, at some path the
/// blob is written to, it occurs more often than on that path in every excluded commit (a path
/// with no such file, an unreadable or oversized file, or a blob with no known path, has nothing
/// to match). So editing a file that already holds a fixture passes, and a new token string, or
/// another copy of an old one, does not.
fn introduced_secret(
    git: &Git,
    exclude: &[&str],
    paths: &[String],
    found: &[SecretMatch],
    find: &dyn Fn(&[u8]) -> Vec<SecretMatch>,
    left: &dyn Fn() -> Result<Duration, PrepareError>,
) -> Result<Option<SecretKind>, PrepareError> {
    if let Some(m) = found.iter().find(|m| m.kind == SecretKind::Registered) {
        return Ok(Some(m.kind));
    }
    let Some(first) = found.first() else {
        return Ok(None);
    };
    if paths.is_empty() {
        return Ok(Some(first.kind));
    }
    for path in paths {
        let mut known: HashMap<&[u8], usize> = HashMap::new();
        let mut base_matches = Vec::new();
        for commit in exclude {
            left()?;
            // Any failure to read the base file means there is no base to compare with.
            if let Ok(Some(bytes)) = git.read_blob(commit, path, MAX_SCAN_OBJECT_BYTES) {
                base_matches.push(find(&bytes));
            }
        }
        for matches in &base_matches {
            for (text, n) in count(matches) {
                let k = known.entry(text).or_default();
                *k = (*k).max(n);
            }
        }
        for (text, n) in count(found) {
            if n > known.get(text).copied().unwrap_or(0) {
                return Ok(found.iter().find(|m| m.text() == text).map(|m| m.kind));
            }
        }
    }
    Ok(None)
}

/// How many times each token shape's bytes occur in `matches`.
fn count(matches: &[SecretMatch]) -> HashMap<&[u8], usize> {
    let mut counts = HashMap::new();
    for m in matches.iter().filter(|m| m.kind != SecretKind::Registered) {
        *counts.entry(m.text()).or_default() += 1;
    }
    counts
}

fn kind_name(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Commit => "commit",
        ObjectKind::Tree => "tree",
        ObjectKind::Blob => "blob",
        ObjectKind::Tag => "tag",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::tests::{origin_and_clone, sh_git};
    use savvagent_run_store::redact::Redactor;
    use std::fs;

    const REGISTERED: &str = "registered-runner-secret-1234";

    fn redactor() -> Redactor {
        let r = Redactor::default();
        assert!(r.register(REGISTERED));
        r
    }

    fn head(dir: &Path) -> String {
        Git::new(dir).commit_sha("HEAD").expect("head")
    }

    fn commit(dir: &Path, file: &str, text: &str, message: &str) {
        let p = dir.join(file);
        fs::create_dir_all(p.parent().expect("parent")).expect("dirs");
        fs::write(&p, text).expect("write");
        sh_git(dir, &["add", "-A"]);
        sh_git(dir, &["commit", "--quiet", "-m", message]);
    }

    fn scan(dir: &Path, base: &str) -> Result<Vec<SecretFinding>, PrepareError> {
        let r = redactor();
        scan_push(dir, &head(dir), &[base], &|b| r.find_all(b))
    }

    #[test]
    fn a_clean_branch_has_no_findings() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("a.txt", "1")]);
        let base = head(&seed);
        commit(&seed, "src/lib.rs", "fn main() {}\n", "add code");
        assert_eq!(scan(&seed, &base).expect("scan"), vec![]);
    }

    #[test]
    fn registered_secrets_and_shapes_in_files_are_found() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("a.txt", "1")]);
        let base = head(&seed);
        commit(&seed, "conf/env", &format!("TOKEN={REGISTERED}\n"), "conf");
        commit(
            &seed,
            "notes.md",
            "key: sk-ant-api03-abcdefghijklmnopqrstuvwx\n",
            "notes",
        );
        let found = scan(&seed, &base).expect("scan");
        let blobs: Vec<_> = found
            .iter()
            .map(|f| (f.kind, f.path.as_deref(), f.secret))
            .collect();
        assert!(blobs.contains(&(ObjectKind::Blob, Some("conf/env"), SecretKind::Registered)));
        assert!(blobs.contains(&(
            ObjectKind::Blob,
            Some("notes.md"),
            SecretKind::Shape("anthropic-key")
        )));
        assert_eq!(found.len(), 2, "{found:?}");
        for f in &found {
            assert!(is_full_sha(&f.object));
        }
    }

    #[test]
    fn a_secret_removed_in_a_later_commit_is_still_found() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("a.txt", "1")]);
        let base = head(&seed);
        commit(&seed, "leak.txt", REGISTERED, "oops");
        fs::remove_file(seed.join("leak.txt")).expect("rm");
        sh_git(&seed, &["commit", "--quiet", "-am", "remove it"]);
        let found = scan(&seed, &base).expect("scan");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].path.as_deref(), Some("leak.txt"));
    }

    #[test]
    fn a_secret_in_a_commit_message_is_found() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("a.txt", "1")]);
        let base = head(&seed);
        commit(
            &seed,
            "b.txt",
            "2",
            "use ghp_abcdefghijklmnopqrstuvwxyz0123 for now",
        );
        let found = scan(&seed, &base).expect("scan");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].kind, ObjectKind::Commit);
        assert_eq!(found[0].secret, SecretKind::Shape("github-token"));
    }

    #[test]
    fn excluded_history_is_not_scanned() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("old.txt", REGISTERED)]);
        let base = head(&seed);
        commit(&seed, "b.txt", "2", "next");
        assert_eq!(scan(&seed, &base).expect("scan"), vec![]);
        // Without the exclusion the base commit's blob is part of what is scanned.
        let r = redactor();
        let all = scan_push(&seed, &head(&seed), &[], &|b| r.find_all(b)).expect("scan");
        assert_eq!(all.len(), 1, "{all:?}");
    }

    #[test]
    fn names_and_short_or_unknown_shas_are_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("a.txt", "1")]);
        let h = head(&seed);
        let r = redactor();
        for (head_arg, exclude) in [
            ("HEAD", vec![]),
            ("main", vec![]),
            (&h[..12], vec![]),
            (h.as_str(), vec!["origin/main"]),
            ("0000000000000000000000000000000000000000", vec![]),
        ] {
            let res = scan_push(&seed, head_arg, &exclude, &|b| r.find_all(b));
            assert!(res.is_err(), "{head_arg} {exclude:?}");
        }
    }

    #[test]
    fn a_replace_ref_does_not_hide_a_secret() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("a.txt", "1")]);
        let base = head(&seed);
        commit(&seed, "leak.txt", REGISTERED, "oops");
        // Replace the leaking blob with a clean one: the scan must still read the real object.
        let git = Git::new(&seed);
        let leak = String::from_utf8(
            git.run("rev-parse", ["rev-parse", "HEAD:leak.txt"])
                .expect("rev-parse"),
        )
        .expect("utf8");
        fs::write(seed.join("clean"), "nothing").expect("write");
        let clean = String::from_utf8(
            git.run("hash-object", ["hash-object", "-w", "clean"])
                .expect("hash"),
        )
        .expect("utf8");
        sh_git(&seed, &["replace", leak.trim(), clean.trim()]);
        let found = scan(&seed, &base).expect("scan");
        assert_eq!(found.len(), 1, "{found:?}");
    }

    #[test]
    fn a_shallow_repository_is_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("a.txt", "1")]);
        let base = head(&seed);
        commit(&seed, "leak.txt", REGISTERED, "oops");
        commit(&seed, "b.txt", "2", "next");
        // Cut history at HEAD: rev-list would no longer reach the leaking commit.
        fs::write(seed.join(".git/shallow"), format!("{}\n", head(&seed))).expect("shallow");
        assert!(scan(&seed, &base).is_err());
    }

    #[test]
    fn paths_are_made_printable() {
        assert_eq!(printable("a\u{202E}b\u{200B}c\nd"), "a?b?c?d");
        assert_eq!(printable("x\u{2028}y\u{E0041}z\u{FE0F}\u{3164}"), "x?y?z??");
        assert_eq!(printable("src/caf\u{e9}.rs"), "src/caf\u{e9}.rs");
    }

    #[test]
    fn oversized_objects_fail_the_scan() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("a.txt", "1")]);
        let base = head(&seed);
        let big = "x".repeat(usize::try_from(MAX_SCAN_OBJECT_BYTES).expect("size") + 1);
        commit(&seed, "big.bin", &big, "big");
        assert!(scan(&seed, &base).is_err());
    }

    const FIXTURE: &str = "sk-ant-api03-abcdefghijklmnopqrstuvwx";
    const OTHER: &str = "sk-ant-api03-zyxwvutsrqponmlkjihgfedc";

    fn shapes(found: &[SecretFinding]) -> Vec<(Option<&str>, SecretKind)> {
        found
            .iter()
            .map(|f| (f.path.as_deref(), f.secret))
            .collect()
    }

    #[test]
    fn editing_a_file_that_already_holds_a_fixture_is_not_a_finding() {
        let tmp = tempfile::tempdir().expect("tmp");
        let body = format!("const KEY: &str = \"{FIXTURE}\";\nfn a() {{}}\n");
        let (seed, _) = origin_and_clone(tmp.path(), &[("tests/common/mod.rs", body.as_str())]);
        let base = head(&seed);
        // Edit another line, in two commits, and add an unrelated file.
        let edited = body.replace("fn a() {}", "fn a() { let _ = 1; }");
        commit(&seed, "tests/common/mod.rs", &edited, "edit");
        commit(
            &seed,
            "tests/common/mod.rs",
            &format!("{edited}// more\n"),
            "edit again",
        );
        commit(&seed, "src/lib.rs", "fn main() {}\n", "code");
        assert_eq!(scan(&seed, &base).expect("scan"), vec![]);
    }

    #[test]
    fn a_new_token_added_to_a_file_that_already_has_one_is_found() {
        let tmp = tempfile::tempdir().expect("tmp");
        let body = format!("KEY={FIXTURE}\n");
        let (seed, _) = origin_and_clone(tmp.path(), &[("f.env", body.as_str())]);
        let base = head(&seed);
        commit(
            &seed,
            "f.env",
            &format!("{body}KEY2={OTHER}\n"),
            "second key",
        );
        let found = scan(&seed, &base).expect("scan");
        assert_eq!(
            shapes(&found),
            vec![(Some("f.env"), SecretKind::Shape("anthropic-key"))]
        );
    }

    #[test]
    fn another_copy_of_a_token_already_in_the_file_is_found() {
        let tmp = tempfile::tempdir().expect("tmp");
        let body = format!("KEY={FIXTURE}\n");
        let (seed, _) = origin_and_clone(tmp.path(), &[("f.env", body.as_str())]);
        let base = head(&seed);
        commit(&seed, "f.env", &format!("{body}COPY={FIXTURE}\n"), "copy");
        assert_eq!(scan(&seed, &base).expect("scan").len(), 1);
    }

    #[test]
    fn a_changed_token_in_place_is_found() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("f.env", &format!("KEY={FIXTURE}\n"))]);
        let base = head(&seed);
        commit(&seed, "f.env", &format!("KEY={OTHER}\n"), "swap");
        assert_eq!(scan(&seed, &base).expect("scan").len(), 1);
    }

    #[test]
    fn a_registered_secret_added_to_a_file_with_a_fixture_is_found() {
        let tmp = tempfile::tempdir().expect("tmp");
        let body = format!("KEY={FIXTURE}\n");
        let (seed, _) = origin_and_clone(tmp.path(), &[("f.env", body.as_str())]);
        let base = head(&seed);
        commit(&seed, "f.env", &format!("{body}T={REGISTERED}\n"), "leak");
        let found = scan(&seed, &base).expect("scan");
        assert_eq!(
            shapes(&found),
            vec![(Some("f.env"), SecretKind::Registered)]
        );
    }

    #[test]
    fn a_registered_secret_already_on_the_base_is_still_found_when_the_file_changes() {
        let tmp = tempfile::tempdir().expect("tmp");
        let body = format!("T={REGISTERED}\n");
        let (seed, _) = origin_and_clone(tmp.path(), &[("f.env", body.as_str())]);
        let base = head(&seed);
        commit(&seed, "f.env", &format!("{body}x\n"), "touch");
        assert_eq!(scan(&seed, &base).expect("scan").len(), 1);
    }

    #[test]
    fn a_fixture_moved_to_a_new_path_is_found() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (seed, _) = origin_and_clone(tmp.path(), &[("a.env", &format!("KEY={FIXTURE}\n"))]);
        let base = head(&seed);
        // Same token, new path, changed content: the new path has no base, so it counts.
        commit(
            &seed,
            "b.env",
            &format!("KEY={FIXTURE}\nmore\n"),
            "new file",
        );
        let found = scan(&seed, &base).expect("scan");
        assert_eq!(shapes(&found).len(), 1, "{found:?}");
        assert_eq!(found[0].path.as_deref(), Some("b.env"));
    }

    #[test]
    fn a_token_added_then_removed_in_later_commits_is_still_found() {
        let tmp = tempfile::tempdir().expect("tmp");
        let body = format!("KEY={FIXTURE}\n");
        let (seed, _) = origin_and_clone(tmp.path(), &[("f.env", body.as_str())]);
        let base = head(&seed);
        commit(&seed, "f.env", &format!("{body}KEY2={OTHER}\n"), "add");
        commit(&seed, "f.env", &format!("{body}ok\n"), "remove");
        assert_eq!(scan(&seed, &base).expect("scan").len(), 1);
    }

    #[test]
    fn finding_debug_output_never_shows_the_token() {
        let r = redactor();
        let all = r.find_all(FIXTURE.as_bytes());
        assert!(!format!("{all:?}").contains("abcdefgh"), "{all:?}");
    }

    #[test]
    fn a_blob_at_two_paths_is_judged_at_each() {
        let tmp = tempfile::tempdir().expect("tmp");
        let body = format!("KEY={FIXTURE}\n");
        let (seed, _) = origin_and_clone(tmp.path(), &[("ok.env", body.as_str())]);
        let base = head(&seed);
        // The edited file and a new copy of the same bytes: ok.env alone would pass.
        fs::write(seed.join("ok.env"), format!("{body}x\n")).expect("write");
        fs::write(seed.join("new.env"), format!("{body}x\n")).expect("write");
        sh_git(&seed, &["add", "-A"]);
        sh_git(&seed, &["commit", "--quiet", "-m", "both"]);
        let found = scan(&seed, &base).expect("scan");
        assert_eq!(found.len(), 1, "{found:?}");
    }

    #[test]
    fn a_blob_also_written_to_a_non_utf8_path_is_found() {
        use std::os::unix::ffi::OsStrExt as _;
        let tmp = tempfile::tempdir().expect("tmp");
        let body = format!("KEY={FIXTURE}\n");
        let (seed, _) = origin_and_clone(tmp.path(), &[("ok.env", body.as_str())]);
        let base = head(&seed);
        fs::write(seed.join("ok.env"), format!("{body}x\n")).expect("write");
        let odd = std::ffi::OsStr::from_bytes(b"bad\xff.env");
        fs::write(seed.join(odd), format!("{body}x\n")).expect("write");
        sh_git(&seed, &["add", "-A"]);
        sh_git(&seed, &["commit", "--quiet", "-m", "both"]);
        assert_eq!(scan(&seed, &base).expect("scan").len(), 1);
    }

    #[test]
    fn a_glob_path_on_the_base_is_compared_as_a_literal_name() {
        let tmp = tempfile::tempdir().expect("tmp");
        let body = format!("KEY={FIXTURE}\n");
        let (seed, _) = origin_and_clone(
            tmp.path(),
            &[("*.env", body.as_str()), ("other.env", "nothing\n")],
        );
        let base = head(&seed);
        commit(
            &seed,
            "*.env",
            &format!("{body}x\n"),
            "edit the starred file",
        );
        commit(
            &seed,
            "other.env",
            &format!("{body}y\n"),
            "token into another file",
        );
        let found = scan(&seed, &base).expect("scan");
        let paths: Vec<_> = found.iter().map(|f| f.path.as_deref()).collect();
        assert_eq!(paths, vec![Some("other.env")], "{found:?}");
    }
}
