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
//! Matching is on raw bytes only: a secret that is encoded (base64, say), split or compressed
//! inside a file passes, so an empty result means "no known secret in plain sight", not "no
//! secret". Token shapes match anywhere in raw objects, so a file that holds a sample key (a test
//! of a redactor, say) is a finding too; that is for the human to judge.

use std::path::Path;
use std::time::{Duration, Instant};

use savvagent_run_store::redact::SecretKind;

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
/// docs. `find` says whether bytes hold a secret (normally `Run::find_secret`). An empty result
/// means clean; anything else, or an error, means do not push.
pub fn scan_push(
    repo: &Path,
    head: &str,
    exclude: &[&str],
    find: &dyn Fn(&[u8]) -> Option<SecretKind>,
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
            if let Some(secret) = find(content) {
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
        scan_push(dir, &head(dir), &[base], &|b| r.find(b))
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
        let all = scan_push(&seed, &head(&seed), &[], &|b| r.find(b)).expect("scan");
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
            let res = scan_push(&seed, head_arg, &exclude, &|b| r.find(b));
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
}
