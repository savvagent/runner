//! Filesystem work inside a worktree the agent controls.
//!
//! Every operation starts from a descriptor of the worktree root and walks to its target one
//! component at a time with `openat(O_NOFOLLOW | O_DIRECTORY)`, so a symlink (or a file) planted
//! where a directory should be is an error, never followed: nothing here can read or write
//! outside the tree. Files are hashed through `O_NOFOLLOW | O_NONBLOCK` descriptors and checked
//! with `fstat` after opening, so a FIFO can't block a poll and a swapped entry is seen as what it
//! is. Existing entries are never opened for writing: a restore writes a fresh temporary file
//! (`O_CREAT | O_EXCL`) in the parent and renames it over the entry, so a hard link the agent made
//! to some other file is replaced, not written through.

use std::ffi::{CStr, CString};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering};

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags};
use sha2::{Digest, Sha256};

use crate::path::RepoPath;

/// How much of a file the fingerprint hashes.
pub(crate) const MAX_HASH_BYTES: u64 = 8 << 20;
/// How deep a directory removal may go.
const MAX_REMOVE_DEPTH: usize = 256;
/// How many entries the `.git` search visits before giving up.
pub(crate) const MAX_WALK_ENTRIES: usize = 2_000_000;

fn cstr(name: &str) -> io::Result<CString> {
    CString::new(name).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in name"))
}

fn open_dir_at(dir: impl AsFd, name: &CStr) -> io::Result<OwnedFd> {
    Ok(rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// The worktree root, refused if it is itself a symlink.
pub(crate) fn open_root(root: &Path) -> io::Result<OwnedFd> {
    Ok(rustix::fs::openat(
        CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// The directory holding `path`'s last component, and that component. `Ok(None)` when a parent
/// doesn't exist and `create` is false; with `create`, missing parents are made (0755).
pub(crate) fn open_parent(
    root: &OwnedFd,
    path: &RepoPath,
    create: bool,
) -> io::Result<Option<(OwnedFd, CString)>> {
    let mut parts: Vec<&str> = path.components().collect();
    let leaf = cstr(parts.pop().unwrap_or_default())?;
    let mut dir = rustix::fs::openat(
        root,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    for part in parts {
        let name = cstr(part)?;
        dir = match open_dir_at(&dir, &name) {
            Ok(fd) => fd,
            Err(err) if err.kind() == io::ErrorKind::NotFound && create => {
                rustix::fs::mkdirat(&dir, &name, Mode::from_raw_mode(0o755))?;
                open_dir_at(&dir, &name)?
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
    }
    Ok(Some((dir, leaf)))
}

/// What the fingerprint records for one listed path: for a regular file its size and the hash of
/// its first [`MAX_HASH_BYTES`]; for a symlink its target; otherwise only its type. `None` when it
/// doesn't exist (deleted).
pub(crate) fn digest_entry(root: &OwnedFd, path: &RepoPath) -> io::Result<Option<[u8; 32]>> {
    let Some((dir, leaf)) = open_parent(root, path, false)? else {
        return Ok(None);
    };
    let stat = match rustix::fs::statat(&dir, &leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let mut hasher = Sha256::new();
    match FileType::from_raw_mode(stat.st_mode) {
        FileType::RegularFile => {
            let fd = rustix::fs::openat(
                &dir,
                &leaf,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let opened = rustix::fs::fstat(&fd)?;
            if FileType::from_raw_mode(opened.st_mode) != FileType::RegularFile {
                // Swapped since the stat: record the type, read nothing.
                hasher.update(b"swapped");
            } else {
                hasher.update(b"file");
                hasher.update(opened.st_size.to_le_bytes());
                hasher.update(opened.st_mode.to_le_bytes());
                let mut file = std::fs::File::from(fd).take(MAX_HASH_BYTES);
                let mut buf = [0u8; 64 * 1024];
                loop {
                    let n = file.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    hasher.update(&buf[..n]);
                }
            }
        }
        FileType::Symlink => {
            hasher.update(b"link");
            hasher.update(rustix::fs::readlinkat(&dir, &leaf, Vec::new())?.as_bytes());
        }
        other => hasher.update(format!("{other:?}").as_bytes()),
    }
    Ok(Some(hasher.finalize().into()))
}

/// Removes `name` in `dir`, recursively for a directory, never following a symlink. A missing
/// entry is fine.
pub(crate) fn remove_entry(dir: &OwnedFd, name: &CStr) -> io::Result<()> {
    remove_entry_at(dir, name, 0)
}

fn remove_entry_at(dir: &OwnedFd, name: &CStr, depth: usize) -> io::Result<()> {
    let stat = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(rustix::io::Errno::NOENT) => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return Ok(rustix::fs::unlinkat(dir, name, AtFlags::empty())?);
    }
    if depth >= MAX_REMOVE_DEPTH {
        return Err(io::Error::other("directory tree too deep to remove"));
    }
    let child = open_dir_at(dir, name)?;
    let mut names = Vec::new();
    for entry in Dir::read_from(&child)? {
        let entry = entry?;
        let n = entry.file_name();
        if n != c"." && n != c".." {
            names.push(n.to_owned());
        }
    }
    for n in names {
        remove_entry_at(&child, &n, depth + 1)?;
    }
    Ok(rustix::fs::unlinkat(dir, name, AtFlags::REMOVEDIR)?)
}

/// A temporary name in the same directory, unlikely to collide; created with `O_EXCL` (or by
/// `symlinkat`, which fails on an existing name), so a collision is an error, never a reuse.
fn temp_name() -> io::Result<CString> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    cstr(&format!(
        ".savvagent-revert-{}-{}-{nanos}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Moves `tmp` over `name` in `dir`, removing a directory in the way first. On failure `tmp` is
/// removed.
fn replace_with(dir: &OwnedFd, tmp: &CStr, name: &CStr) -> io::Result<()> {
    let result = (|| {
        if let Ok(stat) = rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW)
            && FileType::from_raw_mode(stat.st_mode) == FileType::Directory
        {
            remove_entry(dir, name)?;
        }
        Ok(rustix::fs::renameat(dir, tmp, dir, name)?)
    })();
    if result.is_err() {
        let _ = rustix::fs::unlinkat(dir, tmp, AtFlags::empty());
    }
    result
}

/// Puts a regular file with `contents` at `name` in `dir`, mode 0755 when `executable`, else
/// 0644.
pub(crate) fn restore_file(
    dir: &OwnedFd,
    name: &CStr,
    contents: &[u8],
    executable: bool,
) -> io::Result<()> {
    let tmp = temp_name()?;
    let fd = rustix::fs::openat(
        dir,
        &tmp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o600),
    )?;
    let written = (|| {
        let mode = if executable { 0o755 } else { 0o644 };
        rustix::fs::fchmod(&fd, Mode::from_raw_mode(mode))?;
        let mut file = std::fs::File::from(fd);
        file.write_all(contents)?;
        file.flush()
    })();
    if let Err(err) = written {
        let _ = rustix::fs::unlinkat(dir, &tmp, AtFlags::empty());
        return Err(err);
    }
    replace_with(dir, &tmp, name)
}

/// Puts a symlink to `target` at `name` in `dir`.
pub(crate) fn restore_symlink(dir: &OwnedFd, name: &CStr, target: &[u8]) -> io::Result<()> {
    let tmp = temp_name()?;
    let target = CString::new(target)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "NUL in symlink target"))?;
    rustix::fs::symlinkat(&target, dir, &tmp)?;
    replace_with(dir, &tmp, name)
}

/// Every entry named `.git` below the root, as repo-relative paths, except the root's own. Never
/// follows symlinks or leaves the root's filesystem, and doesn't descend into a `.git` it finds.
/// Over [`MAX_WALK_ENTRIES`] entries is an error.
pub(crate) fn find_git_entries(root: &OwnedFd) -> io::Result<Vec<String>> {
    let root_dev = rustix::fs::fstat(root)?.st_dev;
    let mut found = Vec::new();
    let mut visited = 0usize;
    // Directories are opened when popped, so open descriptors stay bounded by depth, not width.
    let mut stack: Vec<(Rc<OwnedFd>, CString, String, usize)> = Vec::new();
    let top = Rc::new(rustix::fs::openat(
        root,
        c".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    let mut current: Option<(Rc<OwnedFd>, String, usize)> = Some((top, String::new(), 0));
    loop {
        let (dir, rel, depth) = if let Some(c) = current.take() {
            c
        } else if let Some((parent, name, rel, depth)) = stack.pop() {
            let fd = open_dir_at(&*parent, &name)?;
            if rustix::fs::fstat(&fd)?.st_dev != root_dev {
                continue;
            }
            (Rc::new(fd), rel, depth)
        } else {
            break;
        };
        if depth >= MAX_REMOVE_DEPTH {
            return Err(io::Error::other(
                "directory tree too deep to search for .git",
            ));
        }
        for entry in Dir::read_from(&*dir)? {
            let entry = entry?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            visited += 1;
            if visited > MAX_WALK_ENTRIES {
                return Err(io::Error::other("too many entries to search for .git"));
            }
            let Ok(text) = name.to_str() else {
                // Not UTF-8: git can't have listed it either; it is caught as a path error if
                // it ever reaches a diff.
                continue;
            };
            let child_rel = if rel.is_empty() {
                text.to_owned()
            } else {
                format!("{rel}/{text}")
            };
            if text == ".git" {
                if !rel.is_empty() {
                    found.push(child_rel);
                }
                continue;
            }
            let is_dir = match entry.file_type() {
                FileType::Directory => true,
                FileType::Unknown => {
                    let st = rustix::fs::statat(&*dir, name, AtFlags::SYMLINK_NOFOLLOW)?;
                    FileType::from_raw_mode(st.st_mode) == FileType::Directory
                }
                _ => false,
            };
            if is_dir {
                stack.push((Rc::clone(&dir), name.to_owned(), child_rel, depth + 1));
            }
        }
    }
    found.sort();
    Ok(found)
}
