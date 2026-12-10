//! Ownership walks over a workspace tree, run by the helper as namespace root.
//!
//! The slot writes the worktree, so the runner hands it over before a command runs and takes it
//! back afterwards to stage and commit. The walk runs with namespace-root privileges over a tree
//! the slot may have written, so it must not be steerable:
//!
//! - it never follows a symlink: entries are examined with `AT_SYMLINK_NOFOLLOW` and directories
//!   opened relative to their parent with `O_NOFOLLOW | O_DIRECTORY`, so a planted link can't
//!   point the walk (or a chown) at a runner file elsewhere;
//! - it stays on the root's filesystem;
//! - it only touches entries owned by the `from` owner;
//! - handing runner files *to* the slot, it refuses a regular file with more than one link, which
//!   could be a second name for a runner file outside the tree. Taking files back from the slot,
//!   hard links are expected (cargo links build outputs) and can only join slot-owned files,
//!   because `fs.protected_hardlinks` stops a user linking files it doesn't own.
//!
//! Callers run it only while no sandboxed command is running for the tree.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::rc::Rc;

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, Stat};

fn open_dir_at(dir: impl AsFd, name: &CStr) -> io::Result<OwnedFd> {
    Ok(rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// What [`walk`] found at one entry.
pub(crate) struct Entry<'a> {
    pub dir: &'a OwnedFd,
    pub name: &'a CStr,
    pub stat: &'a Stat,
}

/// Visit every entry under `root` owned by uid `from_uid`, depth first, never following symlinks
/// or crossing filesystems. `skip_top` names entries directly under `root` to leave alone
/// entirely (`.git`). The root itself is not visited.
pub(crate) fn walk(
    root: &Path,
    from_uid: u32,
    skip_top: &[&str],
    visit: &mut dyn FnMut(Entry<'_>) -> io::Result<()>,
) -> io::Result<()> {
    let root_fd = rustix::fs::openat(
        CWD,
        root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let root_dev = rustix::fs::fstat(&root_fd)?.st_dev;
    // Directories are opened when popped, not when found, so open descriptors stay bounded by
    // the tree's depth rather than its width (a wide `node_modules` would otherwise hit EMFILE).
    // A pending entry holds only its parent's descriptor and its own name.
    let mut stack: Vec<(Rc<OwnedFd>, CString, u64)> = Vec::new();
    let mut current: Option<(Rc<OwnedFd>, bool)> = Some((Rc::new(root_fd), true));
    loop {
        let (dir_fd, is_root) = if let Some(root) = current.take() {
            root
        } else if let Some((parent, name, ino)) = stack.pop() {
            // Opened with O_NOFOLLOW: a directory swapped for a symlink since it was found is an
            // error, never followed.
            let fd = open_dir_at(&*parent, &name)?;
            // The tree must not have changed under the walk: the directory opened is the one that
            // was examined (the visit may already have changed its owner).
            let st = rustix::fs::fstat(&fd)?;
            if st.st_dev != root_dev || st.st_ino != ino {
                return Err(io::Error::other(format!(
                    "{name:?} changed while its tree was being walked"
                )));
            }
            (Rc::new(fd), false)
        } else {
            break;
        };
        let mut dir = Dir::read_from(&*dir_fd)?;
        while let Some(entry) = dir.read() {
            let entry = entry?;
            let name = entry.file_name();
            let bytes = name.to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            if is_root && skip_top.iter().any(|s| s.as_bytes() == bytes) {
                continue;
            }
            let stat = rustix::fs::statat(&*dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
            if stat.st_dev != root_dev || stat.st_uid != from_uid {
                continue;
            }
            visit(Entry {
                dir: &dir_fd,
                name,
                stat: &stat,
            })?;
            if FileType::from_raw_mode(stat.st_mode) == FileType::Directory {
                stack.push((Rc::clone(&dir_fd), name.to_owned(), stat.st_ino));
            }
        }
    }
    Ok(())
}

/// Change the owner of every entry under `root` owned by `from` to `to`, as described in the
/// module docs. With `include_root`, the root directory too.
pub(crate) fn chown_tree(
    root: &Path,
    from: (u32, u32),
    to: (u32, u32),
    skip_top: &[&str],
    include_root: bool,
    refuse_hard_links: bool,
) -> io::Result<()> {
    let to_uid = rustix::fs::Uid::from_raw(to.0);
    let to_gid = rustix::fs::Gid::from_raw(to.1);
    walk(root, from.0, skip_top, &mut |e| {
        let is_file = FileType::from_raw_mode(e.stat.st_mode) == FileType::RegularFile;
        if refuse_hard_links && is_file && e.stat.st_nlink > 1 {
            return Err(io::Error::other(format!(
                "refusing to hand over {:?}: it has {} hard links",
                e.name, e.stat.st_nlink
            )));
        }
        rustix::fs::chownat(
            e.dir,
            e.name,
            Some(to_uid),
            Some(to_gid),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        Ok(())
    })?;
    if include_root {
        let st = rustix::fs::statat(CWD, root, AtFlags::SYMLINK_NOFOLLOW)?;
        if st.st_uid == from.0 {
            rustix::fs::chownat(
                CWD,
                root,
                Some(to_uid),
                Some(to_gid),
                AtFlags::SYMLINK_NOFOLLOW,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn visited(root: &Path, skip: &[&str]) -> Vec<String> {
        let uid = rustix::process::getuid().as_raw();
        let mut names = Vec::new();
        walk(root, uid, skip, &mut |e| {
            names.push(e.name.to_string_lossy().into_owned());
            Ok(())
        })
        .expect("walk");
        names.sort();
        names
    }

    #[test]
    fn walks_the_tree_without_following_symlinks_or_entering_skipped_entries() {
        let outside = tempfile::tempdir().expect("outside");
        fs::write(outside.path().join("secret"), "s").expect("secret");
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path();
        fs::create_dir_all(root.join("src/nested")).expect("dirs");
        fs::write(root.join("src/nested/a.rs"), "a").expect("a");
        fs::create_dir(root.join(".git")).expect(".git");
        fs::write(root.join(".git/config"), "c").expect("config");
        symlink(outside.path(), root.join("link")).expect("link");

        let names = visited(root, &[".git"]);
        assert_eq!(names, vec!["a.rs", "link", "nested", "src"]);
        assert!(!names.contains(&"secret".to_string()));
        assert!(!names.contains(&"config".to_string()));
    }

    #[test]
    fn refuses_hard_linked_files_when_handing_over() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path();
        fs::write(root.join("a"), "a").expect("a");
        fs::hard_link(root.join("a"), root.join("b")).expect("link");
        let me = (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        );
        // Chowning to ourselves is a permitted no-op, so this exercises only the refusal.
        let err = chown_tree(root, me, me, &[], false, true).expect_err("hard link refused");
        assert!(err.to_string().contains("hard links"), "{err}");
        chown_tree(root, me, me, &[], false, false).expect("allowed when taking back");
    }

    #[test]
    fn wide_trees_do_not_exhaust_file_descriptors() {
        let tmp = tempfile::tempdir().expect("tmp");
        for i in 0..3000 {
            fs::create_dir(tmp.path().join(format!("d{i}"))).expect("dir");
        }
        let open_fds = || {
            fs::read_dir("/proc/self/fd")
                .map(|d| d.count())
                .unwrap_or(0)
        };
        let baseline = open_fds();
        let mut peak = 0;
        let mut count = 0;
        let uid = rustix::process::getuid().as_raw();
        walk(tmp.path(), uid, &[], &mut |_| {
            count += 1;
            if count % 100 == 0 {
                peak = peak.max(open_fds());
            }
            Ok(())
        })
        .expect("walk");
        assert_eq!(count, 3000);
        // Other tests run in parallel and open descriptors too; 3000 siblings must not add 3000.
        assert!(peak < baseline + 1000, "peak {peak} vs baseline {baseline}");
    }

    #[test]
    fn a_symlinked_root_is_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        fs::create_dir(tmp.path().join("real")).expect("real");
        symlink(tmp.path().join("real"), tmp.path().join("alias")).expect("alias");
        let uid = rustix::process::getuid().as_raw();
        assert!(walk(&tmp.path().join("alias"), uid, &[], &mut |_| Ok(())).is_err());
    }
}
