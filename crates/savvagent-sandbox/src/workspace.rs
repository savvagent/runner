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
//! - handing runner files *to* the slot, it refuses a file (anything but a directory) with a name
//!   outside the tree:
//!   one with more links than the tree has names for it, which could be a second name for a
//!   runner file elsewhere. Links that are all inside the tree are handed over (cargo links each
//!   built binary from `deps/` into its profile directory, and the runner took those back from
//!   the slot after the agent ran). The links are counted in a pass before anything changes
//!   owner, and a count that changed since is refused. Taking files back from the slot, hard links
//!   are expected: with `fs.protected_hardlinks`, a user can link only files it owns or regular,
//!   non-setuid files it can read and write, and inside the sandbox the worktree is a bind mount,
//!   so no link reaches outside it. A runner file linked that way stays the runner's on reclaim
//!   and is refused at the next handover.
//!
//! Callers run it only while no sandboxed command is running for the tree.

use std::collections::HashMap;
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
    let links = if refuse_hard_links {
        Some(links_inside(root, from.0, skip_top)?)
    } else {
        None
    };
    walk(root, from.0, skip_top, &mut |e| {
        let not_dir = FileType::from_raw_mode(e.stat.st_mode) != FileType::Directory;
        if let Some(links) = &links
            && not_dir
            && e.stat.st_nlink > 1
        {
            // Counted before: every link was a name in the tree, and none was added since.
            let counted = links.get(&(e.stat.st_dev, e.stat.st_ino)).copied();
            if counted != Some((e.stat.st_nlink, e.stat.st_nlink)) {
                return Err(io::Error::other(format!(
                    "refusing to hand over {:?}: it has {} hard links, not all of them in the tree",
                    e.name, e.stat.st_nlink
                )));
            }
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

/// Each file (anything but a directory) under `root` owned by `from_uid` with more than one link, by device and
/// inode: its link count and how many names the tree has for it. Refuses one with a name outside
/// the tree (fewer names inside than links).
fn links_inside(
    root: &Path,
    from_uid: u32,
    skip_top: &[&str],
) -> io::Result<HashMap<(u64, u64), (u64, u64)>> {
    let mut links: HashMap<(u64, u64), (u64, u64)> = HashMap::new();
    let mut names: HashMap<(u64, u64), CString> = HashMap::new();
    walk(root, from_uid, skip_top, &mut |e| {
        if FileType::from_raw_mode(e.stat.st_mode) != FileType::Directory && e.stat.st_nlink > 1 {
            let key = (e.stat.st_dev, e.stat.st_ino);
            let seen = links.entry(key).or_insert((e.stat.st_nlink, 0));
            if seen.0 != e.stat.st_nlink {
                return Err(io::Error::other(format!(
                    "{:?} changed while its tree was being walked",
                    e.name
                )));
            }
            seen.1 += 1;
            names.entry(key).or_insert_with(|| e.name.to_owned());
        }
        Ok(())
    })?;
    if let Some((key, (nlink, inside))) = links.iter().find(|(_, (n, inside))| inside < n) {
        return Err(io::Error::other(format!(
            "refusing to hand over {:?}: it has {nlink} hard links, {} of them outside the tree",
            names[key],
            nlink - inside
        )));
    }
    Ok(links)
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

    fn me() -> (u32, u32) {
        (
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        )
    }

    /// AC-2 (RUN-46): a file with a second name outside the tree is refused at handover, before
    /// anything changes owner.
    #[test]
    fn refuses_a_file_linked_from_outside_the_tree_when_handing_over() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().join("wt");
        fs::create_dir_all(root.join("src")).expect("dirs");
        fs::write(tmp.path().join("secret"), "s").expect("secret");
        fs::hard_link(tmp.path().join("secret"), root.join("src/planted")).expect("link");
        // Chowning to ourselves is a permitted no-op, so this exercises only the refusal.
        let err = chown_tree(&root, me(), me(), &[], false, true).expect_err("link refused");
        assert!(err.to_string().contains("outside the tree"), "{err}");
        assert!(err.to_string().contains("planted"), "{err}");
        // A third name inside the tree doesn't hide the one outside.
        fs::hard_link(root.join("src/planted"), root.join("again")).expect("link");
        chown_tree(&root, me(), me(), &[], false, true).expect_err("still refused");
        chown_tree(&root, me(), me(), &[], false, false).expect("allowed when taking back");
    }

    /// AC-1 (RUN-46): cargo's build outputs, linked between `deps/` and the profile directory,
    /// are handed over.
    #[test]
    fn hands_over_files_whose_links_are_all_in_the_tree() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().join("wt");
        let deps = root.join("target/debug/deps");
        fs::create_dir_all(&deps).expect("dirs");
        fs::write(deps.join("savvagent-runner-0123abcd"), "elf").expect("bin");
        fs::hard_link(
            deps.join("savvagent-runner-0123abcd"),
            root.join("target/debug/savvagent-runner"),
        )
        .expect("link");
        fs::write(deps.join("libx-1.rlib"), "rlib").expect("rlib");
        fs::hard_link(
            deps.join("libx-1.rlib"),
            root.join("target/debug/libx.rlib"),
        )
        .expect("l");
        fs::hard_link(deps.join("libx-1.rlib"), root.join("target/libx.rlib")).expect("l");
        chown_tree(&root, me(), me(), &[".git"], true, true).expect("handed over");
    }

    /// A link under a skipped entry (`.git`) is not a name the walk saw: such a file is refused.
    #[test]
    fn a_link_into_a_skipped_entry_counts_as_outside() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().join("wt");
        fs::create_dir_all(root.join(".git")).expect("dirs");
        fs::write(root.join(".git/config"), "c").expect("config");
        fs::hard_link(root.join(".git/config"), root.join("config")).expect("link");
        let err = chown_tree(&root, me(), me(), &[".git"], false, true).expect_err("refused");
        assert!(err.to_string().contains("outside the tree"), "{err}");
    }

    /// Not only regular files: a FIFO linked from outside the tree is refused too.
    #[test]
    fn a_fifo_linked_from_outside_the_tree_is_refused() {
        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path().join("wt");
        fs::create_dir(&root).expect("wt");
        rustix::fs::mknodat(
            CWD,
            tmp.path().join("pipe"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .expect("fifo");
        fs::hard_link(tmp.path().join("pipe"), root.join("pipe")).expect("link");
        let err = chown_tree(&root, me(), me(), &[], false, true).expect_err("refused");
        assert!(err.to_string().contains("outside the tree"), "{err}");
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
