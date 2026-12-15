//! `ExecutorWorkshop::worktree_owner` against real slot uids and gids (RUN-68): trees handed to a
//! slot through its real sandbox, asked of that slot and of another.
//!
//! These need the sandbox host setup (README, "Sandbox host setup") and the
//! `savvagent-sandbox-helper` binary, which `cargo build --workspace` builds. The runner's own
//! gates run inside its sandbox, which has no nested user namespaces, so every test here is
//! ignored there; `just test` (and so `just ci`) runs them on the host with `--ignored`. Where the
//! setup is missing they fail with the reason; they never skip.
//!
//! Every slot-owned tree is taken back before its tempdir goes, so nothing slot-owned is left
//! in `/tmp`.

use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use savvagent_runner_slot::{ExecutorWorkshop, TreeOwner, Workshop};
use savvagent_sandbox::{Executor, SandboxConfig, SubordinateIds};

/// The helper binary, built into the target directory (`target/<profile>/`) when the whole
/// workspace is built. The test binary sits below it: in `deps/`, or deeper under cargo's newer
/// build-dir layout, so look in each ancestor.
fn helper() -> PathBuf {
    let exe = std::env::current_exe().expect("current exe");
    exe.ancestors()
        .skip(1)
        .map(|dir| dir.join("savvagent-sandbox-helper"))
        .find(|path| path.is_file())
        .unwrap_or_else(|| {
            panic!(
                "no savvagent-sandbox-helper above {}: build the workspace first \
                 (`cargo build --workspace`)",
                exe.display()
            )
        })
}

/// A slot's real workshop, with its own home and runtime directories under `root`.
fn workshop(root: &Path, slot_index: u32) -> ExecutorWorkshop {
    let base = root.join(format!("slot-{slot_index}"));
    let runtime = base.join("runtime");
    let home = base.join("home");
    fs::create_dir_all(&runtime).expect("runtime");
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700)).expect("chmod runtime");
    fs::create_dir_all(&home).expect("home");
    let ids =
        SubordinateIds::for_current_user().expect("subordinate ids (README: Sandbox host setup)");
    let slot = ids.slot(slot_index).expect("slot ids");
    let config = SandboxConfig::new(slot, home, helper(), runtime);
    let exec = Executor::new(config).expect("executor (README: Sandbox host setup)");
    ExecutorWorkshop::new(Arc::new(exec))
}

/// Two slots' workshops and a tempdir for trees. `Drop` takes back every tree handed to slot 2
/// (deepest first) before the tempdir is removed.
struct Host {
    tmp: tempfile::TempDir,
    slot1: ExecutorWorkshop,
    slot2: ExecutorWorkshop,
    handed: Vec<PathBuf>,
}

impl Host {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = fs::canonicalize(tmp.path()).expect("canonical");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).expect("chmod root");
        let slot1 = workshop(&root, 1);
        let slot2 = workshop(&root, 2);
        Self {
            tmp,
            slot1,
            slot2,
            handed: Vec::new(),
        }
    }

    fn root(&self) -> PathBuf {
        fs::canonicalize(self.tmp.path()).expect("canonical")
    }

    /// A runner-owned directory `name` under the root, holding `a/b/file` and `top`.
    fn tree(&self, name: &str) -> PathBuf {
        let tree = self.root().join(name);
        fs::create_dir_all(tree.join("a/b")).expect("dirs");
        fs::write(tree.join("a/b/file"), "x").expect("write");
        fs::write(tree.join("top"), "x").expect("write");
        tree
    }

    /// Hands `path` to slot 2 through its workshop's real handoff, as prepare does.
    /// Recorded first, so a handoff that fails partway is still taken back.
    fn hand_to_slot2(&mut self, path: &Path) {
        self.handed.push(path.to_path_buf());
        self.slot2
            .handoff()
            .hand_over(path)
            .expect("hand over to slot 2");
    }

    fn owners(&self, tree: &Path) -> (TreeOwner, TreeOwner) {
        let never = || false;
        (
            self.slot1
                .worktree_owner(tree, &never)
                .expect("slot 1 walk"),
            self.slot2
                .worktree_owner(tree, &never)
                .expect("slot 2 walk"),
        )
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let handoff = self.slot2.handoff();
        for path in self.handed.iter().rev() {
            // Never panic here: a test already unwinding would abort.
            if let Err(err) = handoff.reclaim(path) {
                eprintln!("could not take {} back from slot 2: {err}", path.display());
            }
        }
    }
}

fn slot2_uid(host: &Host) -> u32 {
    host.slot2.executor().config().slot.uid
}

/// AC-1: a tree handed to slot 2 is slot 2's (its root carries slot 2's group) and, to slot 1,
/// someone else's.
#[test]
#[ignore = "sandbox host: needs user namespaces and subordinate ids; `just test` runs it"]
fn a_tree_handed_to_slot_2_is_slot_2s_and_not_slot_1s() {
    let mut host = Host::new();
    let tree = host.tree("handed");
    host.hand_to_slot2(&tree);
    assert_eq!(
        fs::symlink_metadata(tree.join("top")).expect("meta").uid(),
        slot2_uid(&host),
        "the handoff gave the entries to slot 2"
    );

    let (slot1, slot2) = host.owners(&tree);

    assert_eq!(slot2, TreeOwner::ThisSlot);
    assert_eq!(slot1, TreeOwner::Other);
}

/// AC-1, by the root alone: an empty directory handed to slot 2 has no entry of slot 2's uid,
/// so only its root's group (slot 2's) makes it slot 2's. To slot 1 nothing in it is anyone
/// else's: it is the runner's.
#[test]
#[ignore = "sandbox host: needs user namespaces and subordinate ids; `just test` runs it"]
fn an_empty_tree_handed_to_slot_2_is_slot_2s_by_its_roots_group() {
    let mut host = Host::new();
    let tree = host.root().join("empty");
    fs::create_dir(&tree).expect("dir");
    host.hand_to_slot2(&tree);
    let root = fs::metadata(&tree).expect("meta");
    assert_eq!(root.uid(), rustix::process::getuid().as_raw());
    assert_eq!(root.gid(), host.slot2.executor().config().slot.gid);

    let (slot1, slot2) = host.owners(&tree);

    assert_eq!(slot2, TreeOwner::ThisSlot);
    assert_eq!(slot1, TreeOwner::Runner);
}

/// AC-2: a runner-owned tree with one file deep inside owned by slot 2's uid is slot 2's, and to
/// slot 1 someone else's: the walk finds the entry below a root that is wholly the runner's.
#[test]
#[ignore = "sandbox host: needs user namespaces and subordinate ids; `just test` runs it"]
fn a_tree_with_one_deep_entry_of_slot_2_is_slot_2s_and_not_slot_1s() {
    let mut host = Host::new();
    let tree = host.tree("deep");
    // Only `a/b`'s contents become slot 2's: `a/b` itself, `a`, `top` and the root stay the
    // runner's, with the runner's group at the root.
    host.hand_to_slot2(&tree.join("a/b"));
    let me = rustix::process::getuid().as_raw();
    let root = fs::metadata(&tree).expect("meta");
    assert_eq!(root.uid(), me, "the root is the runner's");
    assert_ne!(root.gid(), host.slot2.executor().config().slot.gid);
    assert_eq!(
        fs::metadata(tree.join("a/b/file")).expect("meta").uid(),
        slot2_uid(&host)
    );

    let (slot1, slot2) = host.owners(&tree);

    assert_eq!(slot2, TreeOwner::ThisSlot);
    assert_eq!(slot1, TreeOwner::Other);
}

/// AC-3: a tree wholly the runner's is the runner's to both slots, and the walk follows no
/// symlink: neither one to `/` (root-owned entries) nor one to a directory handed to slot 2,
/// either of which would change the answer if followed.
#[test]
#[ignore = "sandbox host: needs user namespaces and subordinate ids; `just test` runs it"]
fn a_tree_wholly_the_runners_is_the_runners_and_its_symlinks_are_not_followed() {
    let mut host = Host::new();
    let elsewhere = host.tree("slot-2s");
    host.hand_to_slot2(&elsewhere);
    let tree = host.tree("mine");
    std::os::unix::fs::symlink("/", tree.join("a/up")).expect("symlink to /");
    std::os::unix::fs::symlink(&elsewhere, tree.join("a/b/theirs")).expect("symlink to slot 2's");

    let (slot1, slot2) = host.owners(&tree);

    assert_eq!(slot1, TreeOwner::Runner);
    assert_eq!(slot2, TreeOwner::Runner);
}

/// AC-4: a stop asked for during the walk of a non-empty runner-owned tree ends it with an
/// `Interrupted` error.
#[test]
#[ignore = "sandbox host: needs user namespaces and subordinate ids; `just test` runs it"]
fn a_stop_during_the_walk_ends_it_interrupted() {
    let host = Host::new();
    let tree = host.tree("stopped");

    for workshop in [&host.slot1, &host.slot2] {
        let err = workshop
            .worktree_owner(&tree, &|| true)
            .expect_err("the walk is stopped");
        assert_eq!(err.kind(), ErrorKind::Interrupted, "{err}");
    }
}
