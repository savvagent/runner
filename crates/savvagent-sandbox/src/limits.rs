//! Per-process resource limits for sandboxed commands.
//!
//! The helper's `drop` step sets them as rlimits after switching to the slot's uid and before
//! `exec`, so the command and everything it starts inherit them and can't raise them. They are
//! rlimits rather than a cgroup because a cgroup v2 subtree needs host setup (a delegated, writable
//! cgroup) that an unprivileged runner can't count on. What that means for each limit:
//!
//! - **Memory** is `RLIMIT_DATA`: each process's private writable memory (heap, anonymous
//!   mappings). Address-space reservations don't count, which matters because V8 (Claude Code is a
//!   Node program), Go and the JVM reserve far more than they use, so `RLIMIT_AS` would break
//!   them. It is per process: a sandbox as a whole can use up to `tasks x memory_bytes`, plus its
//!   private tmpfs mounts.
//! - **Tasks** is `RLIMIT_NPROC`: processes and threads of the slot's uid. The limit is checked
//!   against the slot's count in this sandbox's own user namespace, so other sandboxes don't use it
//!   up; the sandbox's own PID 1 and its bridge threads run as namespace root and don't count.
//!   The slot's tasks still count towards the runner user's own `RLIMIT_NPROC` and the runner's
//!   cgroup `pids.max` (systemd's `TasksMax`), so size those for every slot's limit plus the
//!   runner's own threads.
//! - **CPU** is `RLIMIT_CPU`: seconds of CPU time per process, after which the kernel kills it.
//!   Off by default: the request's timeout already bounds wall time, and a per-process CPU cap
//!   would kill a long, legitimate compile.
//!
//! The command is also made the OOM killer's first choice (`oom_score_adj` 1000): with memory
//! bounded per process only, a sandbox under memory pressure must not get the runner killed.
//!
//! Core dumps are always off (`RLIMIT_CORE` 0): a crashing process may hold the model API key, and
//! a core file would land in the slot's tree.

use crate::error::{Error, Result};

/// Default [`ResourceLimits::memory_bytes`]: 8 GiB per process.
pub const DEFAULT_MEMORY_BYTES: u64 = 8 << 30;
/// Default [`ResourceLimits::tasks`]: processes and threads in one sandbox. Enough for a parallel
/// cargo build on a large machine, and small enough that a few slots fit under systemd's default
/// `TasksMax` alongside the runner.
pub const DEFAULT_TASKS: u64 = 1024;

/// Limits applied to every command a sandbox runs. `None` leaves that resource unlimited (as far
/// as the runner's own limits allow).
///
/// The struct is `#[non_exhaustive]`: start from [`ResourceLimits::default`] and assign fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResourceLimits {
    /// Private writable memory per process, in bytes (`RLIMIT_DATA`). Past it, allocations fail.
    pub memory_bytes: Option<u64>,
    /// Processes and threads the slot may have in the sandbox at once (`RLIMIT_NPROC`). Past it,
    /// `fork` and `clone` fail with `EAGAIN`.
    pub tasks: Option<u64>,
    /// CPU seconds per process (`RLIMIT_CPU`). Past it, the process is killed.
    pub cpu_seconds: Option<u64>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            memory_bytes: Some(DEFAULT_MEMORY_BYTES),
            tasks: Some(DEFAULT_TASKS),
            cpu_seconds: None,
        }
    }
}

impl ResourceLimits {
    fn named(&self) -> [(&'static str, &'static str, Option<u64>); 3] {
        [
            ("memory_bytes", "--memory", self.memory_bytes),
            ("tasks", "--tasks", self.tasks),
            ("cpu_seconds", "--cpu", self.cpu_seconds),
        ]
    }

    /// A limit of zero would stop every command before it starts; it is a configuration mistake.
    pub(crate) fn validate(&self) -> Result<()> {
        for (name, _, value) in self.named() {
            if value == Some(0) {
                return Err(Error::Invalid(format!(
                    "resource limit {name} must be at least 1 (use None for no limit)"
                )));
            }
        }
        Ok(())
    }

    /// The helper flags for the limits that are set.
    pub(crate) fn helper_args(&self) -> Vec<String> {
        self.named()
            .into_iter()
            .filter_map(|(_, flag, value)| value.map(|n| [flag.to_string(), n.to_string()]))
            .flatten()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_bound_memory_and_tasks_but_not_cpu() {
        let l = ResourceLimits::default();
        assert_eq!(l.memory_bytes, Some(8 * 1024 * 1024 * 1024));
        assert_eq!(l.tasks, Some(1024));
        assert_eq!(l.cpu_seconds, None);
    }

    #[test]
    fn zero_is_refused() {
        let mut l = ResourceLimits::default();
        assert!(l.validate().is_ok());
        l.tasks = Some(0);
        assert!(matches!(l.validate(), Err(Error::Invalid(m)) if m.contains("tasks")));
    }

    #[test]
    fn only_set_limits_become_flags() {
        let l = ResourceLimits {
            cpu_seconds: Some(5),
            memory_bytes: None,
            ..ResourceLimits::default()
        };
        assert_eq!(l.helper_args(), ["--tasks", "1024", "--cpu", "5"]);
    }
}
