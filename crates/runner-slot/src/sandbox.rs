//! What a repository's sandboxed commands get beyond the defaults: egress hosts, read-only
//! directories (a toolchain under the runner's home), `PATH` entries and variables.
//!
//! These come from the operator's host configuration, which validates them; never from the
//! repository's `runner.toml`, which an agent's branch can edit. Every command of a job (its
//! bootstrap, gates and evidence commands, and the agent) gets the same set, built once per job
//! by [`RepoSandbox::command`] and [`RepoSandbox::env`].

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use savvagent_runner_prepare::SandboxCommand;
use savvagent_sandbox::{DEFAULT_PATH, EgressAllowlist, EnvPolicy};

/// A variable's value: fixed, or a path inside the job's cache directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvValue {
    /// The value as written.
    Literal(String),
    /// `<job cache>/<relative>` (the directory itself when `relative` is empty): the job's
    /// private cache directory, owned by the slot, made before the job's first command and
    /// removed with the job. A tool's cache (`CARGO_HOME`) goes here. It is not the agent's home.
    InJobCache(PathBuf),
}

/// One repository's sandbox settings. The default gives nothing: no egress, nothing exposed.
///
/// Its `Debug` output names the variables but leaves out their values.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RepoSandbox {
    /// Egress rules, in [`EgressAllowlist`] syntax.
    pub egress: Vec<String>,
    /// Absolute directories mounted read-only at the same path.
    pub expose: Vec<PathBuf>,
    /// Directories put in front of the default `PATH`.
    pub path: Vec<PathBuf>,
    /// Variables set for every command.
    pub env: Vec<(String, EnvValue)>,
}

impl std::fmt::Debug for RepoSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names: Vec<&str> = self.env.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("RepoSandbox")
            .field("egress", &self.egress)
            .field("expose", &self.expose)
            .field("path", &self.path)
            .field("env", &names)
            .finish()
    }
}

impl RepoSandbox {
    /// The variables for a job whose cache directory is `job_cache`: `PATH` first when there are entries
    /// (them, then [`DEFAULT_PATH`]), then [`RepoSandbox::env`] in order.
    pub fn env(&self, job_cache: &Path) -> Vec<(String, OsString)> {
        let mut vars = Vec::with_capacity(self.env.len() + 1);
        if !self.path.is_empty() {
            let mut path = OsString::new();
            for dir in &self.path {
                path.push(dir.as_os_str());
                path.push(":");
            }
            path.push(DEFAULT_PATH);
            vars.push(("PATH".to_owned(), path));
        }
        for (name, value) in &self.env {
            let value = match value {
                EnvValue::Literal(text) => OsString::from(text),
                EnvValue::InJobCache(relative) if relative.as_os_str().is_empty() => {
                    job_cache.as_os_str().to_owned()
                }
                EnvValue::InJobCache(relative) => job_cache.join(relative).into_os_string(),
            };
            vars.push((name.clone(), value));
        }
        vars
    }

    /// The egress allowlist. Fails only on a rule the host configuration should have refused.
    pub fn allowlist(&self) -> savvagent_sandbox::Result<EgressAllowlist> {
        self.egress
            .iter()
            .try_fold(EgressAllowlist::new(), |list, rule| list.allow(rule))
    }

    /// What every repository command of a job whose cache directory is `job_cache` runs with.
    pub fn command(&self, job_cache: &Path) -> savvagent_sandbox::Result<SandboxCommand> {
        let env = self
            .env(job_cache)
            .into_iter()
            .fold(EnvPolicy::new(), |policy, (name, value)| {
                policy.set(name, value)
            });
        Ok(SandboxCommand {
            env,
            egress: self.allowlist()?,
            expose: Vec::new(),
            expose_read_only: self.expose.clone(),
            stop: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rust() -> RepoSandbox {
        RepoSandbox {
            egress: vec!["index.crates.io".into(), "static.crates.io".into()],
            expose: vec!["/home/r/.rustup".into(), "/home/r/.cargo/bin".into()],
            path: vec!["/home/r/.cargo/bin".into()],
            env: vec![
                (
                    "RUSTUP_HOME".into(),
                    EnvValue::Literal("/home/r/.rustup".into()),
                ),
                ("CARGO_HOME".into(), EnvValue::InJobCache("cargo".into())),
                ("JOB_CACHE".into(), EnvValue::InJobCache(PathBuf::new())),
            ],
        }
    }

    #[test]
    fn debug_names_the_variables_but_not_their_values() {
        let mut sandbox = rust();
        sandbox.env.push((
            "RUSTFLAGS".into(),
            EnvValue::Literal("-Cdebuginfo=0".into()),
        ));
        let shown = format!("{sandbox:?}");
        assert!(shown.contains("RUSTFLAGS"), "{shown}");
        assert!(!shown.contains("debuginfo"), "{shown}");
    }

    #[test]
    fn the_env_puts_path_first_and_resolves_the_job_cache() {
        let vars = rust().env(Path::new("/slots/1/job-7"));
        let vars: Vec<(String, String)> = vars
            .into_iter()
            .map(|(n, v)| (n, v.to_string_lossy().into_owned()))
            .collect();
        assert_eq!(
            vars,
            [
                ("PATH".into(), format!("/home/r/.cargo/bin:{DEFAULT_PATH}")),
                ("RUSTUP_HOME".into(), "/home/r/.rustup".into()),
                ("CARGO_HOME".into(), "/slots/1/job-7/cargo".into()),
                ("JOB_CACHE".into(), "/slots/1/job-7".into()),
            ]
        );
    }

    #[test]
    fn no_path_entries_leave_path_alone() {
        let sandbox = RepoSandbox {
            path: Vec::new(),
            ..rust()
        };
        let vars = sandbox.env(Path::new("/j"));
        assert!(vars.iter().all(|(n, _)| n != "PATH"));
        assert!(RepoSandbox::default().env(Path::new("/j")).is_empty());
    }

    #[test]
    fn the_command_carries_egress_read_only_exposures_and_env() {
        let command = rust()
            .command(Path::new("/slots/1/job-7"))
            .expect("command");
        assert!(command.egress.allows("index.crates.io", 443));
        assert!(command.egress.allows("static.crates.io", 443));
        assert!(!command.egress.allows("github.com", 443));
        assert!(command.expose.is_empty(), "nothing is exposed writable");
        assert_eq!(
            command.expose_read_only,
            [
                PathBuf::from("/home/r/.rustup"),
                PathBuf::from("/home/r/.cargo/bin")
            ]
        );
        let env = format!("{:?}", command.env);
        for name in ["PATH", "RUSTUP_HOME", "CARGO_HOME"] {
            assert!(env.contains(name), "{name}: {env}");
        }
    }

    #[test]
    fn the_default_is_no_egress_and_nothing_exposed() {
        let command = RepoSandbox::default()
            .command(Path::new("/j"))
            .expect("command");
        assert!(command.egress.is_empty());
        assert!(command.expose_read_only.is_empty() && command.expose.is_empty());
    }

    #[test]
    fn a_bad_rule_is_an_error_not_a_wider_list() {
        let sandbox = RepoSandbox {
            egress: vec!["a b".into()],
            ..RepoSandbox::default()
        };
        assert!(sandbox.command(Path::new("/j")).is_err());
    }
}
