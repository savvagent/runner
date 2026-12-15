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

/// `CARGO_HOME` under the job cache when the host configuration sets none.
pub const DEFAULT_CARGO_HOME: &str = "cargo";

/// The variables that make cargo run a program around rustc. Empty, cargo runs none.
pub const RUSTC_WRAPPERS: &[&str] = &[
    "RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
];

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

    /// The cargo variables the bootstrap, the gates and evidence commands get unless the host
    /// configuration sets them, so nothing written outside the job cache steers them:
    /// `CARGO_HOME` in the job cache (else cargo reads `$HOME/.cargo/config.toml` from the slot's
    /// home, which outlives the job and the agent can write), and the rustc wrappers empty
    /// (cargo then runs no wrapper, whatever a configuration file asks for).
    pub fn cargo_defaults(&self, job_cache: &Path) -> Vec<(String, OsString)> {
        let set = |name: &str| self.env.iter().any(|(n, _)| n == name);
        let mut vars = Vec::new();
        if !set("CARGO_HOME") {
            vars.push((
                "CARGO_HOME".to_owned(),
                job_cache.join(DEFAULT_CARGO_HOME).into_os_string(),
            ));
        }
        for name in RUSTC_WRAPPERS {
            if !set(name) {
                vars.push(((*name).to_owned(), OsString::new()));
            }
        }
        vars
    }

    /// The job's `CARGO_HOME` relative to its cache directory: the host configuration's
    /// `{job_cache}/<path>`, else [`DEFAULT_CARGO_HOME`]. `None` when it is a fixed path outside
    /// the job cache.
    pub fn cargo_home_in_job_cache(&self) -> Option<PathBuf> {
        match self.env.iter().find(|(name, _)| name == "CARGO_HOME") {
            None => Some(PathBuf::from(DEFAULT_CARGO_HOME)),
            Some((_, EnvValue::InJobCache(relative))) => Some(relative.clone()),
            Some((_, EnvValue::Literal(_))) => None,
        }
    }

    /// The egress allowlist. Fails only on a rule the host configuration should have refused.
    pub fn allowlist(&self) -> savvagent_sandbox::Result<EgressAllowlist> {
        self.egress
            .iter()
            .try_fold(EgressAllowlist::new(), |list, rule| list.allow(rule))
    }

    /// What every repository command of a job whose cache directory is `job_cache` runs with:
    /// [`RepoSandbox::env`], then [`RepoSandbox::cargo_defaults`] for what it leaves unset.
    pub fn command(&self, job_cache: &Path) -> savvagent_sandbox::Result<SandboxCommand> {
        let env = self
            .env(job_cache)
            .into_iter()
            .chain(self.cargo_defaults(job_cache))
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
    use std::process::{Command, Output};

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

    /// The real cargo, run as a gate would be: the runner's environment without any cargo or
    /// rustc variable, `HOME` set to the slot's `home`, then `vars`, in `dir`. Toolchain lookup
    /// keeps working: the cargo that built this test runs (no rustup lookup from `dir`), with
    /// its own rustc, and `RUSTUP_HOME` stays the runner's.
    fn cargo(dir: &Path, home: &Path, vars: &[(String, OsString)], args: &[&str]) -> Output {
        let rustup_home = std::env::var_os("RUSTUP_HOME").unwrap_or_else(|| {
            let home = std::env::var_os("HOME").expect("the test's HOME");
            Path::new(&home).join(".rustup").into_os_string()
        });
        let cargo = Path::new(env!("CARGO"));
        let mut cmd = Command::new(cargo);
        for (name, _) in std::env::vars_os() {
            let name = name.to_string_lossy();
            if name.starts_with("CARGO") || name.starts_with("RUSTC") {
                cmd.env_remove(&*name);
            }
        }
        let rustc = cargo.with_file_name("rustc");
        if rustc.is_file() {
            cmd.env("RUSTC", rustc);
        }
        cmd.current_dir(dir)
            .env("HOME", home)
            .env("RUSTUP_HOME", rustup_home)
            .envs(vars.iter().map(|(n, v)| (n, v)))
            .args(args)
            .output()
            .expect("run cargo")
    }

    /// The defaults for a repository whose host configuration sets none of them.
    fn bare() -> RepoSandbox {
        RepoSandbox {
            env: vec![(
                "RUSTUP_HOME".into(),
                EnvValue::Literal("/home/r/.rustup".into()),
            )],
            ..RepoSandbox::default()
        }
    }

    fn names(vars: &[(String, OsString)]) -> Vec<&str> {
        vars.iter().map(|(n, _)| n.as_str()).collect()
    }

    /// AC-2: with no `CARGO_HOME` in the host configuration, the gates get one in the job
    /// cache, so cargo does not read `$HOME/.cargo/config.toml` from the slot's home. Shown
    /// with the real cargo: an alias defined there resolves without the default, not with it.
    #[test]
    fn gates_do_not_read_the_slot_homes_cargo_config() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("slot-home");
        let job_cache = tmp.path().join("job-1.cache");
        let dir = tmp.path().join("wt");
        for d in [&home.join(".cargo"), &job_cache, &dir] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        std::fs::write(
            home.join(".cargo/config.toml"),
            "[alias]\nslot-home-probe = \"version\"\n",
        )
        .expect("planted config");

        let defaults = bare().cargo_defaults(&job_cache);
        assert_eq!(
            defaults.first(),
            Some(&(
                "CARGO_HOME".to_owned(),
                job_cache.join("cargo").into_os_string()
            ))
        );
        let env = format!("{:?}", bare().command(&job_cache).expect("command").env);
        assert!(env.contains("CARGO_HOME"), "{env}");

        let without = cargo(&dir, &home, &[], &["slot-home-probe"]);
        assert!(
            without.status.success(),
            "the planted alias works when cargo reads the slot home: {}",
            String::from_utf8_lossy(&without.stderr)
        );
        let with = cargo(&dir, &home, &defaults, &["slot-home-probe"]);
        assert!(
            !with.status.success(),
            "the slot home's config was read: {}",
            String::from_utf8_lossy(&with.stdout)
        );
        assert!(
            String::from_utf8_lossy(&with.stderr).contains("no such command"),
            "{}",
            String::from_utf8_lossy(&with.stderr)
        );
    }

    /// AC-3: the gates get `RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER` and
    /// `RUSTC_WORKSPACE_WRAPPER` empty unless the host configuration sets them (then its value
    /// stands). Shown with the real cargo: a wrapper a configuration file names breaks the build
    /// without them and is not run with them.
    #[test]
    fn gates_clear_the_rustc_wrappers_unless_the_host_sets_them() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = tmp.path().join("slot-home");
        let job_cache = tmp.path().join("job-1.cache");
        let dir = tmp.path().join("wt");
        for d in [&home, &job_cache, &dir.join("src"), &dir.join(".cargo")] {
            std::fs::create_dir_all(d).expect("mkdir");
        }
        std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[workspace]\n",
        )
        .expect("manifest");
        std::fs::write(dir.join("src/lib.rs"), "pub fn probe() {}\n").expect("lib");
        std::fs::write(
            dir.join(".cargo/config.toml"),
            "[build]\nrustc-wrapper = \"/nonexistent/wrapper\"\n\
             rustc-workspace-wrapper = \"/nonexistent/wrapper\"\n",
        )
        .expect("planted config");

        let defaults = bare().cargo_defaults(&job_cache);
        for name in RUSTC_WRAPPERS {
            assert!(
                defaults.contains(&((*name).to_owned(), OsString::new())),
                "{name} cleared: {defaults:?}"
            );
        }
        let env = format!("{:?}", bare().command(&job_cache).expect("command").env);
        for name in RUSTC_WRAPPERS {
            assert!(env.contains(name), "{name}: {env}");
        }

        let args = ["check", "--offline", "--quiet"];
        let cargo_home = [(
            "CARGO_HOME".to_owned(),
            job_cache.join("cargo").into_os_string(),
        )];
        let without = cargo(&dir, &home, &cargo_home, &args);
        assert!(
            !without.status.success(),
            "the planted wrapper is used without the defaults"
        );
        let with = cargo(&dir, &home, &defaults, &args);
        assert!(
            with.status.success(),
            "the planted wrapper still ran: {}",
            String::from_utf8_lossy(&with.stderr)
        );

        // A host configuration that sets them keeps its values, and CARGO_HOME its own.
        let mut host = bare();
        host.env.push((
            "RUSTC_WRAPPER".into(),
            EnvValue::Literal("/opt/sccache".into()),
        ));
        host.env
            .push(("CARGO_HOME".into(), EnvValue::InJobCache("c".into())));
        let defaults = host.cargo_defaults(&job_cache);
        assert_eq!(
            names(&defaults),
            ["CARGO_BUILD_RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"]
        );
        let vars = host.env(&job_cache);
        assert!(vars.contains(&("RUSTC_WRAPPER".to_owned(), "/opt/sccache".into())));
    }
}
