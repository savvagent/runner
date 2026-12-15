//! `savvagent-runner init` (RUN-34): sets up this host for the repository whose checkout it is
//! run in, with no hand-written configuration.
//!
//! In order: find the checkout and its GitHub `owner/name`; put the GitHub token (from
//! `gh auth token`) and the model credential (an Anthropic API key or a Claude subscription
//! token, asked for with echo off) in the keyring when there is none, each registered with the
//! run store's redactor before the log is installed; sign in to Savvagent when there is no
//! usable session (the same OAuth sign-in `login` runs), check the
//! token's scopes and resolve the repository; then, for a repository not yet configured,
//! discover `claude`, `gh`, the sandbox helper and the commit identity, make the runner's clone
//! with gh as its credential helper, and write the configuration (new, or one more `[[repos]]`
//! entry). Whether or not anything was written, it then checks what `run` will need: a dry-run
//! push from the clone in delivery's bare git environment, a valid `.savvagent/runner.toml` on
//! the trunk of every configured repository, the sandbox host prerequisites and the `claude` the
//! slot runs. Every unmet one is reported with its fix, and init exits non-zero.
//!
//! A repository already configured is left as it is (configuration and clone): init says so and
//! only runs the checks, so it is safe to run again.

mod claude_copy;
mod config_file;
mod discover;
mod host;
mod secrets;

use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use savvagent_run_store::RunStore;
use savvagent_runner_deliver::{GitPusher, clone_with_helper, git_output};
use savvagent_runner_mcp::auth::{self, KeyringRefreshStore};
use savvagent_runner_mcp::oauth::{SCOPES, SecretSink, Session};
use savvagent_runner_mcp::state::StateDir;
use savvagent_runner_mcp::{HttpTransport, McpClient, ResolvedRepo, Secret, TowerApi, Transport};

use crate::checkout::{Checkout, parse_github_remote};
use crate::commands::printable;
use crate::host_config::{DEFAULT_ENDPOINT, HostConfig, default_path_from_env};
use crate::run::{RunError, client_for, ctx, refresh_token, start_session};

pub use claude_copy::DEFAULT_DIR as DEFAULT_CLAUDE_DIR;
pub use config_file::{NewHost, NewRepo};

/// Something `run` will need that this host lacks, and what to do about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub what: String,
    pub fix: String,
}

/// Runs `command` (its environment already built by the caller; stdin, stdout and stderr are
/// set here) and returns its exit status and at most `max` bytes of its stdout, killing it
/// after `timeout`: a hung `claude`, `gh` or `unshare` must not hang init.
pub(crate) fn run_capped(
    mut command: std::process::Command,
    timeout: std::time::Duration,
    max: u64,
) -> Result<(std::process::ExitStatus, String), String> {
    use std::io::Read as _;
    let program = command.get_program().to_string_lossy().into_owned();
    let mut child = command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|err| format!("cannot run {program}: {err}"))?;
    let reader = child.stdout.take().map(|out| {
        std::thread::spawn(move || {
            let mut text = String::new();
            out.take(max).read_to_string(&mut text).map(|_| text)
        })
    });
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "{program} did not answer within {}s",
                    timeout.as_secs()
                ));
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(err) => return Err(format!("{program}: {err}")),
        }
    };
    match reader.map(std::thread::JoinHandle::join) {
        Some(Ok(Ok(text))) => Ok((status, text)),
        Some(Ok(Err(err))) => Err(format!("cannot read {program}'s output: {err}")),
        Some(Err(_)) => Err(format!("the reader of {program}'s output panicked")),
        None => Ok((status, String::new())),
    }
}

/// Prints one line of init's report.
fn say(text: &str) {
    eprintln!("savvagent-runner: {}", printable(text));
}

/// `text` with every secret init holds replaced: git's and gh's output is shown to the operator.
fn masked(text: &str, secrets: &[Secret]) -> String {
    secrets
        .iter()
        .filter(|s| !s.expose().is_empty())
        .fold(text.to_owned(), |t, s| t.replace(s.expose(), "[REDACTED]"))
}

/// The credential helper the runner's clone gets: gh, by its absolute path.
pub fn credential_helper(gh: &Path) -> Result<String, Problem> {
    if discover::shell_safe(gh) {
        Ok(format!("!{} auth git-credential", gh.display()))
    } else {
        Err(Problem {
            what: format!(
                "{} has characters a credential helper cannot hold",
                gh.display()
            ),
            fix: "install gh at a plain path, such as /usr/bin/gh, and set `gh` in the \
                  configuration"
                .to_owned(),
        })
    }
}

/// What to do when delivery's git cannot push: gh's own login is what the clone's helper uses.
fn push_fix(clone: &Path, github: &str) -> String {
    format!(
        "git runs with HOME only (no global configuration, no D-Bus), so the credential helper \
         `gh auth git-credential` needs gh's token where that environment can read it. gh 2.40 \
         and later keep it in the system keyring, which it cannot reach: sign gh in with \
         `gh auth login --insecure-storage` (the token is then in ~/.config/gh/hosts.yml, \
         readable by the runner's user only), or give the clone an SSH remote \
         (`git -C {} remote set-url origin git@github.com:{github}.git`) whose key is in the \
         runner's ssh-agent. Then run `savvagent-runner init` again",
        clone.display()
    )
}

/// Makes `dir` (and missing parents, 0700) if needed, then insists it is a real directory owned
/// by this user and closes it to group and others: the clones in it hold `.git/config`s whose
/// credential helper the runner runs.
fn private_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|err| format!("cannot make {}: {err}", dir.display()))?;
    let meta = std::fs::symlink_metadata(dir).map_err(|err| format!("{}: {err}", dir.display()))?;
    if !meta.is_dir() || meta.uid() != rustix::process::getuid().as_raw() {
        return Err(format!(
            "{} is not a directory owned by the runner's user",
            dir.display()
        ));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|err| format!("{}: {err}", dir.display()))
}

/// Makes the runner's clone of `github` at `clone` (its parent 0700), or checks that an existing
/// one is a clone of the same repository. Writes nothing else.
pub fn ensure_clone(
    clone: &Path,
    url: &str,
    github: &str,
    helper: &str,
    secrets: &[Secret],
) -> Result<String, Problem> {
    if clone.exists() {
        let origin = git_output(clone, &["remote", "get-url", "origin"]).ok();
        return match origin.as_deref().and_then(parse_github_remote) {
            Some(found) if found.eq_ignore_ascii_case(github) => Ok(format!(
                "runner clone: {} already exists; left as it is",
                clone.display()
            )),
            _ => Err(Problem {
                what: format!(
                    "{} exists but is not a clone of {github} with it as `origin`",
                    clone.display()
                ),
                fix: "move it out of the way, then run `savvagent-runner init` again".to_owned(),
            }),
        };
    }
    if let Some(parent) = clone.parent() {
        private_dir(parent).map_err(|what| Problem {
            what,
            fix: "check the data directory's ownership and permissions".to_owned(),
        })?;
    }
    clone_with_helper(url, clone, helper).map_err(|err| Problem {
        what: format!(
            "cloning {github} into {} failed: {}",
            clone.display(),
            masked(&err.to_string(), secrets)
        ),
        fix: push_fix(clone, github),
    })?;
    Ok(format!(
        "runner clone: cloned {github} into {} with gh as its credential helper",
        clone.display()
    ))
}

/// The dry-run push `run`'s delivery depends on (RUN-34 AC-2).
pub fn check_push(
    clone: &Path,
    remote: &str,
    trunk: &str,
    github: &str,
    secrets: &[Secret],
) -> Result<String, Problem> {
    let pusher = GitPusher::new(clone, remote).map_err(|err| Problem {
        what: err.to_string(),
        fix: "check `remote` in the configuration".to_owned(),
    })?;
    pusher.check_push(trunk).map_err(|err| Problem {
        what: format!(
            "a dry-run push from {} failed: {}",
            clone.display(),
            masked(&err.to_string(), secrets)
        ),
        fix: push_fix(clone, github),
    })?;
    Ok(format!(
        "push access: a dry-run push from {} succeeded in delivery's git environment",
        clone.display()
    ))
}

/// `runner.toml` on repository `slug`'s trunk, read as a job's prepare reads it (RUN-55): the
/// trunk is fetched into the runner's clone and the file read from that commit. A missing or
/// invalid file is a problem: `run` would claim none of the repository's jobs until it is
/// fixed on trunk.
pub fn check_trunk_config(
    slug: &str,
    clone: &Path,
    remote: &str,
    trunk: &str,
    secrets: &[Secret],
) -> Result<String, Problem> {
    let base =
        savvagent_runner_prepare::fetch_trunk(clone, remote, trunk).map_err(|err| Problem {
            what: format!(
                "{slug}: cannot fetch {remote}/{trunk} into {} to check its runner.toml: {}",
                clone.display(),
                masked(&err.to_string(), secrets)
            ),
            fix: "check the clone's remote and the network, then run `savvagent-runner init` again"
                .to_owned(),
        })?;
    match savvagent_runner_prepare::config_at(clone, &base) {
        Ok(_) => Ok(format!(
            "runner.toml: {slug}'s trunk ({trunk} at {base}) has a valid .savvagent/runner.toml"
        )),
        Err(err) => Err(Problem {
            what: format!(
                "{slug}: .savvagent/runner.toml on {trunk} ({base}) is missing or invalid: {}",
                masked(&err.to_string(), secrets)
            ),
            fix: format!(
                "commit a valid .savvagent/runner.toml to {trunk}; until then `run` claims none \
                 of {slug}'s jobs (they stay pending)"
            ),
        }),
    }
}

/// The `claude` the slots run: a supported version the slot's uid can reach.
fn check_claude(claude: &Path) -> Vec<Problem> {
    let mut problems = Vec::new();
    match discover::claude_version(claude) {
        Some(v) if savvagent_runner_agent::claude::version::is_supported(v) => {}
        found => problems.push(Problem {
            what: match found {
                Some(v) => format!(
                    "{} is claude {v}, which the runner does not support",
                    claude.display()
                ),
                None => format!("{} does not run as claude", claude.display()),
            },
            fix: format!(
                "install Claude Code {} and set `claude` in the configuration to it",
                savvagent_runner_agent::claude::version::MIN_SUPPORTED
            ),
        }),
    }
    if let Some(closed) = discover::slot_unreadable(claude) {
        problems.push(Problem {
            what: format!(
                "the slot user cannot read {} (on the way to {})",
                closed.display(),
                claude.display()
            ),
            fix: format!(
                "let init copy it to a directory every user can read and point `claude` at the \
                 copy: `savvagent-runner init --claude-dir` (default {}; make it once with \
                 `sudo install -d -o \"$USER\" -m 0755 {}`), or pass `--claude-dir <dir>`",
                claude_copy::DEFAULT_DIR,
                claude_copy::DEFAULT_DIR
            ),
        });
    }
    problems
}

/// Refuses a slug or trunk from Savvagent that the configuration would refuse, before either is
/// used: the slug names the clone's directory, the trunk a refspec.
fn check_resolved(repo: &ResolvedRepo) -> Result<(), RunError> {
    if !savvagent_runner_config::is_slug(&repo.slug, '-') {
        return Err(RunError::new(
            "Savvagent answered with a repository slug that is not lowercase letters and digits \
             joined by `-`; nothing was written",
        ));
    }
    if savvagent_runner_prepare::validate_branch_name(&repo.default_branch).is_err() {
        return Err(RunError::new(
            "Savvagent answered with a trunk that is not a plain branch name; nothing was written",
        ));
    }
    Ok(())
}

/// Where the runner's clones live: `clones/` beside the default run store
/// (`$XDG_DATA_HOME/savvagent-runner/clones`).
fn clones_dir() -> Result<PathBuf, RunError> {
    let runs = RunStore::default_root().map_err(ctx("data directory"))?;
    Ok(runs
        .parent()
        .map_or_else(|| runs.join("clones"), |p| p.join("clones")))
}

/// A Savvagent session for `endpoint`: the one `login` (or an earlier init) set up, else a new
/// sign-in. `fresh` says whether this call signed in.
async fn session(
    endpoint: &str,
    state: &StateDir,
    store: &RunStore,
    sink: &SecretSink,
    no_browser: bool,
    force_sign_in: bool,
) -> Result<(Arc<Session>, bool), RunError> {
    let existing = async {
        if force_sign_in {
            return Err(RunError::new("signing in again"));
        }
        let client = client_for(
            state.oauth_client().map_err(ctx("state directory"))?,
            endpoint,
        )?;
        let refresh = refresh_token(store)?;
        start_session(
            &client,
            refresh,
            Arc::new(KeyringRefreshStore),
            Arc::clone(sink),
        )
        .await
    };
    match existing.await {
        Ok(session) => Ok((session, false)),
        Err(why) => {
            if !force_sign_in {
                say(&format!("Savvagent: no usable sign-in ({why}); signing in"));
            }
            crate::login::login(
                endpoint,
                state,
                Arc::new(KeyringRefreshStore),
                Arc::clone(sink),
                crate::login::mode(no_browser),
            )
            .await?;
            let client = client_for(
                state.oauth_client().map_err(ctx("state directory"))?,
                endpoint,
            )?;
            let refresh = refresh_token(store)?;
            let session = start_session(
                &client,
                refresh,
                Arc::new(KeyringRefreshStore),
                Arc::clone(sink),
            )
            .await?;
            Ok((session, true))
        }
    }
}

fn api(endpoint: &str, session: &Arc<Session>) -> Result<TowerApi, RunError> {
    let transport: Arc<dyn Transport> = Arc::new(
        HttpTransport::with_credentials(endpoint, Arc::clone(session) as _)
            .map_err(ctx("endpoint"))?,
    );
    Ok(TowerApi::new(McpClient::new(transport)))
}

/// With `api`'s session: the repository `checkout` is registered as, when the token has every
/// scope the runner needs; `None` when it lacks some and a new sign-in may fix that (`fresh` is
/// false: the session is an old one); an error naming them when it was just signed in.
async fn resolve(
    api: &TowerApi,
    checkout: &Checkout,
    fresh: bool,
) -> Result<Option<ResolvedRepo>, RunError> {
    let info = api.whoami().await.map_err(ctx("Savvagent whoami"))?;
    let missing = info.missing(&SCOPES);
    if !missing.is_empty() {
        if fresh {
            return Err(RunError::new(format!(
                "the Savvagent sign-in lacks the scope(s) {}: sign in as someone who may grant \
                 them (the organization needs Tower and Tracker enabled), then run \
                 `savvagent-runner init` again",
                missing.join(", ")
            )));
        }
        say(&format!(
            "Savvagent: the sign-in lacks the scope(s) {}; signing in again",
            missing.join(", ")
        ));
        return Ok(None);
    }
    say("Savvagent: signed in with every scope the runner needs");
    api.resolve_repo(&checkout.https_url())
        .await
        .map(Some)
        .map_err(|err| {
            RunError::new(format!(
                "{} is not a repository registered with Savvagent ({err}): register it in \
                 Savvagent first, then run `savvagent-runner init` again",
                checkout.github
            ))
        })
}

/// Signs in as needed, checks the token's scopes (signing in once more when some are missing)
/// and resolves `checkout`'s repository.
async fn savvagent(
    endpoint: &str,
    state: &StateDir,
    store: &RunStore,
    sink: &SecretSink,
    no_browser: bool,
    checkout: &Checkout,
) -> Result<ResolvedRepo, RunError> {
    let (mut current, mut fresh) = session(endpoint, state, store, sink, no_browser, false).await?;
    loop {
        if let Some(repo) = resolve(&api(endpoint, &current)?, checkout, fresh).await? {
            return Ok(repo);
        }
        (current, fresh) = session(endpoint, state, store, sink, no_browser, true).await?;
    }
}

/// The existing configuration file, as text and validated, if there is one.
fn existing(path: &Path) -> Result<Option<(String, HostConfig)>, RunError> {
    if !path.exists() {
        return Ok(None);
    }
    let config = HostConfig::load(path).map_err(|err| {
        RunError::new(format!(
            "{err}; init does not rewrite a configuration `run` refuses: fix it first"
        ))
    })?;
    let text = std::fs::read_to_string(path).map_err(ctx(path.display()))?;
    Ok(Some((text, config)))
}

/// What a new configuration needs from this machine, or every problem finding it.
fn discover_host(endpoint: &str, checkout: &Checkout) -> Result<NewHost, Vec<Problem>> {
    let path_var = std::env::var_os("PATH");
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|h| h.is_absolute());
    let mut problems = Vec::new();
    let claude = discover::find_claude(path_var.as_deref(), home.as_deref(), |p| {
        discover::claude_version(p)
    })
    .map_err(|p| problems.push(p))
    .ok();
    let gh = discover::find_gh(path_var.as_deref())
        .map_err(|p| problems.push(p))
        .ok();
    let helper = std::env::current_exe()
        .map_err(|err| Problem {
            what: format!("cannot find the running binary: {err}"),
            fix: "run init from the installed savvagent-runner".to_owned(),
        })
        .and_then(|exe| discover::find_helper(&exe))
        .map_err(|p| problems.push(p))
        .ok()
        .map(|(helper, warning)| {
            if let Some(warning) = warning {
                say(&warning);
            }
            helper
        });
    let name = discover::git_config(&checkout.toplevel, "user.name");
    let email = discover::git_config(&checkout.toplevel, "user.email");
    let identity = match (name, email) {
        (Some(name), Some(email))
            if savvagent_runner_supervisor::CommitIdentity::new(&name, &email).is_ok() =>
        {
            Some((name, email))
        }
        _ => {
            problems.push(Problem {
                what: "git has no usable commit identity (user.name and user.email)".to_owned(),
                fix: "`git config --global user.name <name>` and `git config --global user.email \
                      <email>`, then run `savvagent-runner init` again"
                    .to_owned(),
            });
            None
        }
    };
    match (claude, gh, helper, identity) {
        (Some(claude), Some(gh), Some(helper), Some((commit_name, commit_email)))
            if problems.is_empty() =>
        {
            Ok(NewHost {
                endpoint: endpoint.to_owned(),
                claude,
                gh,
                helper,
                commit_name,
                commit_email,
            })
        }
        _ => Err(problems),
    }
}

/// Prints the report and turns any problem into init's error.
fn finish(problems: &[Problem]) -> Result<(), RunError> {
    if problems.is_empty() {
        say("init: this host is ready; start the runner here with `savvagent-runner run`");
        return Ok(());
    }
    say(&format!(
        "init: {} thing(s) to fix before `run` can work:",
        problems.len()
    ));
    for problem in problems {
        eprintln!("  - {}", printable(&problem.what));
        eprintln!("    fix: {}", printable(&problem.fix));
    }
    Err(RunError::new(format!(
        "init found {} problem(s); fix them and run `savvagent-runner init` again",
        problems.len()
    )))
}

/// `savvagent-runner init`.
pub fn run(
    config: Option<PathBuf>,
    runs_dir: Option<PathBuf>,
    no_browser: bool,
    claude_dir: Option<PathBuf>,
) -> Result<(), RunError> {
    let cwd = std::env::current_dir().map_err(ctx("current directory"))?;
    let checkout = Checkout::find(&cwd).map_err(RunError::new)?;
    let path = match config {
        Some(path) => path,
        None => default_path_from_env().map_err(|e| RunError::new(e.to_string()))?,
    };
    let existing = existing(&path)?;
    let endpoint = existing
        .as_ref()
        .map_or_else(|| DEFAULT_ENDPOINT.to_owned(), |(_, c)| c.endpoint.clone());
    say(&format!(
        "init: setting up {} for {}",
        checkout.toplevel.display(),
        checkout.github
    ));

    // Secrets first, registered with the redactor before the log exists (as `run` does).
    let root = match runs_dir {
        Some(dir) => dir,
        None => RunStore::default_root().map_err(ctx("run store"))?,
    };
    let store = RunStore::open(root);
    let sink: SecretSink = {
        let store = store.clone();
        Arc::new(move |secret: &str| store.register_secret(secret))
    };
    let mut problems = Vec::new();
    let mut held = Vec::new();
    if let Ok(Some(found)) = auth::legacy_token() {
        problems.push(Problem {
            what: format!("{found} is set, but the runner no longer uses a personal token"),
            fix: "remove it (`secret-tool clear service savvagent-runner kind api-token`, or \
                  unset SAVVAGENT_TOKEN)"
                .to_owned(),
        });
    }
    let gh_for_token = match &existing {
        Some((_, config)) => Some(config.gh.clone()),
        None => discover::find_gh(std::env::var_os("PATH").as_deref()).ok(),
    };
    let keyring = secrets::SystemKeyring;
    let github = secrets::ensure_github_token(&keyring, &sink, || {
        let gh = gh_for_token
            .as_deref()
            .ok_or("gh is not on PATH, so there is no token to take")?;
        let token = secrets::gh_token(gh)?;
        held.push(token.clone());
        Ok(token)
    });
    match github {
        Ok(done) => say(&done),
        Err(problem) => problems.push(problem),
    }
    match secrets::ensure_model_credential(&keyring, &sink, secrets::ModelEnv::from_env(), || {
        secrets::prompt_hidden(secrets::MODEL_PROMPT)
    }) {
        Ok(done) => say(&done),
        Err(problem) => problems.push(problem),
    }
    crate::log::install(&store)?;

    // Savvagent: a session, its scopes, and the repository.
    let state = StateDir::open(StateDir::default_path().map_err(ctx("state directory"))?).map_err(
        ctx("state directory (is the runner running? stop it first)"),
    )?;
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ctx("async runtime"))?;
    let repo = tokio.block_on(savvagent(
        &endpoint, &state, &store, &sink, no_browser, &checkout,
    ))?;
    check_resolved(&repo)?;
    say(&format!(
        "Savvagent: {} is registered as `{}` (trunk {})",
        checkout.github, repo.slug, repo.default_branch
    ));

    let configured = existing
        .as_ref()
        .map(|(_, c)| config_file::configured(c, &repo.slug, &checkout.github))
        .transpose()
        .map_err(RunError::new)?
        .flatten()
        .cloned();
    let (clone, remote, trunk, claude) = match configured {
        Some(entry) => {
            say(&format!(
                "configuration: {} already has `{}`; nothing was changed",
                path.display(),
                entry.slug
            ));
            let claude = existing.as_ref().map(|(_, c)| c.claude.clone());
            (entry.clone, entry.remote, entry.trunk, claude)
        }
        None => {
            let host = match &existing {
                Some((_, c)) => Ok(NewHost {
                    endpoint: c.endpoint.clone(),
                    claude: c.claude.clone(),
                    gh: c.gh.clone(),
                    helper: c.helper.clone(),
                    commit_name: c.commit_name.clone(),
                    commit_email: c.commit_email.clone(),
                }),
                None => discover_host(&endpoint, &checkout),
            };
            let host = match host {
                Ok(host) => host,
                Err(found) => {
                    problems.extend(found);
                    problems.extend(host::check(&host::RealHost));
                    return finish(&problems);
                }
            };
            let clone = clones_dir()?.join(&repo.slug);
            let helper = match credential_helper(&host.gh) {
                Ok(helper) => helper,
                Err(problem) => {
                    problems.push(problem);
                    return finish(&problems);
                }
            };
            match ensure_clone(
                &clone,
                &checkout.https_url(),
                &checkout.github,
                &helper,
                &held,
            ) {
                Ok(done) => say(&done),
                Err(problem) => {
                    // No entry for a repository without a clone: the next init makes both.
                    problems.push(problem);
                    problems.extend(host::check(&host::RealHost));
                    return finish(&problems);
                }
            }
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|h| h.is_absolute());
            let rust_home = home.filter(|h| config_file::wants_rust_grant(&checkout.toplevel, h));
            let new_repo = NewRepo {
                slug: repo.slug.clone(),
                github: checkout.github.clone(),
                clone: clone.clone(),
                trunk: repo.default_branch.clone(),
                rust_home: rust_home.clone(),
            };
            let text = match &existing {
                Some((text, _)) => config_file::append_repo(text, &new_repo),
                None => config_file::render_new(&host, &new_repo),
            }
            .map_err(RunError::new)?;
            config_file::write(&path, &text).map_err(RunError::new)?;
            say(&format!(
                "configuration: {} {} `{}`{}",
                if existing.is_some() {
                    "now also has"
                } else {
                    "written with"
                },
                path.display(),
                repo.slug,
                if rust_home.is_some() {
                    " and the Rust toolchain grant ([repos.sandbox]: crates.io egress, \
                     ~/.rustup and ~/.cargo/bin read-only)"
                } else {
                    ""
                }
            ));
            (
                clone,
                "origin".to_owned(),
                repo.default_branch.clone(),
                Some(host.claude),
            )
        }
    };

    // The checks `run` depends on.
    match check_push(&clone, &remote, &trunk, &checkout.github, &held) {
        Ok(done) => say(&done),
        Err(problem) => problems.push(problem),
    }
    // Every configured repository's trunk runner.toml: this one's, and those already there.
    let mut trunks = vec![(
        repo.slug.clone(),
        clone.clone(),
        remote.clone(),
        trunk.clone(),
    )];
    if let Some((_, config)) = &existing {
        for other in &config.repos {
            if other.clone != clone {
                trunks.push((
                    other.slug.clone(),
                    other.clone.clone(),
                    other.remote.clone(),
                    other.trunk.clone(),
                ));
            }
        }
    }
    for (slug, clone, remote, trunk) in &trunks {
        match check_trunk_config(slug, clone, remote, trunk, &held) {
            Ok(done) => say(&done),
            Err(problem) => problems.push(problem),
        }
    }
    problems.extend(host::check(&host::RealHost));
    let claude = match claude_dir {
        Some(dir) => {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|h| h.is_absolute());
            let path_var = std::env::var_os("PATH");
            match use_copy(
                &path,
                claude.as_deref(),
                &dir,
                path_var.as_deref(),
                home.as_deref(),
                &discover::claude_version,
                std::path::Path::new("/"),
            ) {
                Ok(copy) => Some(copy),
                Err(problem) => {
                    problems.push(problem);
                    claude
                }
            }
        }
        None => claude,
    };
    if let Some(claude) = claude {
        problems.extend(check_claude(&claude));
    }
    finish(&problems)
}

/// The `claude` `init --claude-dir` copies: found afresh (the one on `PATH`, else the supported
/// version under `home`), so a rerun after an upgrade copies the new install and not the
/// previous copy the configuration points at. Anything under `dir` is a copy, never a source.
/// Only when nothing is found is the configured `claude` used, if it is not such a copy.
fn copy_source(
    configured: Option<&Path>,
    dir: &Path,
    path_var: Option<&std::ffi::OsStr>,
    home: Option<&Path>,
    version_of: &dyn Fn(&Path) -> Option<savvagent_runner_agent::claude::version::Version>,
) -> Result<PathBuf, Problem> {
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let is_copy = |p: &Path| p.starts_with(dir.as_path());
    let found = discover::find_claude(path_var, home, |p| {
        if is_copy(p) { None } else { version_of(p) }
    });
    let Err(missing) = found else {
        return found;
    };
    let supported = |v: Option<savvagent_runner_agent::claude::version::Version>| {
        v.is_some_and(savvagent_runner_agent::claude::version::is_supported)
    };
    match configured {
        Some(c) if !is_copy(c) && supported(version_of(c)) => Ok(c.to_path_buf()),
        _ => Err(Problem {
            what: format!(
                "--claude-dir: claude was not copied to {}: {}",
                dir.display(),
                missing.what
            ),
            fix: missing.fix,
        }),
    }
}

/// `init --claude-dir`: copies the supported `claude` (see [`copy_source`]) to `dir` and points
/// `claude` in the configuration at `config` to the copy. The original install is only read.
fn use_copy(
    config: &Path,
    configured: Option<&Path>,
    dir: &Path,
    path_var: Option<&std::ffi::OsStr>,
    home: Option<&Path>,
    version_of: &dyn Fn(&Path) -> Option<savvagent_runner_agent::claude::version::Version>,
    // Every directory from here down to the copy is checked: `/`, or a test's temporary root.
    trust_from: &Path,
) -> Result<PathBuf, Problem> {
    let claude = copy_source(configured, dir, path_var, home, version_of)?;
    let copy = claude_copy::copy(trust_from, &claude, dir, version_of)?;
    let fix = |what: String| Problem {
        what,
        fix: format!(
            "set `claude = \"{}\"` in {} by hand",
            copy.display(),
            config.display()
        ),
    };
    let text = std::fs::read_to_string(config)
        .map_err(|err| fix(format!("cannot read {}: {err}", config.display())))?;
    let text = config_file::set_claude(&text, &copy).map_err(fix)?;
    config_file::write(config, &text).map_err(fix)?;
    say(&format!(
        "claude: copied {} to {} (0755) and set `claude` in {} to it; the original is unchanged",
        claude.display(),
        copy.display(),
        config.display()
    ));
    Ok(copy)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "-c",
                "init.defaultBranch=main",
            ])
            .arg("-C")
            .arg(dir)
            .args(args)
            .status()
            .expect("git runs");
        assert!(status.success(), "git {args:?}");
    }

    /// A bare remote with one commit on `main`.
    fn remote(root: &Path) -> PathBuf {
        let remote = root.join("remote.git");
        let seed = root.join("seed");
        std::fs::create_dir_all(&remote).expect("remote");
        std::fs::create_dir_all(&seed).expect("seed");
        git(&remote, &["init", "-q", "--bare"]);
        git(&seed, &["init", "-q"]);
        std::fs::write(seed.join("README"), "x\n").expect("write");
        git(&seed, &["add", "-A"]);
        git(&seed, &["commit", "-q", "-m", "x"]);
        git(
            &seed,
            &["push", "-q", remote.to_str().expect("utf-8"), "main"],
        );
        remote
    }

    /// RUN-34 AC-2: the clone has gh as its helper and passes the push check; an existing clone
    /// is left alone, and a stranger in its place is refused.
    #[test]
    fn the_runner_clone_is_made_once_and_its_push_check_passes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let remote = remote(tmp.path());
        let clone = tmp.path().join("data/clones/runner");
        let helper = credential_helper(Path::new("/usr/bin/gh")).expect("helper");
        assert_eq!(helper, "!/usr/bin/gh auth git-credential");
        let url = remote.to_str().expect("utf-8");

        // A local path has no GitHub owner/name, so the "already exists" branch is checked with
        // a github `origin` below; here the clone is made and checked.
        let done = ensure_clone(&clone, url, "savvagent/runner", &helper, &[]).expect("cloned");
        assert!(done.contains("with gh as its credential helper"), "{done}");
        assert_eq!(
            git_output(&clone, &["config", "--local", "credential.helper"]).expect("helper"),
            helper
        );
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(clone.parent().expect("parent"))
                .expect("stat")
                .permissions(),
        );
        assert_eq!(mode & 0o777, 0o700);
        let done = check_push(&clone, "origin", "main", "savvagent/runner", &[]).expect("push");
        assert!(done.contains("dry-run push"), "{done}");

        // The clone now names a local path: not a clone of savvagent/runner, so refused.
        let err =
            ensure_clone(&clone, url, "savvagent/runner", &helper, &[]).expect_err("stranger");
        assert!(
            err.what.contains("not a clone of savvagent/runner"),
            "{}",
            err.what
        );
        git(
            &clone,
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/savvagent/runner.git",
            ],
        );
        let done = ensure_clone(&clone, url, "savvagent/runner", &helper, &[]).expect("kept");
        assert!(done.contains("left as it is"), "{done}");
    }

    #[test]
    fn a_failed_push_check_says_what_to_fix_and_masks_secrets() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let remote = remote(tmp.path());
        let clone = tmp.path().join("clone");
        ensure_clone(
            &clone,
            remote.to_str().expect("utf-8"),
            "savvagent/runner",
            "!/bin/false",
            &[],
        )
        .expect("cloned");
        std::fs::remove_dir_all(&remote).expect("remove the remote");
        let secret = Secret::new(remote.to_str().expect("utf-8"));
        let err = check_push(&clone, "origin", "main", "savvagent/runner", &[secret])
            .expect_err("no remote");
        assert!(err.what.contains("dry-run push"), "{}", err.what);
        assert!(err.what.contains("[REDACTED]"), "{}", err.what);
        assert!(err.fix.contains("--insecure-storage"), "{}", err.fix);
        assert!(err.fix.contains("ssh-agent"), "{}", err.fix);
    }

    /// RUN-55 AC-5: init reports a trunk whose runner.toml is missing or invalid, naming the
    /// repository and the commit, and passes one whose file is valid.
    #[test]
    fn the_trunks_runner_toml_is_checked() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let remote = remote(tmp.path());
        let clone = tmp.path().join("clone");
        git(
            tmp.path(),
            &["clone", "-q", remote.to_str().expect("utf-8"), "clone"],
        );
        let seed = tmp.path().join("seed");
        let push = || {
            git(
                &seed,
                &["push", "-q", remote.to_str().expect("utf-8"), "main"],
            )
        };

        let err = check_trunk_config("runner", &clone, "origin", "main", &[]).expect_err("none");
        assert!(err.what.starts_with("runner: "), "{}", err.what);
        assert!(err.what.contains("missing or invalid"), "{}", err.what);
        assert!(err.what.contains("is missing at"), "{}", err.what);
        assert!(err.fix.contains("stay pending"), "{}", err.fix);

        std::fs::create_dir_all(seed.join(".savvagent")).expect("dir");
        std::fs::write(seed.join(".savvagent/runner.toml"), "[gate]\nquick = 3\n").expect("write");
        git(&seed, &["add", "-A"]);
        git(&seed, &["commit", "-q", "-m", "invalid"]);
        push();
        let err = check_trunk_config("runner", &clone, "origin", "main", &[]).expect_err("bad");
        let head = git_output(&clone, &["rev-parse", "origin/main"]).expect("head");
        assert!(err.what.contains(head.trim()), "{}", err.what);

        std::fs::write(
            seed.join(".savvagent/runner.toml"),
            "[gate]\nquick = \"true\"\nfull = \"true\"\n",
        )
        .expect("write");
        git(&seed, &["commit", "-q", "-am", "valid"]);
        push();
        let done = check_trunk_config("runner", &clone, "origin", "main", &[]).expect("valid");
        assert!(done.contains("valid .savvagent/runner.toml"), "{done}");
    }

    #[test]
    fn a_gh_path_a_shell_could_misread_is_refused_as_a_helper() {
        let err = credential_helper(Path::new("/opt/my gh/gh")).expect_err("space");
        assert!(err.what.contains("credential helper"), "{}", err.what);
    }

    /// RUN-34 AC-3 (as RUN-36 made it): the session's scopes are checked, every missing one
    /// named, and the repository resolved from the checkout's GitHub URL.
    #[tokio::test]
    async fn scopes_are_checked_and_the_repository_resolved() {
        use savvagent_runner_mcp::testkit::FakeTower;
        let fake = FakeTower::new();
        let api = TowerApi::new(McpClient::new(fake.transport()));
        let checkout = Checkout {
            toplevel: PathBuf::from("/src/runner"),
            github: "savvagent/runner".to_owned(),
        };
        fake.register_repo("https://github.com/savvagent/runner.git", "runner", "main");
        let repo = resolve(&api, &checkout, false)
            .await
            .expect("resolves")
            .expect("every scope");
        assert_eq!(repo.slug, "runner");

        fake.set_scopes(&["jobs:read", "jobs:write", "repos:read", "messages"]);
        assert!(
            resolve(&api, &checkout, false).await.expect("ok").is_none(),
            "an old session lacking scopes means signing in again"
        );
        let err = resolve(&api, &checkout, true)
            .await
            .expect_err("a fresh sign-in lacking scopes")
            .to_string();
        assert!(err.contains("tracker:read, tracker:write"), "{err}");
        assert!(err.contains("savvagent-runner init"), "{err}");
        assert!(!err.contains("savvagent-runner login"), "{err}");

        fake.set_scopes(&SCOPES);
        let other = Checkout {
            github: "savvagent/other".to_owned(),
            ..checkout
        };
        let err = resolve(&api, &other, false)
            .await
            .expect_err("unregistered")
            .to_string();
        assert!(err.contains("not a repository registered"), "{err}");
    }

    /// Savvagent's answer names a directory and a refspec: it is checked before either use.
    #[test]
    fn a_slug_or_trunk_from_savvagent_is_checked_before_use() {
        let ok = ResolvedRepo {
            slug: "runner".into(),
            default_branch: "main".into(),
        };
        check_resolved(&ok).expect("plain");
        for slug in ["../../.config/x", "/abs", "Runner", ""] {
            let bad = ResolvedRepo {
                slug: slug.into(),
                ..ok.clone()
            };
            assert!(check_resolved(&bad).is_err(), "{slug}");
        }
        for trunk in ["--upload-pack=x", "a..b", ""] {
            let bad = ResolvedRepo {
                default_branch: trunk.into(),
                ..ok.clone()
            };
            assert!(check_resolved(&bad).is_err(), "{trunk}");
        }
    }

    #[test]
    fn the_clones_directory_is_made_private_and_must_be_owned() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("data/clones");
        private_dir(&dir).expect("made");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        private_dir(&dir).expect("tightened");
        let mode = std::fs::metadata(&dir).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).expect("symlink");
        assert!(private_dir(&link).is_err(), "a symlink is refused");
    }

    /// A fake claude whose "version" is the supported one whenever the file has content.
    fn fake_version(path: &Path) -> Option<savvagent_runner_agent::claude::version::Version> {
        let bytes = std::fs::read(path).ok()?;
        (!bytes.is_empty()).then_some(savvagent_runner_agent::claude::version::MIN_SUPPORTED)
    }

    /// The slot's uid must be able to get through the temp directory for a copy to be accepted.
    fn open_to_all(dir: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    fn install(path: &Path, text: &str) {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::write(path, text).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    fn config_with_claude(path: &Path, claude: &Path) {
        let host = NewHost {
            endpoint: DEFAULT_ENDPOINT.to_owned(),
            claude: claude.to_path_buf(),
            gh: PathBuf::from("/usr/bin/gh"),
            helper: PathBuf::from("/usr/local/libexec/savvagent-sandbox-helper"),
            commit_name: "R".to_owned(),
            commit_email: "r@example.com".to_owned(),
        };
        let repo = NewRepo {
            slug: "runner".to_owned(),
            github: "savvagent/runner".to_owned(),
            clone: PathBuf::from("/home/u/clone"),
            trunk: "main".to_owned(),
            rust_home: None,
        };
        let text = config_file::render_new(&host, &repo).expect("renders");
        config_file::write(path, &text).expect("written");
    }

    fn configured_claude(config: &Path) -> PathBuf {
        HostConfig::load(config).expect("loads").claude
    }

    /// RUN-38: a rerun after an upgrade copies the newly installed claude, not the previous copy
    /// the configuration points at, and points the configuration at the (replaced) copy.
    #[test]
    fn a_rerun_copies_the_newly_installed_claude() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonical");
        open_to_all(&root);
        let bin = root.join("bin");
        std::fs::create_dir(&bin).expect("bin");
        let installed = bin.join("claude");
        install(&installed, "version A");
        let config = root.join("cfg/config.toml");
        config_with_claude(&config, &installed);
        let dir = root.join("opt/claude");
        let version = savvagent_runner_agent::claude::version::MIN_SUPPORTED.to_string();
        let copy = dir.join(&version).join("claude");

        let configured = configured_claude(&config);
        let made = use_copy(
            &config,
            Some(&configured),
            &dir,
            Some(bin.as_os_str()),
            None,
            &fake_version,
            &root,
        )
        .expect("first run");
        assert_eq!(made, copy);
        assert_eq!(std::fs::read_to_string(&copy).expect("copy"), "version A");
        assert_eq!(configured_claude(&config), copy);

        // The upgrade replaces the install; the configuration now names the copy.
        install(&installed, "version B");
        let configured = configured_claude(&config);
        assert_eq!(configured, copy);
        let made = use_copy(
            &config,
            Some(&configured),
            &dir,
            Some(bin.as_os_str()),
            None,
            &fake_version,
            &root,
        )
        .expect("rerun");
        assert_eq!(made, copy);
        assert_eq!(std::fs::read_to_string(&copy).expect("copy"), "version B");
        assert_eq!(configured_claude(&config), copy);
        assert_eq!(
            std::fs::read_to_string(&installed).expect("original"),
            "version B"
        );
    }

    /// RUN-38: `--claude-dir` with no supported claude to copy is a problem saying so, and a
    /// configured claude that is itself a copy under the directory is not a source.
    #[test]
    fn no_supported_claude_means_the_copy_is_reported_as_skipped() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(tmp.path()).expect("canonical");
        let dir = root.join("opt/claude");
        let config = root.join("config.toml");
        let nowhere = root.join("empty-bin");
        std::fs::create_dir(&nowhere).expect("dir");
        let err = use_copy(
            &config,
            None,
            &dir,
            Some(nowhere.as_os_str()),
            None,
            &fake_version,
            &root,
        )
        .expect_err("nothing to copy");
        assert!(
            err.what.contains("--claude-dir: claude was not copied"),
            "{}",
            err.what
        );
        assert!(err.what.contains("not on PATH"), "{}", err.what);
        assert!(!dir.exists());

        let previous = dir.join("2.1.341/claude");
        std::fs::create_dir_all(previous.parent().expect("parent")).expect("dirs");
        install(&previous, "old copy");
        let err = use_copy(
            &config,
            Some(&previous),
            &dir,
            Some(nowhere.as_os_str()),
            None,
            &fake_version,
            &root,
        )
        .expect_err("a copy is not a source");
        assert!(err.what.contains("was not copied"), "{}", err.what);

        // A configured claude outside the directory is still used when nothing else is found.
        let own = root.join("own-claude");
        install(&own, "mine");
        let source = copy_source(
            Some(&own),
            &dir,
            Some(nowhere.as_os_str()),
            None,
            &fake_version,
        );
        assert_eq!(source.expect("configured"), own);
    }

    #[test]
    fn masking_replaces_every_held_secret() {
        let text = masked(
            "a fake-token-0123 b fake-token-0123 c other",
            &[Secret::new("fake-token-0123"), Secret::new("")],
        );
        assert_eq!(text, "a [REDACTED] b [REDACTED] c other");
    }

    #[test]
    fn the_report_lists_every_problem_with_its_fix() {
        finish(&[]).expect("ready");
        let err = finish(&[
            Problem {
                what: "a".into(),
                fix: "b".into(),
            },
            Problem {
                what: "c".into(),
                fix: "d".into(),
            },
        ])
        .expect_err("problems");
        assert!(err.to_string().contains("2 problem(s)"), "{err}");
    }
}
