# savvagent-runner

`savvagent-runner` is one command that takes jobs from Savvagent Tracker and runs a headless coding
agent (Claude Code first) on each one in a sandbox. The coordination protocol, verification, the
decision that a job is done and the delivery of its pull request are owned by the runner's code,
not by the model. It talks to Savvagent only over the public MCP endpoint.

v1 is complete on `main` (see [Status](#status)). `savvagent-runner init`, run inside a
repository's checkout, sets a host up for it; `savvagent-runner run` is the long-running worker
(see [Running the runner](#running-the-runner)); the other commands read its run store:

```sh
savvagent-runner status          # one line per job: issue, phase, elapsed, retries, cost
savvagent-runner show <job>      # a job's phase timeline and detector hits
savvagent-runner logs <job>      # a job's raw events
```

The run store lives in `$XDG_DATA_HOME/savvagent-runner/runs/` (by default
`~/.local/share/savvagent-runner/runs/`), one private directory per job; `--runs-dir` points the
commands elsewhere. A target repository describes its gates, scope and thresholds in
`.savvagent/runner.toml`.

Every command that executes repo code goes through the sandbox in `crates/savvagent-sandbox`
(see [Sandbox](#sandbox)).

## Why the runner

Savvagent Tower and Tracker already let coding agents take work: an agent reads the `worker` and
`general-development` guides, then claims a job, leases its branch, renews both, runs the gates,
opens the pull request, records evidence and finishes the job. That works when an attentive person
is watching. Left unattended, it asks the model to be the whole system: to follow a long protocol
step by step, to judge its own work, to keep tokens out of its own transcript and to run
untrusted repository code on a machine it can reach the network from. Each of those can fail
quietly, and the failure looks like success: a job marked done whose tests never ran, a claim
that lapsed mid-work, a PR whose evidence is the agent's say-so.

The runner moves everything that does not need a model out of the model and into code:

- **The protocol is code.** The runner claims, leases, renews, notes, escalates, completes and
  hands off. The agent never sees a Tower or Tracker tool, so it cannot skip a step, misuse a
  token or close an issue it should not.
- **"Done" is decided by the runner, not reported by the agent.** The runner runs the gates itself,
  blames failures against the base commit, and accepts only evidence it can confirm (a test that
  passed in its own run, a command from the repository's config, a symbol in the diff). The
  agent's report is read as hostile input.
- **The agent works in a box.** Every command that runs repository code goes through a sandbox
  with its own uid, namespaces and an egress allowlist. The model credential stays outside it;
  the agent only gets a per-run token for a loopback endpoint the runner controls.
- **A supervisor watches the work.** Stalls, loops, out-of-scope edits and budget overruns are
  caught while they happen, and handled by fixed rules: retry, revert and resume, or escalate.
- **Delivery is guarded.** The runner commits, scans the push for secrets, pushes from its own
  clone, opens the PR with agent text defanged, runs the full gate on the pushed commit and
  follows the PR until it is merged or closed. By default a person merges.

The result is a worker a team can leave running: N slots on a host, each job always ending
resolved or handed to a person, with a run record that shows what happened and why. It is a
standalone, open-source binary that talks to Savvagent only over the public MCP endpoint, so it
runs on the team's own machines with the team's own model key, and anything it can do, another
client of that endpoint could do too.

## Platform support

Linux only in v1. The sandbox relies on Linux user and network namespaces; other platforms are not
supported yet.

## Building

You need a Rust toolchain from [rustup](https://rustup.rs). `rust-toolchain.toml` pins the stable
channel, so rustup installs the right toolchain on first use.

```sh
cargo build --release
./target/release/savvagent-runner --help
```

The merge gate, run on the host (there is no GitHub Actions CI):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
cargo deny --locked check
```

or, with [just](https://github.com/casey/just), `just ci`. The dependency check needs
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny) at the pinned version:
`cargo install --locked cargo-deny@0.22.2`. Its policy (advisories, licenses, bans, sources) is in
`deny.toml`.

## Running the runner

`savvagent-runner run` takes jobs from Savvagent and works them until it gets SIGINT or SIGTERM.
On a signal it stops claiming, stops its agents and exits; jobs it was working are failed
(`OTHER`: runner restarted) the next time it starts, and jobs in review are watched again.

### Setting up a host with `init`

Run `init` inside a checkout of the repository the runner should work, as the user the runner
runs as, with the runner stopped:

```sh
cd ~/src/runner
savvagent-runner init               # signs in to Savvagent in the browser when needed
savvagent-runner init --no-browser  # or paste the redirect URL back
savvagent-runner run                # works this repository's jobs
```

It needs `gh` signed in to github.com (`gh auth login`), a git commit identity
(`user.name`, `user.email`) and an unlocked keyring: on a host with no desktop, run
`savvagent-runner keyring` first (see [Manual setup](#manual-setup-reference)). In order, it:

1. finds the checkout and its `origin` on github.com (`https://`, `git@github.com:` or
   `ssh://` form; the URL itself is never printed or sent: Savvagent is asked about
   `https://github.com/<owner>/<name>.git`);
2. stores the **GitHub token** from `gh auth token` (read from gh's stdout) in the keyring when it
   has no `github-token` entry, and makes sure there is a **model credential**, in the order
   `run` reads them: an Anthropic API key (`ANTHROPIC_API_KEY` or keyring `anthropic-api-key`),
   else a Claude subscription token (`CLAUDE_CODE_OAUTH_TOKEN` or keyring `claude-oauth-token`),
   each left where it is (a variable counts only if it is also set where `run` runs). With
   neither, it asks with echo off for one or the other: paste an API key (`sk-ant-api…`) or the
   token `claude setup-token` prints (`sk-ant-oat…`), and it is stored under its own kind;
   anything else is refused and nothing is stored. On a subscription, run `claude
   setup-token` before `init`. Each secret goes to the keyring through `secret-tool`'s stdin and
   is registered with the run store's redactor first; with no terminal it does not prompt and
   prints the `secret-tool store` commands instead. gh's token is the operator's own
   login, broader than the fine-grained token below; to use a narrower one, store it over the
   keyring entry with `secret-tool store` (see [Manual setup](#manual-setup-reference));
3. signs in to Savvagent (the sign-in `login` runs) when there is no usable session for the
   endpoint, checks that the token has all six scopes the runner needs (naming each missing one,
   and signing in once more if an old session lacks some), and resolves the repository's slug and
   trunk with `resolve_repo`;
4. for a repository not yet configured: finds `claude` (the one on `PATH`, its symlink resolved,
   when it is the supported version, else `~/.local/share/claude/versions/<supported>`), `gh` and
   the `savvagent-sandbox-helper` next to the running binary (warning when it is inside a cargo
   `target/` directory, which `cargo clean` empties), takes `[commit]` from git, makes the
   **runner's clone** at `$XDG_DATA_HOME/savvagent-runner/clones/<slug>` (by default
   `~/.local/share/savvagent-runner/clones/<slug>`) with `credential.helper = !<gh> auth
   git-credential` in its own `.git/config`, and writes `config.toml` with `slots = 1` (or adds a
   `[[repos]]` entry to the existing one, keeping its text). A Rust repository (`Cargo.toml` or a
   `rust-toolchain` file at its top) whose runner has `~/.rustup` and `~/.cargo/bin` also gets the
   [toolchain grant](#a-repositorys-network-and-toolchain). What it writes is checked by the same
   validation `run` uses first;
5. checks what `run` will need, whether or not it wrote anything: a dry-run push from the clone
   in delivery's git environment, every [sandbox host prerequisite](#sandbox-host-setup) (each
   unmet one named with its fix), and that the `claude` the slots run is the supported version and
   readable by the slot's uid (every directory above it searchable by other users).

It exits non-zero and lists everything to fix when any check fails. Running it again is safe: a
repository already configured is left as it is (configuration and clone), and only the checks
run, so it doubles as a host check.

Delivery's git runs with `HOME` only: no global configuration and no D-Bus. gh 2.40 and later
keep their token in the system keyring, which that environment cannot reach, so on most hosts
the first dry-run push fails until gh's login is somewhere git can read it: sign gh in with
`gh auth login --insecure-storage` (the token is then in `~/.config/gh/hosts.yml`, readable by the
runner's user only), or give the clone an SSH remote whose key is in the runner's `ssh-agent`.
`init` says so when the check fails.

The default Claude Code install sits under `~/.local/share/claude/`, in directories only their
owner can enter, so a slot cannot run it: `init` names the closed directory, and `run`'s
preflight fails with "the slot user cannot read <dir>" rather than an unknown version.
`init --claude-dir [DIR]` fixes it: it copies the supported version (mode 0755) to
`<DIR>/<version>/claude`, making any missing directory 0755, and sets `claude` in the
configuration to the copy; the original install is only read. `DIR` defaults to
`/opt/savvagent-runner/claude`; make it once, owned by the runner's user, with
`sudo install -d -o "$USER" -m 0755 /opt/savvagent-runner/claude`. Every directory from `/` down to the
target must be a real directory (not a symlink), owned by the runner's user or root, and not
writable by its group or others unless it has the sticky bit (as `/tmp` has); otherwise `init`
refuses and names the directory, because whoever can write there could swap the binary the runner
executes. A copy the slot still cannot reach is reported with the closed directory. Run it again
after upgrading Claude Code to a newly supported version: it finds the installed `claude` afresh
(on `PATH`, else under `~/.local/share/claude/versions/`; a file under `DIR` is never the source)
and replaces the copy. When no supported `claude` is found, `init` reports that the copy was
skipped.

`run` takes jobs only from the configured repository whose checkout (or runner clone) it is started
in; `run --all` takes them from every configured repository, in order. Started anywhere else
without `--all`, it refuses, naming `--all` and `init`. A job in review for another repository,
recovered after a restart, is still watched either way.

### Manual setup (reference)

What `init` sets up, for doing it by hand or checking its work. None of it is a file in this
repository, and no secret ever goes on a command line.

1. **A Savvagent sign-in.** Tracker refuses personal API tokens, so the runner signs in with
   Savvagent's OAuth, once per host: `savvagent-runner login` (see
   [Savvagent sign-in and claims](#savvagent-sign-in-and-claims)). It asks for the scopes
   `jobs:read`, `jobs:write`, `repos:read`, `messages` (each slot registers its own agent
   identity), `tracker:read` and `tracker:write`, and keeps the refresh token in the keyring.
   `run` no longer accepts a personal token: while `SAVVAGENT_TOKEN` or the keyring's `api-token`
   entry is set it refuses to start, naming `login`.
2. **A model credential**: an Anthropic API key, or a Claude subscription's OAuth token. Either
   way it stays in the runner, and the sandbox only ever sees a per-run token for the runner's
   loopback model endpoint. `run` says at startup which one it uses, and refuses to start,
   naming both, when neither is set.
   - **An Anthropic API key with a spend cap**, dedicated to the runner (the per-job budget binds
     Claude Code, not every process in the sandbox). This is the recommended choice, and it wins
     when both are set.
   - **A Claude subscription OAuth token**, for an operator without an API key. Create it with
     `claude setup-token`, which prints a long-lived token meant for headless use. The runner
     never reads Claude Code's own login under `~/.claude`. The model endpoint sends the token
     as a bearer instead of `x-api-key`. The trade-off: there is no spend cap, only the
     subscription's usage limits, and jobs draw on the same limits as your own Claude sessions
     (`--max-budget-usd` still binds Claude Code). Check Anthropic's terms for your plan before
     you run agents unattended on a subscription.
3. **A GitHub token** for the repositories the runner delivers to: a fine-grained token limited
   to those repositories with **Pull requests: read and write**, **Metadata: read**, **Checks:
   read** and **Commit statuses: read** (the last two let a merge ask show the PR's check states;
   without them it says they could not be read), and **Contents: read and write** if
   `handoff.merge = "auto"`. gh gets it only as `GH_TOKEN` in an
   environment built from nothing.

   The model credential and the GitHub token are read from their environment variable, else from
   the desktop keyring; the Savvagent refresh token only from the keyring, where `login` put it. The
   keyring is read through `/usr/bin/secret-tool` (or `/bin/secret-tool`), which must answer
   within 10 seconds (unlock the keyring first). Store the keys once; `secret-tool store`
   prompts for the value (or reads it from stdin), so it lands in neither argv nor shell history:

   **On a host with no desktop** there is no graphical login to create the login keyring or to
   unlock it, and no prompter to ask for its password, so `secret-tool` fails (the keyring has no
   default collection) or times out (the collection is locked). `init`, `login` and `run` then
   name which of the two it is and point here. Use `savvagent-runner keyring`, in a terminal on the
   host, as the runner user (over `ssh -t`, say), where the user's session bus is reachable
   (`DBUS_SESSION_BUS_ADDRESS`, else `$XDG_RUNTIME_DIR/bus`):

   - **First setup:** with no default collection, `savvagent-runner keyring` asks for a new
     password twice (an empty one is refused, and nothing is created when the two differ),
     creates the `login` collection and makes it the default. Then run `init` (or `login` and the
     `secret-tool store` lines below).
   - **After a reboot:** the collection starts locked. Run `savvagent-runner keyring` again: it
     asks for the password once and unlocks it. A wrong password is an error (exit 1) and the
     keyring stays locked. When the collection is already unlocked it asks for nothing.

   It talks only to the gnome-keyring daemon already running on the session bus (the one the bus
   or the user's systemd started), through gnome-keyring's own master-password interface, so no
   GUI prompter is needed; it never starts a daemon. The password is read from the terminal with
   echo off, never from argv, the environment, a pipe or a file, and goes to the daemon over the
   user's private session bus socket. Other Secret Service providers (KeePassXC and the like) are
   created and unlocked with their own tools. **Do not use `gnome-keyring-daemon --unlock`** for
   this: it does not unlock the running daemon. It starts a second, orphan daemon that the
   session bus does not route to, so the keyring `secret-tool` reaches stays locked (and the
   orphan keeps running).


   ```sh
   savvagent-runner login
   secret-tool store --label=savvagent-runner service savvagent-runner kind anthropic-api-key
   # or, on a Claude subscription instead of an API key (paste the token `claude setup-token` prints):
   secret-tool store --label=savvagent-runner service savvagent-runner kind claude-oauth-token
   secret-tool store --label=savvagent-runner service savvagent-runner kind github-token
   ```

   | Secret | Environment variable | Keyring `kind` |
   |---|---|---|
   | Savvagent refresh token (from `login`) | none | `oauth-refresh-token` |
   | Anthropic API key | `ANTHROPIC_API_KEY` | `anthropic-api-key` |
   | Claude subscription OAuth token (from `claude setup-token`; used only when no API key is set) | `CLAUDE_CODE_OAUTH_TOKEN` | `claude-oauth-token` |
   | GitHub token | `GH_TOKEN` | `github-token` |

   A set, non-blank variable wins over the keyring. The runner registers every secret with the
   run store's redactor as soon as it has it (and each access token Savvagent issues), so none of
   them is written to a run record or a log.

   **Prefer the keyring (or a systemd credential) to environment variables.** A variable lives in
   the runner's process environment, where `/proc/<pid>/environ` shows it to anything running as
   the same user, and where every child process the runner starts inherits it unless it is
   scrubbed. The runner scrubs the environment of the processes it starts (git, gh, the sandbox
   and `secret-tool` get a bare one), but it cannot remove a variable from its own environment.
   Under systemd, do not put the secrets in `Environment=`: they are visible in the unit file and
   in `systemctl show`. `LoadCredential=` keeps them out of both, but the runner reads only the
   environment and the keyring, so a wrapper that exports a credential from
   `$CREDENTIALS_DIRECTORY` puts it back in the process environment. The keyring is the better
   home for every one of them.
4. **A clone per repository** that the runner owns, with push access set up in the clone's own
   configuration: an SSH remote whose key is in the runner's `ssh-agent` (`SSH_AUTH_SOCK` is
   passed to git; a deploy key with write access is enough), or a `credential.helper` in the
   clone's `.git/config`. git runs with no global or system configuration, so nothing in
   `~/.gitconfig` applies.
5. **The repository's `.savvagent/runner.toml`** on its trunk (gates, scope, budget, hand-off).
   The runner reads it from the base commit of every job, never from the agent's work.
6. **The host setup** in [Sandbox host setup](#sandbox-host-setup), `claude` at the supported
   version (see [Agents](#agents)), `gh`, git 2.42 or later, and the `savvagent-sandbox-helper`
   binary built from this workspace.
7. **The host configuration**, `$XDG_CONFIG_HOME/savvagent-runner/config.toml` (else
   `~/.config/savvagent-runner/config.toml`, or `--config <file>`). It names paths and
   repositories only, never a secret: it has no field for one, and unknown fields are refused.
   `slots` is 1 to 16, `endpoint` must be `https://` (plain `http://` only to `127.0.0.1` or
   `localhost`), `claude`, `gh`, `helper` and each `clone` are absolute paths, and `[[repos]]`
   needs at least one entry with a unique lowercase `slug`:

```toml
slots = 2                    # agents run at once, one sandbox uid each
# host = "build-1"           # default: the machine's hostname
# endpoint = "https://mcp.savvagent.com/mcp"
# update_check = false       # default true: see "Version and updates"
claude = "/home/runner/.local/bin/claude"
gh = "/usr/bin/gh"
helper = "/usr/local/libexec/savvagent-sandbox-helper"

[commit]                     # the identity the agent's commits must carry
name = "savvagent-runner"
email = "runner@example.com"

[[repos]]
slug = "runner"              # the Savvagent repo slug
github = "savvagent/runner"  # owner/name
clone = "/srv/savvagent-runner/clones/runner"
# remote = "origin"
# trunk = "main"
# crate_seed = true          # default false: see "A repository's crate seed"
```

Then start it, in a terminal or as a systemd user service (see
[Running as a systemd user service](#running-as-a-systemd-user-service)):

```sh
savvagent-runner run         # the repository of the current directory
savvagent-runner run --all   # every configured repository
```

The runner logs to stderr, one line per event (under systemd, the journal picks it up): why a
claim was released, a renewal refused, a job failed. `SAVVAGENT_RUNNER_LOG` sets the level, in
the `tracing` targets syntax (`warn`, or `warn,savvagent_runner_mcp=debug`); the default is
`info`. Every log line and panic message goes through the run store's redactor after it is
formatted, so none of the secrets (or any other registered token or known token shape)
reaches them, and control characters are escaped, so text from a job cannot break a line. The
runner's own startup and shutdown messages (`savvagent-runner: ...`) never carry a secret.

The runner refuses a personal Savvagent token, reads the model key and the GitHub token and
registers them with the run store's redactor, then builds every slot's sandbox and checks the
`claude` version, then reads the refresh token, signs in and only then registers its agent
identities with Savvagent, so a bad host fails before it claims anything. It needs
`XDG_RUNTIME_DIR` (an absolute path, at most 64 bytes with the runner's own part, so the
sandbox's socket paths fit) and keeps these under the runner's user:

| Directory | Mode | What |
|---|---|---|
| `$XDG_STATE_HOME/savvagent-runner/` | 0700 | claims state, locked against a second runner |
| `.../slots/<n>/` | 0711 | slot `n`'s home; each job's agent home is made inside it and handed to the slot |
| `.../gh/<repo slug>/` | 0700 | gh's configuration directory for that repository |
| `$XDG_RUNTIME_DIR/savvagent-runner/<n>/` | 0700 | slot `n`'s sandbox sockets |

Before it claims anything, the runner takes back and empties every slot's home, so no agent home
a crashed runner (or an agent that could not be stopped) left behind is seen by a later job.

`savvagent-runner status`, `show <job>` and `logs <job>` read the run store while it runs.

### Version and updates

There are no releases yet: a runner is built from a checkout of this repository, and its version
carries the commit it was built from as semver build metadata, `0.1.0+g54a6570d1c83` (the first 12
digits). Built where git or a repository is missing, it is the package version alone. Tower shows
the same version in the runner's heartbeat.

```sh
savvagent-runner version          # the version and the full build commit
savvagent-runner version --check  # also: is that commit behind savvagent/runner main?
```

`--check` asks GitHub's public compare API (`api.github.com`, no token) how the build commit
stands against `main`, and exits 0 when it is not behind (up to date, or a branch build ahead of
`main`), 1 when it is behind (or has diverged), and 2 when it cannot tell: offline, rate-limited,
a commit GitHub does not know (a local build), or a build with no commit. Clap's own usage errors
also exit 2.

`run` makes the same check once at startup, without waiting for it, within 5 seconds: it logs a
warning when the build is behind `main`, at `info` when it is current and at `debug` when it
cannot tell, and it never delays or fails the start. The request goes from the runner itself (not
a sandbox) to `api.github.com`, unauthenticated: it carries the build commit (in the URL and the
`User-Agent`), and GitHub sees the host's address. A build from a private fork's commit is told
"unknown". Set `update_check = false` in the host configuration on a host that cannot or must not
reach `api.github.com`. To update, pull `main`, build again and restart the runner.

### Running as a systemd user service

To keep the runner up without a terminal, run it as a service of the runner user's own systemd
instance (`systemctl --user`): it runs as that user, with its `XDG_RUNTIME_DIR`
(`/run/user/<uid>`) and session D-Bus, which the keyring needs. Set the host up with `init`
first. Then write `~/.config/systemd/user/savvagent-runner.service`:

```ini
[Unit]
Description=savvagent-runner

[Service]
Type=exec
# Every configured repository; or set WorkingDirectory= to one repository's
# checkout or runner clone and drop --all.
ExecStart=%h/.local/bin/savvagent-runner run --all
# Let the runner stop its own agents on SIGTERM; anything still left is killed
# when TimeoutStopSec runs out.
KillMode=mixed
TimeoutStopSec=60
Restart=on-failure
RestartSec=30
# Never inherit a secret from the user manager's environment.
UnsetEnvironment=ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN GH_TOKEN GITHUB_TOKEN SAVVAGENT_TOKEN
# Room for every slot's sandbox tasks (1024 each by default) plus the runner.
TasksMax=2048
# Environment=SAVVAGENT_RUNNER_LOG=info,savvagent_runner_mcp=debug

[Install]
WantedBy=default.target
```

Point `ExecStart=` at wherever you installed the binary (`%h` is the user's home). Start it, and
follow its log:

```sh
systemctl --user daemon-reload
systemctl --user enable --now savvagent-runner
systemctl --user status savvagent-runner
journalctl --user -u savvagent-runner -f
```

Notes:

- **Stopping.** `systemctl --user stop` sends SIGTERM to the runner alone (`KillMode=mixed`); it
  stops claiming, gives each agent 10 seconds to exit before killing it, and exits, normally
  within about 15 seconds. The jobs it was working are failed (`OTHER`: runner restarted) when it
  next starts. A second SIGTERM (`systemctl --user kill --kill-whom=main savvagent-runner`) exits at once.
- **Running with nobody logged in.** A user's systemd instance, and its services, stop when their
  last session ends. To keep the runner running after you log out, and start it at boot, enable
  lingering once: `sudo loginctl enable-linger <runner-user>`.
- **The keyring must be unlocked.** The Savvagent refresh token is read only from the keyring,
  and a rotated one is written back to it while the runner runs, so the keyring has to answer
  `secret-tool` (within 10 seconds) for as long as the service runs. A desktop session unlocks the
  login keyring when you sign in; with lingering and nobody signed in (after a reboot, say), it
  stays locked, and the runner refuses to start, saying the keyring is locked (or has no default
  collection) and pointing at `savvagent-runner keyring`. On a host with no desktop:
  - **First setup:** before `init`, run `savvagent-runner keyring` once in a terminal as the
    runner user (`ssh -t`). It creates the `login` collection, asking for its password twice
    (an empty one is refused), and makes it the default.
  - **After every reboot:** run `savvagent-runner keyring` again (it asks for the password once
    and unlocks the collection; a wrong one exits 1 with the keyring still locked), then
    `systemctl --user restart savvagent-runner`. `Restart=on-failure` retries every 30 seconds
    meanwhile, so a restart is needed only if you do not want to wait.

  It unlocks the gnome-keyring daemon the session bus already runs; see [Manual
  setup](#manual-setup-reference). Do not use `gnome-keyring-daemon --unlock`: it starts an orphan
  second daemon instead of unlocking the running one, and the runner still finds the keyring
  locked. Do not give the keyring an empty password, and do not keep its password in a file,
  script or unit to unlock it unattended: unlocking is a step a person takes at the terminal.
- **Secrets.** Keep them in the keyring, not in `Environment=` or `EnvironmentFile=` (both end
  up in the process environment; see [Manual setup](#manual-setup-reference)). A user service
  also inherits the user manager's environment, which a desktop session or `systemctl --user
  import-environment` can fill from your shell, and a set variable wins over the keyring: the
  unit's `UnsetEnvironment=` drops the runner's secret variables. Check the manager for them with
  `systemctl --user show-environment`, and remove any with `systemctl --user unset-environment`.
- **`login` and `init` need it stopped.** `login` takes the state directory's lock, and `init`
  expects the runner stopped: `systemctl --user stop savvagent-runner` first, and start it again
  after. When the Savvagent session has ended (a refresh token Savvagent refuses), the runner
  exits with an error and the service retries every 30 seconds until you stop it and run
  `login`.
- **SSH remotes.** A clone that pushes over SSH needs the runner's `ssh-agent` socket, which a
  user service does not inherit from your shell: set `Environment=SSH_AUTH_SOCK=...` to it (for
  example `%t/ssh-agent.socket` with an `ssh-agent` user service). The HTTPS clone `init` makes
  does not need it.
- **Task limit.** Sandboxed processes count towards the service's `TasksMax` and the user
  slice's (see [Sandbox](#sandbox)). Size the unit's for `slots` times the sandbox task limit plus
  room for the runner's own threads, and check both with
  `systemctl --user show savvagent-runner -p TasksMax` and
  `systemctl show user-$(id -u).slice -p TasksMax`.

### How the runner chooses jobs

The runner ranks nothing itself: Tower orders the work, and each slot claims the first job it can
(`crates/runner-mcp/src/dispatch.rs`).

**Which repositories.** `run` takes jobs only from the configured repository whose checkout or
runner clone it is started in (under systemd, the unit's `WorkingDirectory=`); `run --all` takes
them from every `[[repos]]` entry, in the order the host configuration lists them.

**Each slot's loop.** Every slot works on its own, as its own agent identity
(`runner@<host>.<slot>`):

1. For each repository in order, it calls Tower's `ready`, which lists the claimable jobs in the
   order to take them: priority (urgent, high, normal, low), then defects, features and tasks,
   then oldest first. A job whose dependencies are unfinished is not listed.
2. It calls `claim_jobs` on the first job, for an hour (renewed every 10 minutes while held).
3. A claim Tower refuses for that job (already claimed, wrong status, gone, issue closed) moves
   on to the next job, then to the next repository. Any other claim error (out of scope, an auth
   error) ends the round, and the slot starts again from the top after a minute.
4. When nothing could be claimed, the slot waits a minute and starts again. While Tower cannot be
   reached it backs off instead, from 5 seconds doubling to 5 minutes.

A slot is free again once its job's pull request is open: the review (watching the PR to its
merge) runs without a slot, so the slot claims its next job meanwhile. Tower's claim is atomic,
so no two slots or runners hold the same live claim; a claim not renewed within its hour lapses
and the job can be claimed again (a slot re-checks its job before it pushes).

What follows from this:

- **No filter in the runner.** It does not skip jobs by type, size or label: whatever `ready`
  lists for a repository, whatever agent type the job names, it tries to claim, and that job's
  ticket text reaches the agent. Anyone who can add or re-pend a job in a configured repository
  can therefore have the runner act on it: limit that with Tower and Tracker permissions, and
  keep human review on the PR.
- **Steering a runner.** An owner or admin can scope it to named tickets with Tower's
  `set_session_scope`: `ready` then lists, and `claim_jobs` accepts, only those. This is
  coordination, not a security control. Prefer `account:<user id>` with an account dedicated to
  the runner: a `client:` scope ends when `login` registers a new OAuth client, and an
  `identity:runner@<host>.<slot>` scope covers only that slot, so a slot added later is unscoped.
- **Repository order is strict.** With `--all`, a later repository is reached only when no job in
  the ones before it could be claimed, so an urgent job in the second repository waits behind a
  low-priority one in the first, and a busy (or flooded) first repository can hold every slot.
  When that matters, give a repository its own runner (on another host, or as another user: one
  runner per user holds the state lock).
- **When it stops claiming.** On SIGINT or SIGTERM, or when the Savvagent session ends, it
  claims nothing more and stops (see the Stopping note under
  [Running as a systemd user service](#running-as-a-systemd-user-service)). When the model API
  refuses the credential, it stops claiming on every slot, hands that job back to the queue
  (`repend_job`, or fails it if Tower will not take it back) and stays up idle until it is
  restarted with a working credential; jobs other slots hold run on.
- **After a restart**, before it claims anything, it resolves the claims it held: a job that was
  mid-run is failed (`OTHER`: runner restarted), and a job in review is watched again.

### A repository's network and toolchain

By default a repository's commands (its bootstrap, gates and evidence commands) and its agent run
with no network egress and nothing under the runner's home visible. A repository that needs a
package registry or a toolchain installed under the runner's home (`~/.rustup`, say) gets them
from a `[repos.sandbox]` table under its `[[repos]]` entry in the host configuration:

| Key | What |
|---|---|
| `egress` | Hosts its commands and agent may reach through the egress proxy: `host`, `host:port`, `*.domain` or `*.domain:port` (port 443 by default). DNS names with at least two labels only: no IP address, no `localhost`, no `*.io`. A wildcard is refused when its domain is a public suffix (`*.co.uk`, `*.github.io`, per the vendored Public Suffix List) or one of a short built-in list of shared multi-tenant cloud domains the Public Suffix List lacks (`amazonaws.com`, `cloudfront.net`, `googleusercontent.com`, `appspot.com`, `azure.com`, `windows.net`, `azurewebsites.net`, `cloudapp.net`, `herokuapp.com`), because anyone can get a host under them; the list is not exhaustive, and a wildcard over a subdomain you own under one (`*.mybucket.s3.amazonaws.com`) follows the Public Suffix List rule. At most 32. |
| `expose` | Directories mounted read-only (and nosuid, nodev, without the mounts nested inside them) at the same path. Absolute, normalized, at most 16. |
| `path` | Directories put in front of the default `PATH` (`/usr/local/bin:/usr/bin:/bin`); each inside an `expose` entry. At most 8. |
| `env` | Variables set for every command and the agent. A value is plain text, or `{job_cache}` / `{job_cache}/<relative path>`: the job's own cache directory (owned by the slot, made before the bootstrap, separate from the agent's home, and removed with the job), for a tool's writable cache. Names the sandbox, the runner or the agent set (`PATH`, `HOME`, the proxy variables, `LD_*`, `SAVVAGENT_*`, `ANTHROPIC_*`, `CLAUDE_*`, `GH_*`, `GITHUB_*`, `GIT_*`, `SSH_*`, `XDG_*`, ...), names that make every shell or interpreter load code or certificates (`NODE_*`, `PYTHON*`, `PERL5*`, `RUBY*`, `JAVA_TOOL_OPTIONS`, `BASH_ENV`, `ENV`, `GCONV_PATH`, `SSL_CERT_FILE`, `SSL_CERT_DIR`), names that look like a credential, and a URL with a `user@` in it are refused. At most 16. |

This table is the only grant. The repository's `runner.toml` has no key for any of it: an agent's
branch can edit that file, and a merged change to it would apply to every later job, so nothing a
repository writes can widen its own egress or reach into the runner's home.

The Public Suffix List is vendored under MPL-2.0 at
`crates/savvagent-runner/src/host_config/public_suffix_list.dat` and refreshed with `just psl`.

When it starts, the runner checks every exposed directory and refuses to run if one:

- is not a directory named by its canonical path (no symlink anywhere in it), or does not exist;
- contains one of the runner's homes (the one in `/etc/passwd` and `$HOME` when it differs: the
  sandbox hides both), or overlaps (contains, or sits inside) `/run`, the runner's state, runtime
  and configuration directories, the run store, a repository clone, the XDG config, data, state
  and runtime directories, or, under each home, `~/.ssh`, `~/.gnupg`, `~/.config` (gh's token),
  `~/.local/share` (the keyring), `~/.local/state`, `~/.cargo/credentials.toml`,
  `~/.cargo/config.toml` (which may hold a registry token), `~/.claude`, `~/.claude.json`,
  `~/.fly`, `~/.vault-token`, `~/.terraform.d`, `~/.azure`, `~/.mozilla`, the shell histories,
  `~/.aws`, `~/.docker`, `~/.kube`, `~/.password-store`, `~/.pki`, `~/.netrc`,
  `~/.git-credentials`, `~/.npmrc` or `~/.pypirc` (whether or not they exist yet);
- holds a credentials file at its top (`credentials`, `credentials.toml`, `config`,
  `config.toml`, `.netrc`, `.git-credentials`, `.npmrc`, `.pypirc`, `hosts.yml`); only the top is
  looked at, so expose the narrowest directory that works.

The list under the home is not exhaustive: expose toolchain directories only, never a source
tree or a directory other programs keep their state in. An exposure needs the runner's home to
be known (from `/etc/passwd` or an absolute `HOME`), so the locations under it can be checked. A
filesystem mounted inside an exposed directory is not carried along: it shows as an empty
directory, so expose it as an entry of its own. The sandbox itself also refuses, on every
command, a read-only exposure that contains a directory it hides.

So `~/.cargo` itself can never be exposed (it holds the crates.io token, now or later); expose
`~/.cargo/bin`.
The sandbox helper opens every exposed path with symlinks refused when it mounts it, so a path
changed after the check fails the command rather than mounting something else.

What a Rust repository needs:

- the toolchain its `rust-toolchain.toml` names already installed by rustup (with the components
  it lists): `~/.rustup` is read-only in the sandbox, so rustup cannot install anything there;
- `~/.rustup` and `~/.cargo/bin` exposed, `~/.cargo/bin` on `path`, and `RUSTUP_HOME` pointing
  at `~/.rustup` (inside the sandbox `HOME` is the slot's home, not the runner's);
- `CARGO_HOME = "{job_cache}/cargo"`: cargo's registry cache, written by the slot, one per job
  (each job downloads its crates again, unless the repository has a
  [crate seed](#a-repositorys-crate-seed)). It is also the default for the bootstrap, gates and
  evidence commands when `env` sets no `CARGO_HOME`, so cargo never reads a
  `~/.cargo/config.toml` from the slot's home, which outlives the job;
- egress to `index.crates.io` and `static.crates.io` (the sparse index and the crate downloads);
- any tool the gates run (`cargo-nextest`, say) installed in `~/.cargo/bin`.

Unless `env` sets them, `RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WRAPPER` and `RUSTC_WORKSPACE_WRAPPER`
are set empty for the bootstrap, gates and evidence commands, so cargo runs no wrapper a
configuration file names. Before the quick gate and the full gate the runner removes every
`.cargo/config` and `.cargo/config.toml` in the worktree that git does not track (ignored or
not): only a committed one, which is in the pull request's diff, reaches a gate.

#### A repository's crate seed

The job cache is made fresh before the bootstrap and again before the verify gate and the full
gate (so nothing the agent or an earlier gate wrote there steers a gate), and each fresh cache
would download every crate again. `crate_seed = true` in a `[[repos]]` entry (off by default)
pre-fills each fresh job cache instead:

- **Where it lives.** `<state>/crate-seeds/<slug>` (`~/.local/state/savvagent-runner/crate-seeds/<slug>`
  by default), 0700 and the runner's: one per repository, never shared between repositories,
  not under any slot's home (`<state>/slots/<n>`), never mounted into a sandbox, and under the
  state directory, which no `expose` entry may overlap. Its `cargo/` is the fill's
  `CARGO_HOME`; its `Cargo.lock` is the lockfile it was last filled from.
- **When it is filled.** Before each job's prepare, the runner fetches the trunk into its clone
  and reads the base commit's `Cargo.lock` from git. Only when that differs from the one the seed
  was last filled from does it export the base commit's tree from git into the seed's own
  `checkout/` (never a job's worktree or job cache), remove every symlink, `.cargo` (file or
  directory), `rust-toolchain` and `rust-toolchain.toml` from it, and run
  `cargo fetch --locked` there, as the runner, outside the sandbox, with the seed's `CARGO_HOME`,
  an empty `HOME` of the seed's own (so none of the operator's git, ssh or netrc configuration
  applies) and an environment built from nothing but `PATH`, `RUSTUP_HOME` (the runner's, or
  `~/.rustup`), `LANG` and `LC_ALL` (no repository variable, no token). Before cargo runs, the
  fill refuses a `Cargo.lock` that locks a package from anywhere but crates.io (a git source,
  another registry) or without a checksum, and any `Cargo.toml` in the tree that names a `git` or
  `registry` dependency, a `[patch]` or `[replace]`, or a `path`, `workspace` or workspace member
  outside the tree: the runner's cargo reaches only crates.io and reads only the tree. Crates the
  new lockfile no longer names are pruned, and every `.crate` in the seed is checked against the
  sha256 in `Cargo.lock` before and after the fetch: one that does not match (say, half written
  by a fill that was killed) is removed, and a fill that still leaves one fails. The
  `cargo` is the first one in the repository's `[repos.sandbox] path`, else in the runner's
  `PATH`. The runner's own host needs to reach `index.crates.io` and `static.crates.io`.
- **How a job gets it.** Each fresh job cache (the first and each reset before a gate) gets
  copies (never hard links, so the slot holds no runner-owned inode) of the seed's `.crate` files
  under `<CARGO_HOME>/registry/cache/`, made by the runner before the cache is handed to the
  slot, which then owns them. `CARGO_HOME` must be in the job cache (`{job_cache}/...`, or
  unset); a fixed `CARGO_HOME` with `crate_seed = true` is refused at startup.
- **Why only the runner writes it.** The seed outlives jobs and feeds every later job's gates.
  If a job, its agent or the code a gate runs could write to it, one job could plant a crate or
  a cargo config that steers another job's gates. So nothing is ever copied from a job cache or
  a worktree into it, and the fill runs only on the trunk's committed tree.

A failed fill (no network, a lockfile cargo refuses) or a failed copy (a missing or unreadable
seed) is logged as a warning, and the job goes on with an empty job cache, as without the seed.
When cargo itself failed (no network, a timeout, a checksum mismatch), the same `Cargo.lock` is
not tried again for 15 minutes (a changed one is tried at once), so a host without network does
not hold every job start for a fetch timeout; remove `<seed>/Cargo.lock.failed` to try at once. A
failure on the runner's side (no `cargo`, a full disk) is tried again by the next job.

#### Running the runner on this repository

This repository's own [`.savvagent/runner.toml`](.savvagent/runner.toml) runs `cargo fmt`,
`cargo clippy` and the tests in the sandbox. Two differences from `just ci`, both because of the
sandbox: the tests that start real sandboxes (the `savvagent-sandbox`, `runner-prepare` and
`runner-verify` integration tests) cannot run in one, since the sandbox has no nested user
namespaces, and `cargo deny` is left out, since it fetches the advisory database from
github.com, which the sandbox does not reach. The merge gate (`just ci` on the host) runs both
before a person merges.

The quick gate runs the tests with [cargo-nextest](https://nexte.st)'s `ci` profile
([`.config/nextest.toml`](.config/nextest.toml)), so it writes JUnit to
`target/nextest/ci/junit.xml` (`gate.junit`) and the runner can confirm `{"test": id}` evidence
and name a red baseline's failing tests. A test id is nextest's binary id and the test's path,
joined by `::`: `savvagent-runner-config::config::bad_glob` for an integration test,
`savvagent-runner-verify::evidence::tests::<name>` for a unit test. Evidence may also name a
test the way nextest prints it, with a space for the `::` after the binary id. nextest runs no
doctests, so the gate runs them first with `cargo test --doc`; the full gate and `just ci` stay on
`cargo test`. The runner's user needs cargo-nextest in its `~/.cargo/bin`
(`cargo install --locked cargo-nextest@0.9.151`, once per host: the version the gate was written
against). Without it, with one too old for the gate's `kind()` and `binary()` filters, or with a
`CARGO_TARGET_DIR` that moves the JUnit out of the worktree's `target/`, the baseline is red and
every job on this repository stops before its agent starts.

The host configuration entry (with the runner's user `runner`, home `/home/runner`):

```toml
[[repos]]
slug = "runner"
github = "savvagent/runner"
clone = "/srv/savvagent-runner/clones/runner"

[repos.sandbox]
egress = ["index.crates.io", "static.crates.io"]
expose = ["/home/runner/.rustup", "/home/runner/.cargo/bin"]
path = ["/home/runner/.cargo/bin"]
env = { RUSTUP_HOME = "/home/runner/.rustup", CARGO_HOME = "{job_cache}/cargo" }
```

## Savvagent sign-in and claims

The runner talks to Savvagent's unified MCP endpoint (`https://mcp.savvagent.com/mcp`) through
`crates/runner-mcp`, as an OAuth public client. Sign it in once per host, with the runner stopped
(`login` takes the state directory's lock, so it refuses while a runner is running):

```sh
savvagent-runner login               # opens the browser
savvagent-runner login --no-browser  # prints the URL; paste back the redirect URL
```

`login` discovers the authorization server from the configured `endpoint` (its
`/.well-known/oauth-protected-resource` metadata, then the server's
`/.well-known/oauth-authorization-server`), registers the runner as a public client with a
`http://127.0.0.1:<port>/callback` redirect (no client secret), and runs the authorization code
grant with PKCE (S256), a random `state` and the endpoint as `resource`. In the browser, a
listener on `127.0.0.1` does both ends: the browser is started with `/usr/bin/xdg-open`, in an
environment reduced to what a desktop session needs, on a one-time `127.0.0.1` link (never the
authorization URL, whose `state` every local user could read in a command line), which sends it
on to Savvagent; the listener then takes the redirect back carrying this login's `state` and
ignores any other request. A second visit to the one-time link stops the login. With
`--no-browser`, or when there is no `DISPLAY` or `WAYLAND_DISPLAY`, it prints the authorization
URL; after signing in, the browser fails to load the `127.0.0.1` page, and you paste that page's
whole URL back. A redirect whose `state` is not this login's, or that carries an error, is
refused, and nothing is stored. On a host shared with other users, run `login` in a terminal only
you can see, and mount `/proc` with `hidepid=2`.

What it keeps:

| What | Where |
|---|---|
| The refresh token | the keyring, `service savvagent-runner kind oauth-refresh-token` (written through `secret-tool store`'s stdin) |
| The client id, redirect URI, issuer and endpoint (no secret) | `$XDG_STATE_HOME/savvagent-runner/oauth-client.json`, 0600 |
| The access token | `run`'s memory only |

A later `login` reuses the client when its loopback port is free (so the runner's Tower session
stays the same), and registers a new one otherwise.

`run` gets an access token from the refresh token before it registers anything, refreshes it a
minute before it expires (or after a 401, once), and, when Savvagent rotates the refresh token,
stores the new one in the keyring before using the new access token. A refresh token Savvagent
refuses (or a rotated one the keyring would not take) stops the runner with a message naming
`savvagent-runner login`. The access token, refresh token, authorization code and PKCE verifier
are registered with the run store's redactor as soon as they exist; none is ever on a command
line.

Tower ties a claim to the OAuth client's session (`client:<client id>`), which stays the same
across refreshes and restarts. Moving from a personal token to `login` starts a new session:
stop the runner while it holds no claims (claims held under the old token can no longer be
renewed and lapse within an hour), remove the old token (`unset SAVVAGENT_TOKEN`, `secret-tool
clear service savvagent-runner kind api-token`), run `login`, then start `run`.

Each slot registers its own agent identity, `runner@<host>.<slot>`, and the runner one more,
`runner@<host>`, for its heartbeat: every 30 seconds it sends Tower's `runner_heartbeat` with its
host, version and each slot's job and phase (`idle` for an empty slot), so the Tower console shows
it alive. Claims are labelled `runner@<host>/<slot>`, which is how the console attributes a job to
its runner. Each phase change of a job also goes to Tower's job log (`append_job_log`) with the
detector hits behind it (a merged job's final `done` is not sent: its claim was handed on), and a
job that fails or escalates uploads its failing phase's agent transcript and gate logs, at most
64 KiB in all, redacted by the run store's redactor first, once the job is failed. Both are best effort: a beat or upload that fails is logged and never changes, retries
or delays a job. The claims the runner holds,
with their tokens, are kept in `$XDG_STATE_HOME/savvagent-runner/claims.json` (by default
`~/.local/state/savvagent-runner/`), mode 0600 in a 0700 directory owned by the runner's user; a
lock beside it keeps a second runner off the same state. After a restart the runner fails each job
that was mid-run (`OTHER`: runner restarted) and resumes watching each job that was in review.

## Sandbox

Everything that executes repo code (bootstrap, gates, evidence commands and the agent itself) runs
through the `Executor` in `crates/savvagent-sandbox`, never as the runner's own user. Each command
gets fresh Linux user, network, mount, PID, IPC and UTS namespaces:

- **A per-slot user.** The command runs as the slot's uid and gid: subordinate ids of the runner's
  user from `/etc/subuid` and `/etc/subgid`, mapped by the setuid `newuidmap`/`newgidmap`. To the
  kernel that is a different user from the runner, so the runner's 0600 state file and its
  processes are out of reach. No account is created; the slot user has no passwd entry.
- **Egress allowlist.** The sandbox's network namespace has only loopback. A bridge on
  `127.0.0.1:3128` forwards to an HTTP CONNECT proxy in the runner, which resolves and dials only
  the `host:port` pairs the request allows (package registries, the git remote). The
  `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY` variables point at the bridge. Only CONNECT is proxied, so
  HTTPS and git over HTTPS work; plain HTTP through the proxy and git over ssh do not. DNS is not
  available inside; the proxy resolves names.
- **Loopback services.** A request can add runner-side services (`ExecRequest::service`): each is
  bridged from `127.0.0.1:<port>` inside the sandbox to a unix socket the runner serves in the
  command's private directory, so the runner can answer the sandbox without giving it egress or a
  secret. A request with services also gets `NO_PROXY`/`no_proxy` set to
  `localhost,127.0.0.1,::1`, so clients reach them directly instead of through the CONNECT proxy.
  The model API is reached this way (see Agents).
- **A narrow view of the filesystem.** The runner's `$HOME` and `/run` (which holds the host's
  resolver and bus sockets) are covered with empty tmpfs; `/tmp`, `/var/tmp` and `/dev/shm` are
  private. The working directory, the slot's home and directories the request exposes (canonical
  paths only, no symlinked components) are mounted back at the same paths; Unix permissions still apply inside them. A directory can be exposed
  read-only instead: it is mounted without the mounts nested inside it and remounted read-only,
  nosuid and nodev. A toolchain under the runner's home (`~/.rustup`, `~/.cargo/bin`) is exposed
  that way, from the host configuration (see
  [A repository's network and toolchain](#a-repositorys-network-and-toolchain)).
- **An allowlisted environment.** It starts empty: `PATH`, `HOME` (the slot's), `LANG`, `TMPDIR`
  and the proxy variables, plus names the request inherits or sets. `SAVVAGENT_*`, `GH_TOKEN`,
  `GITHUB_TOKEN`, `SSH_AUTH_SOCK`, `LD_*` and similar are refused outright, and names that look like
  credentials can't be inherited, only set deliberately (the agent's per-run model token). The
  environment reaches the command on the head of its stdin, never in argv or in the environment of any process
  running as the runner's uid.
- **`.git` read-only.** `Executor::prepare_workspace` hands everything except `.git` to the slot
  and leaves the worktree root runner-owned with mode `1770` (the slot's group), so the slot can't write, rename or
  delete `.git`; `reclaim_workspace` takes the tree back before the runner stages and commits.
  Commands run with umask `022` so the runner can read what they wrote. The slot controls every
  file in the worktree, so the runner must run git on it with an explicit `--git-dir`, hooks
  disabled (`core.hooksPath=/dev/null`) and `core.fsmonitor=false`. A git worktree's `.git` file
  points at the main repository's gitdir, which is under the hidden home unless exposed.
- **A timeout.** On timeout the runner kills the sandbox's process group; `unshare --kill-child`
  and the PID namespace take every process inside down too, including ones that called `setsid`.
- **Resource limits.** Every command runs under rlimits set after the switch to the slot's uid and
  before `exec`, soft and hard alike (`SandboxConfig::limits`, `ResourceLimits`): private
  writable memory per process (`RLIMIT_DATA`, default 8 GiB; address-space reservations such as
  V8's don't count), processes and threads in the sandbox (`RLIMIT_NPROC`, default 1024, checked
  per user namespace so sandboxes don't share it), optional CPU seconds per process
  (`RLIMIT_CPU`, off by default: the timeout bounds wall time), and no core dumps. A limit above
  the runner's own hard limit is clamped to it. Sandboxed processes have `oom_score_adj` 1000, so
  under memory pressure the kernel kills them before the runner. Their tasks also count towards
  the runner user's `RLIMIT_NPROC` and the runner's cgroup `pids.max` (systemd `TasksMax`): size
  those for every slot's task limit plus the runner's own threads.
- **Dies with the runner.** The sandbox's PID 1 holds a connection to a socket the runner binds
  in the command's private directory and never accepts. If the runner process dies, even by
  SIGKILL, the connection is reset, PID 1 exits and the kernel kills everything in the sandbox.
- **Only the standard streams.** The helper closes every inherited descriptor above stderr before
  doing anything else, so a descriptor leaked in the runner without close-on-exec never reaches
  the command.
- **Hardening.** Nested user namespaces are disabled inside the sandbox; the private tmpfs mounts
  are capped at 1 GiB each; the egress proxy refuses names that resolve to loopback, private,
  link-local or other non-public addresses (a literal address is allowed only when the allowlist
  names it); relays are capped at 256 connections and time out after 15 idle minutes. The
  worktree root is `1770` with the slot's group, and the slot's home is `0700`.

Known limits: memory is bounded per process, not per sandbox (a sandbox can use up to tasks x
memory, plus its private tmpfs mounts); a cgroup v2 subtree would bound the total but needs a
delegated cgroup the host must set up. There is no seccomp filter. Keep credentials out of
`.git/config` (the slot can read `.git`), and give the runner's subordinate id range to the runner
alone (not shared with rootless containers).

### Sandbox host setup

The sandbox needs no root at run time, but the host must provide (one-time, by an administrator):

- Linux 5.2 or later with unprivileged user namespaces enabled. On Ubuntu 23.10 and later,
  AppArmor restricts them: `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (persist
  it in `/etc/sysctl.d/`), or ship an AppArmor profile for `unshare` that allows `userns`.
- `newuidmap` and `newgidmap` (Debian/Ubuntu package `uidmap`, Fedora `shadow-utils`).
- util-linux 2.38 or later (`unshare --map-users`) and iproute2 (`ip`).
- A subordinate uid and gid range for the user the runner runs as, one id per slot. Most
  distributions create one with the user; otherwise
  `sudo usermod --add-subuids 200000-265535 --add-subgids 200000-265535 <runner-user>`.
- `fs.protected_hardlinks=1` and `fs.protected_symlinks=1` (the defaults on mainstream
  distributions; `Executor::new` refuses to start without them).

Slot `n` runs as `start + n` of the user's first range (`SubordinateIds::slot`). The sandbox's
integration tests (`cargo test -p savvagent-sandbox`) need the same setup and fail, rather than
skip, without it; `just ci` needs it on the host.

The tests hand temporary directories to slot uids and take them back when they finish. Older
versions of them left slot-owned `slot-home` directories under `/tmp/.tmp*` that the runner's
user can't delete. This removes them from a user namespace where the runner's user is root and the
subordinate range is mapped (util-linux 2.38 or later, no root needed); run it while no sandbox
test is running:

```sh
find /tmp -maxdepth 1 -name '.tmp*' -user "$(id -u)" -mmin +60 -exec test -d '{}/slot-home' ';' -print0 | xargs -0r unshare --user --map-root-user --map-auto rm -rf --
```

## Prepare and blame

Before an agent starts, `crates/runner-prepare` fetches the repository's default branch, reads
`.savvagent/runner.toml` from that commit's tree in git (never from a file repo code could have
changed), creates the job's worktree on a branch rendered from `branch_format` and
`branch_types` (each part and the whole name validated as a git ref), hands it to the slot, runs
the `bootstrap` commands, and runs `gate.quick` on the base commit. Every repo command runs
through the sandbox `Executor`. git runs as the runner with hooks and fsmonitor off, a cleared
environment, no system or global configuration (a host's filter drivers, such as git-lfs, must
not run on untrusted content), and timeouts; a credential helper for fetching belongs in the
runner clone's own `.git/config`, never a token in the remote URL. A failed prepare removes its
worktree and branch again. Repo
commands get no access to the runner's clone, so a gate or bootstrap step can't use git on the
repository itself.

The gate's JUnit (`gate.junit`) is removed before each run and read afterwards without following
symlinks, capped at 32 MiB; a test with `<skipped>` never counts as passed. The base commit's
failing tests are the job's `baseline_failures`: later gate runs attribute to the job only
failures not in that set, plus any red gate that names no failing test (a compile error, a
timeout). A baseline with more failures than `gate.baseline_red_limit`, or one that is red
without naming a test, stops the job before the agent starts (`GATE_FAILED`, "main is red").

Before a job's branch is pushed, `scan_push` reads every object the push would send (commits
with their messages, trees, blobs, across the branch's whole history since the base) and reports
any that hold a registered secret or a known token shape. A registered secret is a finding
anywhere. A token shape in a file is a finding only when the change introduces it: a string that
the same path does not already hold, as many times, on a commit the remote has (so editing a file
that already carries a fixture key on trunk is not blocked, but a new key, another copy of an old
one, or a fixture in a new or renamed path is). Commit messages, trees and tags are scanned as
before. It takes full SHAs only, ignores replace refs and grafts, and fails closed on limits;
push exactly the scanned SHA, and only when the scan returns no findings.

## Agents

`crates/runner-agent` is the runner's boundary to coding agents. Each job's agent gets one prompt,
`contract.md`, on stdin: the issue's goal, checks, guardrails and non-goals fenced as data, the
runner's fixed rules, the baseline and, on a retry, what failed. The Claude Code adapter runs
`claude -p --output-format stream-json` through the sandbox with a fixed tool allowlist, no MCP
servers and no outside settings, and maps the stream to events. It supports exactly `claude` 2.1.341 (Claude Code changes flags
even in patch releases) and refuses any other version at preflight, as well as a host with
managed Claude Code configuration under `/etc/claude-code`. Widening the range means re-checking
the flags against `claude --help` and re-recording the fixtures in
`crates/runner-agent/tests/fixtures/`.

The model credential (the API key, or a subscription's OAuth token) never enters the sandbox. Each
run starts a model endpoint in the runner
(`model_proxy`), reached inside the sandbox on `127.0.0.1:3129` through `ANTHROPIC_BASE_URL`.
The agent's `ANTHROPIC_API_KEY` is a random per-run token that only that endpoint accepts. The
endpoint checks the token and forwards one request per connection, with strict HTTP framing,
to `api.anthropic.com` over TLS with the real credential in place of the token: the key in
`x-api-key`, or the OAuth token as `authorization: Bearer` with the `oauth-2025-04-20`
`anthropic-beta` flag that the endpoint adds itself (re-check that flag whenever the supported
Claude Code version changes). It forwards only the
model calls Claude Code makes (`POST /v1/messages`, `POST /v1/messages/count_tokens`, `GET
/v1/models`), refuses bodies that ask the API to reach further (MCP servers, server tools such as
web fetch, URL or file sources, uploaded files, duplicate keys) and passes on only known headers
and `anthropic-beta` flags, so code in the sandbox that
reads the token can't use the key to get past the egress allowlist or read other data under the
key. The model API is not on the sandbox's egress allowlist. The credential and the run's token are both redacted
from the transcript. The proxy doesn't meter spend (`--max-budget-usd` binds Claude Code, not other
processes in the sandbox), so use a dedicated key with a spend cap for unattended runs; a subscription has no spend cap,
only its usage limits.
`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB` is left off; the adapter's module docs say why.

The live smoke tests (`crates/runner-agent/tests/live.rs`) run a real `claude` in the sandbox.
They are ignored by default (run them with `--ignored`) and need `SAVVAGENT_TEST_CLAUDE`,
`SAVVAGENT_TEST_HELPER`, `SAVVAGENT_TEST_SLOT_HOME` and `SAVVAGENT_TEST_RUNTIME_DIR` (a short
path: socket paths must fit in 108 bytes). `live_claude_reads_a_file_in_the_sandbox` also needs
`ANTHROPIC_API_KEY`; `live_the_model_api_is_reached_through_the_runner` uses a deliberately invalid
key and checks that the API's own authentication error comes back. `just ci` doesn't run them.

## Supervisor

`crates/runner-supervisor` watches an agent while it works. Every event goes to the run's
`events.jsonl`, and four detectors act on what they see:

| Detector | Signal | Action |
|---|---|---|
| Stall | no tool call and no worktree change for `policy.stall_minutes` | stop, retry |
| Loop | the same tool and input 3 times in the last 20 calls | stop, retry |
| Scope | a change outside `scope.allow`, inside `scope.deny`, or to a `scope.immutable` file that exists at the base commit | revert it and resume the agent with the rule; a second offence ends the run |
| Budget | cost above `budget.per_job_usd`, or the job's wall clock above `policy.max_job_minutes` | stop, escalate |

Retries count against `policy.retries` and resumes against `policy.max_resumes`; running out of
either ends the run `escalated`. Scope globs read like gitignore: `*` stays in one directory, `**`
crosses them, and a pattern without `/` matches at any depth. With no `[scope]`, the agent may
change anything except `.github/**` and `.savvagent/**`. Whatever the config says, it may never
touch `.savvagent/**` or anything named `.git`, or create a nested repository. Reverts open every
path from the worktree root with `O_NOFOLLOW`, so a symlink the agent planted is never followed,
and replace files rather than writing through them. Files git ignores still count against
`scope.deny` and the built-in rules (but not `scope.allow`, since build output is ignored too).
git runs with no host configuration and never enters a submodule; a base commit that has
submodules is not supported yet. What the supervisor offers for Tracker is a
note built only from the runner's own words and numbers; the agent's text stays in the run record.
The full scope check also runs after every stall or loop retry, and at verify, so a change only
the full walk finds (an ignored file under `scope.deny`, a nested repository) is caught there too.

## Verify

`crates/runner-verify` decides, after the agent exits, whether the job is done. The agent's
account is never taken on trust:

1. The full scope check runs first; an out-of-scope change is reverted and the agent resumed.
2. `report.json` in the worktree root is read as hostile input: opened with `O_NOFOLLOW` and
   `O_NONBLOCK`, a regular file of at most 64 KiB, UTF-8, and the contract's schema exactly
   (unknown fields refused, every string and list capped). It is kept, redacted, in the run
   record and removed from the tree. A missing or invalid report takes one retry; a second fails
   the job `OTHER`.
3. Ignored files are removed and the tree is committed by the runner (no hooks, no signing).
   Bootstrap runs again in the sandbox before the gate, since its installs usually live in
   ignored paths; a bootstrap the agent's change breaks retries the job.
4. An escalation is allowed only for a reason in `policy.human_only`, with the fields its kind
   needs: it becomes an `escalate_issue` request and `BLOCKED_ON_HUMAN`. Any other is resumed
   ("this is yours to do"); a second fails the job `OTHER`.
5. The quick gate runs in the slot's sandbox. Failures not on the base commit retry the job with
   the failing tests and the gate's output, and feed the loop detector. Whatever the gate writes
   is reset away before delivery.
6. `policy.max_diff_lines`, when set, caps the change against the base commit.
7. Every acceptance check needs evidence the runner confirms itself: `{"test": id}` passed (not
   skipped) in this gate run (several ids joined by `;` must all pass); `{"command": name}`, an `[evidence.commands]` entry the runner runs
   in the sandbox (a report never supplies a command line); or `{"file", "symbol"}`, a changed
   file with the symbol on a line the change adds. A check without it sends the agent back once,
   then becomes a `SPEC_AMBIGUOUS` decision escalation.
8. A related follow-up within `policy.fix_allowance_lines` is done now, on the branch; if its
   diff grows past twice the allowance the branch is reset to before it and it is filed instead.
   Other follow-ups become `file_issue` requests, at most 5 per job: a triage task whose spec is
   the runner's ("review this proposal"), with the agent's text quoted in the body.

Verify calls no Tower tool: it returns a verdict carrying the typed requests, with the run's
phase already written, and the orchestrator sends them. Agent text bound for Tracker (an
escalation's fields, a follow-up's title and why) is redacted first and marked as agent-written;
the notes verify writes are the runner's own words.

Evidence is not a security boundary: the gate and evidence commands run the agent's tree, so
whatever they call (test helpers, scripts, a Makefile) is code the agent could have changed. List
those files under `scope.immutable` so a change to them is reverted, and keep human review of the
pull request as the final check. A gate that exits 0 without a usable JUnit file counts as red.

## Deliver

`crates/runner-deliver` turns a verified attempt into a pull request and follows it to the end
(design §6.8):

1. Every commit on the branch must carry the runner's commit identity; anything else is not
   pushed.
2. `scan_push` checks every object the push would send for registered secrets and token shapes
   the change introduces (a shape already on the same path at the base does not count).
   A finding, or a scan that can't finish, pushes nothing and asks a human (`BLOCKED_ON_HUMAN`).
3. The push runs from the runner's own clone (never the slot's worktree), with hooks, fsmonitor and
   the `ext::` transport off, and sends exactly the scanned commit with
   `--force-with-lease`, so a branch someone else moved is never overwritten. A push the remote
   refuses fails the job `TOOL_ERROR` with the remote's output.
4. The PR is opened, or the branch's open PR updated, through `gh api`: the title and body (which
   carry the issue's and the agent's words) go as JSON on stdin, never as arguments; the GitHub
   token reaches gh only as `GH_TOKEN` in an environment built from nothing. The body starts
   `Refs <issue>`; agent text sits in a fenced block with `#`, `@`, `://` and `GH-<n>` defanged,
   so it can't close, link or mention anything. Only an open PR from the repository's own branch
   into the trunk is adopted. gh and git run with a fixed system `PATH`, and the GitHub token is
   registered with the run store's redactor when the client is built.
5. `gate.full` runs on the pushed commit in the sandbox. Red sends the job back to the agent
   (charged as a retry); the fix is pushed to the same branch and PR. Green enters `in_review`,
   freeing the slot.
6. The evidence for each acceptance check, the agent's follow-ups (each new one held by a
   decision escalation until a person triages it) and a note go to Tracker, resumably from the
   run's `delivery.json`. Each follow-up is filed with a Tower hold, so its job is not ready
   until a person releases it; a Tower that has no `hold` argument yet (before SVC-310) gets it
   again without one, and its job is then claimable at once. A follow-up Tracker refuses, or
   whose arguments it cannot parse, is noted and skipped, never retried.
7. The watcher reads the PR every `handoff.poll_minutes` (5). Merged: the merge SHA is recorded on
   each check, the run is `done`, and the job is handed on by `handoff.after_merge`
   (`await_deploy`, or `close_issue`). Closed unmerged: the job fails `OTHER`, "PR closed by
   reviewer". With `handoff.merge = "human"` (the default), the first read that finds the PR open
   at the gated commit raises one action escalation on the issue, so it shows in the Tracker
   console: merge this PR, with the exact `gh pr merge` command auto mode would run and the
   gated commit's check states. It is recorded in `delivery.json` (no second one after a
   restart) and replaced when the PR moves off the gated commit (review it, or close it), comes
   back, closes unmerged (re-pend the job?) or is merged elsewhere. An open escalation blocks the
   issue's close, so after the merge the runner notes that it waits and tries the close again at
   each read until the person records the action Done. With `after_merge = "await_deploy"` the
   runner hands the job on without waiting, and whoever closes the issue after the deploy needs
   the action recorded Done first (its last step says so). A failed escalation call is logged and
   tried again at the next read; it never fails the job. With `handoff.merge = "auto"`, the
   runner merges only while the PR's head is the
   gated commit and its base is the trunk, with its own commit message (`Refs <issue>`), never the
   PR's text. A PR merged at any other commit gets no evidence: the runner escalates it to a
   person and fails the job `BLOCKED_ON_HUMAN`. The runner never calls `confirm_merge_sha`.

## Status

v1 (Linux only, `merge = "human"` by default) is merged to `main`; there is no tagged release.
Every piece is tested against a fake Tower, a fake `gh`, local bare remotes and a fake agent;
nothing in `just ci` talks to a real Savvagent, GitHub or model endpoint.

| Area | Directory under `crates/` |
|---|---|
| Config, run store, `init`, `status`/`show`/`logs` | `runner-config`, `run-store`, `savvagent-runner` |
| Sandbox (slot uids, namespaces, egress allowlist, limits) | `savvagent-sandbox` |
| MCP client, dispatcher, claim keeper, heartbeat, restart recovery | `runner-mcp` |
| Worktree prepare and base-commit blame | `runner-prepare` |
| Agent contract and Claude Code adapter, model-key proxy | `runner-agent` |
| Stall, loop, scope and budget detectors | `runner-supervisor` |
| Verification and report triage | `runner-verify` |
| Push, PR, full gate, watch and hand-off | `runner-deliver` |
| N concurrent slots, phase notes and the job log, and the `run` command | `runner-slot`, `savvagent-runner` |

`run` logs to stderr (see [Running the runner](#running-the-runner)), and a repository whose
bootstrap or gates need network egress or a toolchain under the runner's home gets them from the
host configuration (see [A repository's network and toolchain](#a-repositorys-network-and-toolchain)).

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
