# savvagent-runner

`savvagent-runner` takes Savvagent Tracker jobs and runs a headless coding agent on each one in a
sandbox. The protocol, verification, the done decision and PR delivery are owned by code, not by
the model. It is a standalone, open-source (Apache-2.0) Rust binary, Linux-only in v1, and talks to
Savvagent only over the public MCP endpoint.

## Layout

- `crates/savvagent-runner/`: the `savvagent-runner` binary crate: `login` (the OAuth sign-in in
  `login.rs`), `run` (the host config in `host_config.rs`, each repository's egress and
  read-only toolchain grant in `host_config/sandbox.rs`, the wiring in `run.rs`, the redacted
  stderr log in `log.rs`), the run-store readers `status`, `show`, `logs`, and `version
  [--check]` (`update_check.rs`: is the build behind `main`, also asked once when `run` starts),
  and `keyring` (`keyring.rs`: create or unlock the login keyring on a host with no desktop).
- `crates/runner-config/`: `savvagent-runner-config`, the typed and validated
  `.savvagent/runner.toml`.
- `crates/run-store/`: `savvagent-run-store`, the private per-job run record (0700/0600, phase
  timeline in `summary.json`, every write redacted of tokens).
- `crates/runner-prepare/`: `savvagent-runner-prepare`, a job's worktree, bootstrap and baseline
  gate run, JUnit parsing and blame (design §6.3), and `scan_push`, the pre-push secret scan
  over every object a push would send. `lock.rs` is the per-clone lock its fetch, worktree and
  branch steps take (slots share a clone), and `stale_worktrees` lists what a crashed runner
  left, which the runner removes at startup.
  `seed.rs` fills a repository's crate seed (`cargo fetch --locked` on the base commit, as the
  runner) and copies its `.crate` files into a fresh job cache (`crate_seed = true`).
- `crates/savvagent-sandbox/`: the sandbox `Executor` every repo-code command runs through (slot
  uid, namespaces, egress allowlist, runner-side loopback services), and its
  `savvagent-sandbox-helper` binary. The README's "Sandbox" section covers the design and the
  host setup its tests need.
- `crates/runner-mcp/`: `savvagent-runner-mcp`, the runner's side of the Savvagent protocol (and
  `VERSION`/`BUILD_COMMIT`, which its `build.rs` stamps with the commit the build is from): the
  OAuth client (`oauth/`: discovery, registration, PKCE, the loopback redirect and the refreshing
  session), the MCP client and HTTP transport, typed Tower and Tracker calls, the dispatcher, the
  claim keeper (renewals every 10 minutes), the runner's heartbeat (`heartbeat.rs`: the
  `runner@<host>` identity, `runner_heartbeat` every 30 s, the slot board), the 0600 claims state
  file and restart recovery, and the keyring's state, creation and unlock through the Secret
  Service (`secret_service.rs`, over the minimal session-bus client in `dbus.rs`). Its `testkit` feature is the fake Tower server and fake
  authorization server the tests use.
- `crates/runner-agent/`: `savvagent-runner-agent`, the agent boundary: `contract.md` rendering,
  the `AgentAdapter`/`AgentRun`/`AgentEvent` interfaces and the Claude Code print-mode adapter
  (pinned `claude` version range, recorded stream fixtures under `tests/fixtures/`), and
  `model_proxy`, the per-run loopback endpoint that adds the model credential (an API key or a
  subscription OAuth token) outside the sandbox.
- `crates/runner-supervisor/`: `savvagent-runner-supervisor`, the supervisor: records every agent
  event to `events.jsonl` and acts on the stall, loop, scope and budget detectors, counting retries
  and resumes separately; scope reverts walk the worktree without following symlinks.
- `crates/runner-verify/`: `savvagent-runner-verify`, verify and triage (design §6.6, §6.7): the
  hostile `report.json` reader, the verify gate and evidence checks (tests, named
  `[evidence.commands]`, symbols in the diff), escalation and follow-up triage, and the verdict
  the orchestrator acts on.
- `crates/runner-deliver/`: `savvagent-runner-deliver`, delivery (design §6.8): the commit check,
  `scan_push` and the push from the runner's clone, the PR through `gh` (argv only, text on stdin,
  the token only in `GH_TOKEN`), `gate.full` on the pushed commit, evidence and follow-ups, and the
  PR watcher that hands a merged job on with `await_deploy` or `close_issue` (in `merge = "human"`
  it keeps one action escalation open asking a person to merge, RUN-50).
- `crates/runner-slot/`: `savvagent-runner-slot`, the slots (design §6.1, §6.9): each claimed job run
  end to end (prepare, agent under the supervisor, verify, deliver, then a review task that
  watches the PR), always resolved or handed on, with a phase note and a job-log entry (`joblog.rs`,
  `append_job_log`) on every transition, and the failing phase's redacted output tail on a
  failure. Its end-to-end tests drive every exit path against the fake Tower with no sandbox
  host.
- `rust-toolchain.toml`: the pinned toolchain (stable). The workspace uses edition 2024.
- `deny.toml`: the cargo-deny policy (advisories, licenses, bans, sources).
- `justfile`: `just ci` runs every gate (fmt, clippy, test, deny). There is no GitHub Actions CI:
  the gate runs on the host (RUN-51).

## Development Workflow

### Repo
- slug: runner
- trunk: main
- tracker: savvagent
- savvagent: prefix=RUN
- ticketless work: open-issue

### Branch, commit, PR
- branch: `<type>/<issue>-<slug>`, type `feat` (feature), `fix` (defect) or `chore` (task),
  for example `chore/RUN-2-bootstrap`
- commit: Conventional Commits, `<type>(<scope>): <summary> (<issue>)`, for example
  `chore(workspace): bootstrap the cargo workspace (RUN-2)`
- PR body must contain: `Refs <issue>` as its first line. Never a closing keyword: Tracker closes
  the issue through `close_issue`.
- author: commits and squash merges carry the owner's project address, `rob@savvagent.com`. Set
  it once in the main checkout (`git -C <main checkout> config user.email rob@savvagent.com`;
  worktrees share it) and pass it on every merge.
- merge: `gh pr merge <pr> --repo savvagent/runner --squash --delete-branch --author-email
  rob@savvagent.com`. Agents may merge their own PR once the merge gate (Ship) is
  met on the head and the review loop is done.
- after merge: `git branch -D <branch>`

### Worktree
Paths are relative to the main checkout (the directory holding this repo's primary clone).
- path: `../runner.worktrees/<branch>`
- create: `git -C <main checkout> worktree add ../runner.worktrees/<branch> -b <branch> origin/main`
- bootstrap: none
- teardown: none

### Gates
Run from the worktree root, before opening the PR and after every review fix.
- format: `cargo fmt --all --check`
- lint: `cargo clippy --workspace --all-targets --locked -- -D warnings`
- test: `cargo test --workspace --locked` (after `cargo build --workspace --locked`)
- deny: `cargo deny --locked check` (dependency advisories, licenses, bans and sources, per
  `deny.toml`; must end `advisories ok, bans ok, licenses ok, sources ok`)
- all: `just ci` (runs format, lint, test and deny in that order, stopping at the first failure)
- evidence: report the test counts from `cargo test`; an ignored or skipped test is not a pass.
- known red: none
- toolchain: stable via `rust-toolchain.toml` (with rustfmt and clippy). Clippy, build and test
  run `--locked`, so a stale `Cargo.lock` fails. cargo-deny 0.22.2 is a one-time install on every
  agent or developer machine (`cargo install --locked cargo-deny@0.22.2`; `just ci` checks the
  version). The sandbox integration tests need the host setup in the README's "Sandbox host
  setup" (user namespaces, `newuidmap`, a subordinate id range).
- where: on the host, never in the runner's sandbox (it has no nested user namespaces and does not
  reach github.com). No GitHub Actions run in this repository (RUN-51).

### Design docs
- mode: tracker (the spec and plan go in the PR body)
- shipped: same-pr (nothing to record: tracker mode has no committed docs)

### Reviews
- language reviewers: `crates/** -> rust-pro`, `**/*.rs -> rust-pro`
- extra reviewers: none
- security focus: secrets and tokens (never in argv, logs, or files the slot user can read);
  sandbox and process isolation; untrusted ticket and job text reaching a shell, a path or the
  agent's prompt unmarked; network egress.
- automated reviewer: none

### Parallelism
- max agents: 4
- worktree command: plain git (see `Worktree > create`)
- integration: per-story

### Ship
- deploy: none (no service: a merge to `main` is the finish line)
- merge gate: `just ci` passed on a clean checkout of the PR's head SHA on the host, recorded as a
  PR comment that names the full SHA, the `cargo test` totals (passed, failed, ignored) and the
  deny line (`advisories ok, bans ok, licenses ok, sources ok`). No merge without one for the
  current head; a push after it needs a new run.
- merge gate ignore: none
- pre-merge checks: none
- verify: `just ci` on the merge commit (`origin/main` after the merge), on the host
- release: none in v1. Publishing releases or crates is human-only.
- version files: `crates/savvagent-runner/Cargo.toml` (inherits `workspace.package.version` from
  the root `Cargo.toml`)

After merge: record evidence on each acceptance check (at least one `merge_sha`), then
`close_issue`. The repo's GitHub binding is live, so the merge SHA is verified against `main`.

### Out-of-band
- none for code changes. Repo settings, secrets and branch protection are human-only (below).

### Human-only
Hand these to the repo owner with the exact command or statement; never perform them:
- creating secrets, API keys or tokens
- changing GitHub repo settings or branch protection
- publishing releases or crates
- anything that adds recurring cost

### Invariants
- Tokens (claim, lease, agent, API keys) never appear in argv, logs, or files the slot user can
  read. The model API key stays in the runner: the agent's sandbox gets a per-run token that only
  the runner's loopback model endpoint for that run accepts, and the endpoint adds the key on the
  runner side.
- No dependency on any savvagent-services crate: the runner talks to Savvagent only over the
  public MCP endpoint.
- The agent never sees Tower or Tracker tools; the runner owns the protocol.
- Attribution: none. No `Co-Authored-By` trailers, no "Generated with" footers, no robot emoji, no
  credit lines in commits, PRs, code or docs.
