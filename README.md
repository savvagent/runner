# savvagent-runner

`savvagent-runner` is one command that takes jobs from Savvagent Tracker and runs a headless coding
agent (Claude Code first) on each one in a sandbox. The coordination protocol, verification, the
decision that a job is done and the delivery of its pull request are owned by the runner's code,
not by the model. It talks to Savvagent only over the public MCP endpoint.

The runner itself is still landing story by story. Today the binary reads its run store:

```sh
savvagent-runner status          # one line per job: issue, phase, elapsed, retries, cost
savvagent-runner show <job>      # a job's phase timeline and detector hits
savvagent-runner logs <job>      # a job's raw events
```

The run store lives in `$XDG_DATA_HOME/savvagent-runner/runs/` (by default
`~/.local/share/savvagent-runner/runs/`), one private directory per job; `--runs-dir` points the
commands elsewhere. A target repository describes its gates, scope and thresholds in
`.savvagent/runner.toml`.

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

The same checks CI runs:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

or, with [just](https://github.com/casey/just), `just ci`.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
