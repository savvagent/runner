# savvagent-runner

`savvagent-runner` is one command that takes jobs from Savvagent Tracker and runs a headless coding
agent (Claude Code first) on each one in a sandbox. The coordination protocol, verification, the
decision that a job is done and the delivery of its pull request are owned by the runner's code,
not by the model. It talks to Savvagent only over the public MCP endpoint.

This repository is at its bootstrap stage: the binary prints its version and help, and the runner
itself lands in later stories.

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
