# The merge gate (CLAUDE.md "Ship"): every check, stopping at the first failure. Run it on the
# host, not in the runner's sandbox: the sandbox tests need user namespaces and deny needs github.com.
ci: fmt clippy test deny

fmt:
    cargo fmt --all --check

clippy:
    cargo clippy --workspace --all-targets --locked -- -D warnings

test:
    cargo build --workspace --locked
    cargo test --workspace --locked

# Dependency advisories, licenses, bans and sources, per deny.toml. Needs cargo-deny 0.22.2:
# `cargo install --locked cargo-deny@0.22.2`.
deny:
    @cargo deny --version | grep -qx 'cargo-deny 0.22.2' || { echo 'deny: needs cargo-deny 0.22.2, the pinned version: cargo install --locked --force cargo-deny@0.22.2' >&2; exit 1; }
    cargo deny --locked check
