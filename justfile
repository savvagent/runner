# Run every gate CI runs, stopping at the first failure.
ci: fmt clippy test deny

fmt:
    cargo fmt --all --check

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

test:
    cargo test --workspace

# Dependency advisories, licenses, bans and sources, per deny.toml. Needs the cargo-deny version
# CI uses: `cargo install --locked cargo-deny@0.22.2`.
deny:
    @cargo deny --version | grep -qx 'cargo-deny 0.22.2' || { echo 'deny: needs cargo-deny 0.22.2, the version CI runs: cargo install --locked --force cargo-deny@0.22.2' >&2; exit 1; }
    cargo deny --locked check
