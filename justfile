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
    # The sandbox-host tests of runner-slot, ignored in the runner's sandboxed gates (RUN-68).
    cargo test -p savvagent-runner-slot --test sandbox_host --locked -- --ignored

# Dependency advisories, licenses, bans and sources, per deny.toml. Needs cargo-deny 0.22.2:
# `cargo install --locked cargo-deny@0.22.2`.
deny:
    @cargo deny --version | grep -qx 'cargo-deny 0.22.2' || { echo 'deny: needs cargo-deny 0.22.2, the pinned version: cargo install --locked --force cargo-deny@0.22.2' >&2; exit 1; }
    cargo deny --locked check

psl_file := "crates/savvagent-runner/src/host_config/public_suffix_list.dat"

# Refresh the vendored Public Suffix List (egress wildcards over a public suffix are refused).
psl:
    #!/usr/bin/env bash
    set -euo pipefail
    # Beside the target, so the final mv is an atomic rename on one filesystem.
    tmp="$(mktemp "{{psl_file}}.XXXXXX")"
    trap 'rm -f "$tmp"' EXIT
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
        --output "$tmp" https://publicsuffix.org/list/public_suffix_list.dat
    grep -qx '// ===BEGIN ICANN DOMAINS===' "$tmp" \
        && grep -qx '// ===END ICANN DOMAINS===' "$tmp" \
        && grep -qx '// ===BEGIN PRIVATE DOMAINS===' "$tmp" \
        && grep -qx '// ===END PRIVATE DOMAINS===' "$tmp" \
        && grep -qx 'co.uk' "$tmp" && grep -qx 'github.io' "$tmp" \
        && [ "$(wc -l < "$tmp")" -ge 10000 ] \
        || { echo 'psl: the download is not the list' >&2; exit 1; }
    chmod 644 "$tmp"
    mv "$tmp" "{{psl_file}}"
    trap - EXIT
    grep -m1 '^// VERSION:' "{{psl_file}}"
