//! The sandboxed command's environment: built from an allowlist, never inherited wholesale.
//!
//! The runner's own environment holds its Savvagent token, `gh` credentials and whatever else the
//! operator exported. None of that may reach repo code, so the sandbox starts from an empty
//! environment and adds only:
//!
//! - a fixed base (`PATH`, `HOME`, `LANG`, `TMPDIR` and the egress proxy variables; the executor
//!   adds `NO_PROXY` for loopback when the command has loopback services),
//! - names the request explicitly `inherit`s from the runner's environment,
//! - values the request explicitly `set`s.
//!
//! Some names are refused outright, whichever way they are asked for (runner secrets, agent
//! sockets, loader variables). Names that look like credentials may not be *inherited*: a caller
//! that really means to hand one over (the model API key, say) has to `set` it, which keeps that a
//! deliberate act in the caller's code.
//!
//! The finished environment is not passed through `unshare` or the helper's own environment (they
//! run as the runner's uid, and a caller-chosen `PATH` or `LD_PRELOAD` there would run code as the
//! runner). It travels as a length-prefixed block at the head of the helper's stdin; see
//! [`encode_block`] and [`decode_block`].

use std::ffi::{OsStr, OsString};
use std::io::{self, Read};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::Path;

use crate::error::{Error, Result};

/// `PATH` when the request doesn't choose one.
pub const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// The proxy variables the sandbox always sets to point at its egress bridge.
pub(crate) const PROXY_VARS: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// `NO_PROXY` and `no_proxy` for a command with loopback services: loopback is reached directly,
/// not through the egress proxy (which would refuse it, or take it to the runner's host). Inside
/// the sandbox, loopback holds only the bridges the sandbox itself runs. Set only then, so a
/// command allowed to reach a host-loopback destination through the proxy still can.
pub(crate) const NO_PROXY_VALUE: &str = "localhost,127.0.0.1,::1";

/// Names the sandbox owns; a request may not set or inherit them.
const RESERVED: &[&str] = &["HOME", "NO_PROXY", "no_proxy"];

/// Exact names that are never passed, with the reason given in the error.
const FORBIDDEN_EXACT: &[(&str, &str)] = &[
    ("GH_TOKEN", "a GitHub credential of the runner"),
    ("GITHUB_TOKEN", "a GitHub credential of the runner"),
    ("GH_ENTERPRISE_TOKEN", "a GitHub credential of the runner"),
    (
        "GITHUB_ENTERPRISE_TOKEN",
        "a GitHub credential of the runner",
    ),
    ("SSH_AUTH_SOCK", "the runner's ssh agent"),
    ("DBUS_SESSION_BUS_ADDRESS", "the runner's session bus"),
    ("XDG_RUNTIME_DIR", "the runner's private runtime directory"),
];

/// Upper bound on the encoded environment block. It keeps a corrupt length from making the helper
/// allocate without limit, and it stays under the default 64 KiB pipe buffer so `spawn` writes the
/// whole block without waiting for the sandbox to read it.
pub(crate) const MAX_BLOCK_BYTES: usize = 60 * 1024;

/// Which variables a sandboxed command gets, beyond the fixed base.
///
/// Its `Debug` output names variables but never prints a value: `set` is how credentials are
/// passed, and a request may well end up in a log line.
#[derive(Clone, Default)]
pub struct EnvPolicy {
    inherit: Vec<String>,
    set: Vec<(String, OsString)>,
}

impl std::fmt::Debug for EnvPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let set: Vec<String> = self
            .set
            .iter()
            .map(|(name, _)| format!("{name}=<redacted>"))
            .collect();
        f.debug_struct("EnvPolicy")
            .field("inherit", &self.inherit)
            .field("set", &set)
            .finish()
    }
}

impl EnvPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Copy `name` from the runner's environment, if it is set there.
    pub fn inherit(mut self, name: impl Into<String>) -> Self {
        self.inherit.push(name.into());
        self
    }

    /// Set `name` to `value`. This is the only way to pass a credential such as a model API key.
    pub fn set(mut self, name: impl Into<String>, value: impl Into<OsString>) -> Self {
        self.set.push((name.into(), value.into()));
        self
    }
}

fn forbidden_reason(name: &str) -> Option<&'static str> {
    if name.starts_with("SAVVAGENT_") {
        return Some("Savvagent credentials and runner settings never enter the sandbox");
    }
    if name.starts_with("LD_") {
        return Some("dynamic loader variables are refused");
    }
    if RESERVED.contains(&name) || PROXY_VARS.contains(&name) {
        return Some("the sandbox sets this itself");
    }
    FORBIDDEN_EXACT
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, reason)| *reason)
}

/// A name that looks like it holds a credential. Such names may be `set`, never `inherit`ed.
fn looks_secret(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ["TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL"]
        .iter()
        .any(|w| upper.contains(w))
        || upper.ends_with("_KEY")
        || upper.ends_with("APIKEY")
}

fn check_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.bytes().all(|b| b == b'_' || b.is_ascii_alphanumeric())
        && !name.as_bytes()[0].is_ascii_digit();
    if !valid {
        return Err(Error::Invalid(format!(
            "environment variable name {name:?} must match [A-Za-z_][A-Za-z0-9_]*"
        )));
    }
    if let Some(reason) = forbidden_reason(name) {
        return Err(Error::ForbiddenEnv {
            name: name.to_string(),
            reason,
        });
    }
    Ok(())
}

/// Build the sandbox environment.
///
/// `parent` looks a name up in the runner's environment (normally [`std::env::var_os`]); it is a
/// parameter so tests can plant secrets without mutating the process environment.
pub(crate) fn build_env(
    policy: &EnvPolicy,
    parent: impl Fn(&str) -> Option<OsString>,
    home: &Path,
    proxy_url: &str,
) -> Result<Vec<(String, OsString)>> {
    let mut env: Vec<(String, OsString)> = vec![
        ("PATH".into(), DEFAULT_PATH.into()),
        ("HOME".into(), home.as_os_str().to_owned()),
        ("LANG".into(), "C.UTF-8".into()),
        ("TMPDIR".into(), "/tmp".into()),
    ];
    for var in PROXY_VARS {
        env.push(((*var).into(), proxy_url.into()));
    }
    let mut put = |name: &str, value: OsString| {
        if let Some(slot) = env.iter_mut().find(|(n, _)| n == name) {
            slot.1 = value;
        } else {
            env.push((name.to_string(), value));
        }
    };
    for name in &policy.inherit {
        check_name(name)?;
        if looks_secret(name) {
            return Err(Error::ForbiddenEnv {
                name: name.clone(),
                reason: "it looks like a credential; pass it deliberately with EnvPolicy::set",
            });
        }
        if let Some(value) = parent(name) {
            put(name, value);
        }
    }
    for (name, value) in &policy.set {
        check_name(name)?;
        if value.as_bytes().contains(&0) {
            return Err(Error::Invalid(format!(
                "environment variable {name} contains a NUL byte"
            )));
        }
        put(name, value.clone());
    }
    Ok(env)
}

/// Encode `NAME=VALUE` pairs as: u32 LE count, then per entry a u32 LE length and the bytes.
pub(crate) fn encode_block(env: &[(String, OsString)]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    out.extend_from_slice(&u32::try_from(env.len()).unwrap_or(u32::MAX).to_le_bytes());
    for (name, value) in env {
        let mut entry = name.as_bytes().to_vec();
        entry.push(b'=');
        entry.extend_from_slice(value.as_bytes());
        let len = u32::try_from(entry.len())
            .map_err(|_| Error::Invalid(format!("environment variable {name} is too large")))?;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&entry);
    }
    if out.len() > MAX_BLOCK_BYTES {
        return Err(Error::Invalid(format!(
            "the sandbox environment exceeds {MAX_BLOCK_BYTES} bytes"
        )));
    }
    Ok(out)
}

fn read_u32(r: &mut impl Read) -> io::Result<u32> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

/// Read one block written by [`encode_block`] from the head of `r`, consuming exactly its bytes.
pub(crate) fn decode_block(r: &mut impl Read) -> io::Result<Vec<(OsString, OsString)>> {
    let bad = |msg: &str| io::Error::new(io::ErrorKind::InvalidData, msg.to_string());
    let count = read_u32(r)? as usize;
    let mut total = 4usize;
    let mut env = Vec::with_capacity(count.min(1024));
    for _ in 0..count {
        let len = read_u32(r)? as usize;
        total = total.saturating_add(4 + len);
        if total > MAX_BLOCK_BYTES {
            return Err(bad("environment block too large"));
        }
        let mut entry = vec![0u8; len];
        r.read_exact(&mut entry)?;
        let eq = entry
            .iter()
            .position(|b| *b == b'=')
            .ok_or_else(|| bad("environment entry without '='"))?;
        let value = entry.split_off(eq + 1);
        entry.truncate(eq);
        env.push((OsString::from_vec(entry), OsString::from_vec(value)));
    }
    Ok(env)
}

/// Lookup in the real process environment.
pub(crate) fn process_env(name: &str) -> Option<OsString> {
    std::env::var_os(OsStr::new(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn parent() -> impl Fn(&str) -> Option<OsString> {
        let vars: HashMap<&str, &str> = [
            ("SAVVAGENT_TOKEN", "sav_secret"),
            ("GH_TOKEN", "gho_secret"),
            ("MY_DEPLOY_SECRET", "hunter2"),
            ("TERM", "xterm"),
            ("CARGO_HOME", "/opt/cargo"),
        ]
        .into_iter()
        .collect();
        move |name| vars.get(name).map(OsString::from)
    }

    fn names(env: &[(String, OsString)]) -> Vec<&str> {
        env.iter().map(|(n, _)| n.as_str()).collect()
    }

    #[test]
    fn base_environment_holds_nothing_from_the_parent() {
        let env = build_env(
            &EnvPolicy::new(),
            parent(),
            Path::new("/slot/home"),
            "http://127.0.0.1:3128",
        )
        .expect("build");
        let names = names(&env);
        for secret in ["SAVVAGENT_TOKEN", "GH_TOKEN", "MY_DEPLOY_SECRET", "TERM"] {
            assert!(!names.contains(&secret), "{secret} leaked: {names:?}");
        }
        assert!(names.contains(&"PATH") && names.contains(&"HTTPS_PROXY"));
        let home = env
            .iter()
            .find(|(n, _)| n == "HOME")
            .map(|(_, v)| v.clone());
        assert_eq!(home, Some(OsString::from("/slot/home")));
        assert!(!names.contains(&"NO_PROXY") && !names.contains(&"no_proxy"));
    }

    #[test]
    fn inherit_copies_allowlisted_names_only() {
        let policy = EnvPolicy::new().inherit("TERM").inherit("NOT_SET_ANYWHERE");
        let env = build_env(&policy, parent(), Path::new("/h"), "http://p").expect("build");
        assert!(names(&env).contains(&"TERM"));
        assert!(!names(&env).contains(&"NOT_SET_ANYWHERE"));
    }

    #[test]
    fn runner_secrets_are_refused_even_when_set_explicitly() {
        for name in [
            "SAVVAGENT_TOKEN",
            "SAVVAGENT_ANYTHING",
            "GH_TOKEN",
            "GITHUB_TOKEN",
        ] {
            for policy in [
                EnvPolicy::new().inherit(name),
                EnvPolicy::new().set(name, "x"),
            ] {
                let err =
                    build_env(&policy, parent(), Path::new("/h"), "http://p").expect_err(name);
                assert!(matches!(err, Error::ForbiddenEnv { .. }), "{name}: {err}");
                assert!(!err.to_string().contains("sav_secret"));
            }
        }
    }

    #[test]
    fn secret_looking_names_must_be_set_not_inherited() {
        let inherit = EnvPolicy::new().inherit("MY_DEPLOY_SECRET");
        assert!(build_env(&inherit, parent(), Path::new("/h"), "http://p").is_err());
        let inherit_key = EnvPolicy::new().inherit("ANTHROPIC_API_KEY");
        assert!(build_env(&inherit_key, parent(), Path::new("/h"), "http://p").is_err());
        let set = EnvPolicy::new().set("ANTHROPIC_API_KEY", "sk-test");
        let env = build_env(&set, parent(), Path::new("/h"), "http://p").expect("set is allowed");
        assert!(names(&env).contains(&"ANTHROPIC_API_KEY"));
    }

    #[test]
    fn reserved_and_loader_names_are_refused() {
        for name in [
            "HOME",
            "HTTPS_PROXY",
            "no_proxy",
            "LD_PRELOAD",
            "SSH_AUTH_SOCK",
        ] {
            let policy = EnvPolicy::new().set(name, "x");
            assert!(
                build_env(&policy, parent(), Path::new("/h"), "http://p").is_err(),
                "{name}"
            );
        }
        for bad in ["", "1A", "A=B", "A B"] {
            let policy = EnvPolicy::new().set(bad, "x");
            assert!(
                build_env(&policy, parent(), Path::new("/h"), "http://p").is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn set_overrides_the_base_path() {
        let policy = EnvPolicy::new().set("PATH", "/opt/bin:/usr/bin");
        let env = build_env(&policy, parent(), Path::new("/h"), "http://p").expect("build");
        let paths: Vec<_> = env.iter().filter(|(n, _)| n == "PATH").collect();
        assert_eq!(paths.len(), 1);
        assert_eq!(paths[0].1, OsString::from("/opt/bin:/usr/bin"));
    }

    #[test]
    fn block_round_trips_and_consumes_exactly_its_bytes() {
        let env = vec![
            ("A".to_string(), OsString::from("1")),
            ("B".to_string(), OsString::from("x=y")),
            ("EMPTY".to_string(), OsString::new()),
        ];
        let mut bytes = encode_block(&env).expect("encode");
        bytes.extend_from_slice(b"stdin data");
        let mut cursor = io::Cursor::new(bytes);
        let decoded = decode_block(&mut cursor).expect("decode");
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[1], (OsString::from("B"), OsString::from("x=y")));
        let mut rest = String::new();
        cursor.read_to_string(&mut rest).expect("rest");
        assert_eq!(rest, "stdin data");
    }

    #[test]
    fn debug_output_never_shows_values() {
        let policy = EnvPolicy::new()
            .inherit("TERM")
            .set("ANTHROPIC_API_KEY", "sk-planted");
        let text = format!("{policy:?}");
        assert!(
            text.contains("ANTHROPIC_API_KEY") && !text.contains("sk-planted"),
            "{text}"
        );
    }

    #[test]
    fn decode_rejects_oversized_blocks() {
        let mut bytes = 1u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(&(u32::MAX).to_le_bytes());
        assert!(decode_block(&mut io::Cursor::new(bytes)).is_err());
    }
}
