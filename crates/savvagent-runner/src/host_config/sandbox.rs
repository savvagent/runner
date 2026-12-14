//! A `[[repos]]` entry's `[repos.sandbox]` table: what that repository's sandboxed commands (its
//! bootstrap, gates, evidence commands and agent) get beyond the defaults.
//!
//! ```toml
//! [repos.sandbox]
//! egress = ["index.crates.io", "static.crates.io"]
//! expose = ["/home/runner/.rustup", "/home/runner/.cargo/bin"]
//! path = ["/home/runner/.cargo/bin"]
//! env = { RUSTUP_HOME = "/home/runner/.rustup", CARGO_HOME = "{job_cache}/cargo" }
//! ```
//!
//! This table, in the operator's file, is the only place these are granted. The repository's
//! own `runner.toml` has no such keys: an agent's branch can edit that file, and a merged change
//! to it would apply to every later job, so nothing a repository writes can widen its egress or
//! reach into the runner's home.
//!
//! Two layers of checks. [`parse`] checks the syntax when the file is read: egress rules are DNS
//! names (never an IP literal or a single label), exposed directories absolute and normalized,
//! `PATH` entries inside an exposed directory, variable names outside the ones the sandbox or the
//! agent owns and none that looks like a credential. [`check_exposures`] checks the exposed
//! directories against the filesystem when the runner starts, once it knows where its own state
//! lives: each must be a real directory named by its canonical path, must not contain the
//! runner's home, must not overlap any [protected location](Protected), and must not hold a
//! credentials file at its top. The sandbox helper still refuses a symlinked component when it
//! mounts the directory, so a path changed after the check fails closed.

use std::collections::{BTreeMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use savvagent_runner_slot::{EnvValue, RepoSandbox};
use savvagent_sandbox::EgressAllowlist;
use serde::Deserialize;

/// The most egress rules one repository may have.
pub const MAX_EGRESS: usize = 32;
/// The most exposed directories one repository may have.
pub const MAX_EXPOSE: usize = 16;
/// The most `PATH` entries one repository may have.
pub const MAX_PATH: usize = 8;
/// The most variables one repository may set.
pub const MAX_ENV: usize = 16;
/// The longest variable value, in bytes.
const MAX_VALUE_BYTES: usize = 1024;
/// The placeholder for the job's cache directory in a variable's value.
pub const JOB_CACHE: &str = "{job_cache}";

/// Names the sandbox, the runner or the agent own, or that would steer a tool's credentials.
const FORBIDDEN_NAMES: &[&str] = &[
    "PATH",
    "HOME",
    "TMPDIR",
    "LANG",
    "SHELL",
    "USER",
    "LOGNAME",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "DBUS_SESSION_BUS_ADDRESS",
    // Code or certificates every shell or interpreter would load, including the agent's own.
    "BASH_ENV",
    "ENV",
    "GCONV_PATH",
    "JAVA_TOOL_OPTIONS",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];
const FORBIDDEN_PREFIXES: &[&str] = &[
    "LD_",
    "SAVVAGENT_",
    "ANTHROPIC_",
    "CLAUDE_",
    "DISABLE_",
    "GH_",
    "GITHUB_",
    "GIT_",
    "SSH_",
    "XDG_",
    "NODE_",
    "PYTHON",
    "PERL5",
    "RUBY",
];

/// Entries directly inside an exposed directory that mark it as holding credentials (cargo's
/// registry token, which its `config.toml` may hold too, netrc, git and package-manager
/// credentials, gh's hosts file).
const CREDENTIAL_FILES: &[&str] = &[
    "credentials",
    "credentials.toml",
    "config",
    "config.toml",
    ".credentials.toml",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
    "hosts.yml",
];

/// Under the runner's home: never exposed, nor any directory holding one of them.
const PROTECTED_IN_HOME: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".config",
    ".local/share",
    ".local/state",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".cargo/config",
    ".cargo/config.toml",
    ".claude",
    ".claude.json",
    ".fly",
    ".vault-token",
    ".terraform.d",
    ".azure",
    ".mozilla",
    ".bash_history",
    ".zsh_history",
    ".aws",
    ".docker",
    ".kube",
    ".password-store",
    ".pki",
    ".netrc",
    ".git-credentials",
    ".npmrc",
    ".pypirc",
];

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawSandbox {
    #[serde(default)]
    egress: Vec<String>,
    #[serde(default)]
    expose: Vec<PathBuf>,
    #[serde(default)]
    path: Vec<PathBuf>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

/// Checks a `[repos.sandbox]` table. `key` (`repos[0].sandbox`) prefixes every error, which names
/// the field and index and never echoes a value.
pub(crate) fn parse(key: &str, raw: RawSandbox) -> Result<RepoSandbox, String> {
    if raw.egress.len() > MAX_EGRESS {
        return Err(format!("{key}.egress: at most {MAX_EGRESS} rules"));
    }
    for (i, rule) in raw.egress.iter().enumerate() {
        if !egress_rule_ok(rule) {
            if let Some(why) = wildcard_over_refused_domain(rule) {
                return Err(format!(
                    "{key}.egress[{i}]: a wildcard over {why} would let the agent send code out \
                     to a host anyone can register; name the hosts, or a domain you own"
                ));
            }
            return Err(format!(
                "{key}.egress[{i}]: must be a DNS name with at least two labels (`host`, \
                 `host:port`, `*.domain` or `*.domain:port`), not an IP address"
            ));
        }
    }

    if raw.expose.len() > MAX_EXPOSE {
        return Err(format!("{key}.expose: at most {MAX_EXPOSE} directories"));
    }
    let mut seen = HashSet::new();
    for (i, dir) in raw.expose.iter().enumerate() {
        if !normal_absolute(dir) || dir == Path::new("/") {
            return Err(format!(
                "{key}.expose[{i}]: must be an absolute path with no `.` or `..` component, \
                 not `/`"
            ));
        }
        if !seen.insert(dir) {
            return Err(format!("{key}.expose[{i}]: appears twice"));
        }
    }

    if raw.path.len() > MAX_PATH {
        return Err(format!("{key}.path: at most {MAX_PATH} entries"));
    }
    for (i, dir) in raw.path.iter().enumerate() {
        let plain = normal_absolute(dir) && !dir.as_os_str().as_encoded_bytes().contains(&b':');
        if !plain {
            return Err(format!(
                "{key}.path[{i}]: must be an absolute path with no `.`, `..` or `:`"
            ));
        }
        if !raw.expose.iter().any(|e| dir.starts_with(e)) {
            return Err(format!(
                "{key}.path[{i}]: must be inside one of the exposed directories"
            ));
        }
    }

    if raw.env.len() > MAX_ENV {
        return Err(format!("{key}.env: at most {MAX_ENV} variables"));
    }
    let mut env = Vec::with_capacity(raw.env.len());
    for (name, value) in raw.env {
        if let Some(reason) = name_refused(&name) {
            // A name is a key, not a secret: naming it is what lets the operator fix it.
            return Err(format!("{key}.env.{name}: the name {reason}"));
        }
        let value =
            env_value(&value).ok_or_else(|| format!("{key}.env.{name}: {}", value_rule()))?;
        env.push((name, value));
    }

    Ok(RepoSandbox {
        egress: raw.egress,
        expose: raw.expose,
        path: raw.path,
        env,
    })
}

fn value_rule() -> String {
    format!(
        "must be at most {MAX_VALUE_BYTES} bytes with no control characters, and either plain \
         text without `{JOB_CACHE}` or a `user@` in a URL, or `{JOB_CACHE}` alone or followed by `/` and a relative path with no `.` or `..`"
    )
}

/// `host`, `host:port`, `*.domain` or `*.domain:port`, where the name has at least two labels
/// (two after `*.`), each 1 to 63 letters, digits and inner `-`, and the last is not all digits
/// (an IPv4 literal). An IPv6 literal (`[...]`) has no place here. A wildcard's domain must not
/// be a public suffix (`*.co.uk`, `*.github.io`) or one of `SHARED_CLOUD_DOMAINS`
/// (`*.amazonaws.com`). The sandbox's own parser must accept it too.
pub(crate) fn egress_rule_ok(rule: &str) -> bool {
    if rule.trim() != rule || rule.contains('[') {
        return false;
    }
    let (host, port) = match rule.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rule, None),
    };
    if let Some(port) = port
        && !port.parse::<u16>().is_ok_and(|p| p != 0)
    {
        return false;
    }
    let name = host.strip_prefix("*.").unwrap_or(host);
    let labels: Vec<&str> = name.split('.').collect();
    let labels_ok = name.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && labels
            .last()
            .is_some_and(|tld| !tld.bytes().all(|b| b.is_ascii_digit()));
    labels_ok
        && !host
            .strip_prefix("*.")
            .is_some_and(|domain| wildcard_refusal(&domain.to_ascii_lowercase()).is_some())
        && EgressAllowlist::new().allow(rule).is_ok()
}

/// The Public Suffix List (<https://publicsuffix.org/list/>), vendored as published. `just psl`
/// refreshes it.
const PUBLIC_SUFFIX_LIST: &str = include_str!("public_suffix_list.dat");

/// Shared multi-tenant cloud domains that the Public Suffix List does not carry as a suffix
/// itself (it lists only some of their subdomains, such as `s3.amazonaws.com`), but under which
/// anyone can get a host, so a wildcard over exactly one of them would let an agent send code out
/// to a host it controls. A wildcard whose domain is one of these is refused; a wildcard over a
/// subdomain the operator owns under one (`*.mybucket.s3.amazonaws.com`) follows the normal
/// Public Suffix List rule. Several entries are also on the Public Suffix List, which is
/// harmless. The list is not exhaustive: it names the common providers, so a wildcard over a
/// domain that is not on it and not a public suffix is the operator's call.
const SHARED_CLOUD_DOMAINS: &[&str] = &[
    "amazonaws.com",
    "cloudfront.net",
    "googleusercontent.com",
    "appspot.com",
    "azure.com",
    "windows.net",
    "azurewebsites.net",
    "cloudapp.net",
    "herokuapp.com",
];

/// The list's rules, exact (`co.uk`), wildcard (`*.ck`, kept as `ck`) and exception (`!www.ck`,
/// kept as `www.ck`), all in ASCII: a Unicode rule is held in its punycode (A-label) form, the
/// only form a config host can take.
#[derive(Debug, Default, PartialEq, Eq)]
struct PublicSuffixes {
    exact: HashSet<String>,
    wildcard: HashSet<String>,
    exception: HashSet<String>,
}

/// A rule's name in ASCII. A name that cannot be converted is dropped: no config host can match
/// it either (a test checks the vendored list has none).
fn ascii_rule(name: &str) -> Option<String> {
    if name.is_ascii() {
        Some(name.to_owned())
    } else {
        idna::domain_to_ascii(name).ok()
    }
}

fn parse_public_suffixes(list: &str) -> PublicSuffixes {
    let mut out = PublicSuffixes::default();
    for line in list.lines() {
        let rule = line.split_whitespace().next().unwrap_or("");
        if rule.is_empty() || rule.starts_with("//") {
            continue;
        }
        let (set, name) = if let Some(rest) = rule.strip_prefix('!') {
            (&mut out.exception, rest)
        } else if let Some(rest) = rule.strip_prefix("*.") {
            (&mut out.wildcard, rest)
        } else {
            (&mut out.exact, rule)
        };
        if let Some(name) = ascii_rule(name) {
            set.insert(name);
        }
    }
    out
}

static PUBLIC_SUFFIXES: LazyLock<PublicSuffixes> =
    LazyLock::new(|| parse_public_suffixes(PUBLIC_SUFFIX_LIST));

/// Whether `name` (ASCII, lowercase, no trailing dot) is itself a public suffix, so `*.name`
/// would reach every unrelated party registered under it (`github.io`, `co.uk`). A single label
/// is a top-level domain and always one. A Unicode rule matches in its punycode form
/// (`xn--55qx5d.cn`).
fn is_public_suffix(name: &str) -> bool {
    let list = &*PUBLIC_SUFFIXES;
    if list.exception.contains(name) {
        return false;
    }
    let Some((_, parent)) = name.split_once('.') else {
        return true;
    };
    list.exact.contains(name) || list.wildcard.contains(parent)
}

/// Why `rule` is a wildcard over a domain that may not be wildcarded, if it is (a rule that is
/// otherwise malformed has no such reason).
fn wildcard_over_refused_domain(rule: &str) -> Option<&'static str> {
    let host = rule.rsplit_once(':').map_or(rule, |(host, _)| host);
    wildcard_refusal(&host.strip_prefix("*.")?.to_ascii_lowercase())
}

/// Why a wildcard over `domain` (lowercase) is refused, if it is.
fn wildcard_refusal(domain: &str) -> Option<&'static str> {
    if SHARED_CLOUD_DOMAINS.contains(&domain) {
        Some("a shared cloud domain where anyone can get a host")
    } else if is_public_suffix(domain) {
        Some("a public suffix")
    } else {
        None
    }
}

/// Absolute, with only normal components after the root, and written that way (no trailing `/`,
/// no `//`).
fn normal_absolute(path: &Path) -> bool {
    let mut components = path.components();
    components.next() == Some(Component::RootDir)
        && components
            .clone()
            .all(|c| matches!(c, Component::Normal(_)))
        && path.iter().collect::<PathBuf>().as_os_str() == path.as_os_str()
}

/// Why `name` may not be set, if it may not.
fn name_refused(name: &str) -> Option<&'static str> {
    let valid = (1..=64).contains(&name.len())
        && !name.as_bytes()[0].is_ascii_digit()
        && name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        return Some(
            "must be 1 to 64 of uppercase letters, digits and `_`, not starting with a digit",
        );
    }
    if FORBIDDEN_NAMES.contains(&name) || FORBIDDEN_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return Some(
            "is one the sandbox, the runner or the agent sets itself (`PATH` goes in `path`)",
        );
    }
    let looks_secret = [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "AUTH",
    ]
    .iter()
    .any(|w| name.contains(w))
        || name.ends_with("_KEY")
        || name.ends_with("APIKEY");
    looks_secret.then_some("looks like a credential: the host configuration holds no secrets")
}

fn env_value(value: &str) -> Option<EnvValue> {
    if value.len() > MAX_VALUE_BYTES
        || value.chars().any(char::is_control)
        || has_url_credentials(value)
    {
        return None;
    }
    let Some(rest) = value.strip_prefix(JOB_CACHE) else {
        return (!value.contains(JOB_CACHE)).then(|| EnvValue::Literal(value.to_owned()));
    };
    if rest.is_empty() {
        return Some(EnvValue::InJobCache(PathBuf::new()));
    }
    let relative = Path::new(rest.strip_prefix('/')?);
    let plain = !rest.contains(JOB_CACHE)
        && relative.components().next().is_some()
        && relative
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
        && relative.iter().collect::<PathBuf>().as_os_str() == relative.as_os_str();
    plain.then(|| EnvValue::InJobCache(relative.to_path_buf()))
}

/// Whether `value` holds a URL with a user (and so maybe a password or token) before its host:
/// `scheme://user:secret@host`.
fn has_url_credentials(value: &str) -> bool {
    value.match_indices("://").any(|(at, _)| {
        let rest = &value[at + 3..];
        let authority = rest
            .split(['/', '?', '#', ' ', ';', ','])
            .next()
            .unwrap_or("");
        authority.contains('@')
    })
}

/// Where the runner keeps what no sandbox may see, for [`check_exposures`].
#[derive(Debug, Clone, Default)]
pub struct Protected {
    /// The runner's homes (every one the sandbox hides): no exposure may contain one.
    pub homes: Vec<PathBuf>,
    /// No exposure may contain one of these or sit inside one.
    pub paths: Vec<PathBuf>,
}

impl Protected {
    /// The fixed set under each of `homes` (`~/.ssh`, `~/.config`, `~/.cargo/config.toml`,
    /// ...), plus `paths`: the runner's own state, run store, runtime and config directories and
    /// the repositories' clones, which the caller knows.
    pub fn new(homes: Vec<PathBuf>, paths: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut all: Vec<PathBuf> = paths.into_iter().collect();
        for home in &homes {
            all.extend(PROTECTED_IN_HOME.iter().map(|rel| home.join(rel)));
        }
        Self { homes, paths: all }
    }
}

/// `path` resolved through symlinks: its longest existing ancestor canonicalized, with the rest
/// (not made yet) appended as written. A protected directory the runner has not made yet, under
/// a symlinked parent, is then still compared where it will be.
fn resolved(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut at = path;
    loop {
        if let Ok(real) = std::fs::canonicalize(at) {
            return rest.iter().rev().fold(real, |p, part| p.join(part));
        }
        match (at.parent(), at.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                at = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Checks every exposed directory of `sandbox` (repository `key`) against the filesystem and
/// `protected`; see the module docs.
pub fn check_exposures(
    key: &str,
    sandbox: &RepoSandbox,
    protected: &Protected,
) -> Result<(), String> {
    if sandbox.expose.is_empty() {
        return Ok(());
    }
    // Without a home, the credential directories under it can't be protected: refuse rather
    // than check less.
    if protected.homes.is_empty() {
        return Err(format!(
            "{key}.expose: the runner's home must be known (from /etc/passwd or an absolute \
             HOME) to expose directories"
        ));
    }
    let homes: Vec<PathBuf> = protected.homes.iter().map(|h| resolved(h)).collect();
    let paths: Vec<PathBuf> = protected.paths.iter().map(|p| resolved(p)).collect();
    for (i, dir) in sandbox.expose.iter().enumerate() {
        let at = format!("{key}.expose[{i}]");
        let canonical = std::fs::canonicalize(dir)
            .map_err(|err| format!("{at}: cannot be resolved: {}", err.kind()))?;
        if &canonical != dir || !canonical.is_dir() {
            return Err(format!(
                "{at}: must be a directory named by its canonical path, with no symlink in it"
            ));
        }
        if homes.iter().any(|home| home.starts_with(dir)) {
            return Err(format!("{at}: contains the runner's home"));
        }
        if let Some(hit) = paths
            .iter()
            .find(|p| p.starts_with(dir) || dir.starts_with(p))
        {
            return Err(format!(
                "{at}: overlaps {}, which no sandbox may see",
                hit.display()
            ));
        }
        if let Some(file) = CREDENTIAL_FILES
            .iter()
            .find(|name| std::fs::symlink_metadata(dir.join(name)).is_ok())
        {
            return Err(format!(
                "{at}: holds `{file}`, a credentials file (expose a directory without one, \
                 such as `~/.cargo/bin` rather than `~/.cargo`)"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(text: &str) -> RawSandbox {
        toml::from_str(text).expect("toml")
    }

    fn refusal(text: &str) -> String {
        parse("repos[0].sandbox", raw(text)).expect_err("refused")
    }

    const RUST: &str = r#"
egress = ["index.crates.io", "static.crates.io", "*.example.com:8443"]
expose = ["/home/r/.rustup", "/home/r/.cargo/bin"]
path = ["/home/r/.cargo/bin"]
env = { RUSTUP_HOME = "/home/r/.rustup", CARGO_HOME = "{job_cache}/cargo", JOB = "{job_cache}" }
"#;

    #[test]
    fn a_rust_toolchain_table_parses() {
        let sandbox = parse("s", raw(RUST)).expect("parses");
        assert_eq!(sandbox.egress.len(), 3);
        assert_eq!(sandbox.expose[1], PathBuf::from("/home/r/.cargo/bin"));
        assert_eq!(sandbox.path, [PathBuf::from("/home/r/.cargo/bin")]);
        assert!(sandbox.env.contains(&(
            "CARGO_HOME".to_owned(),
            EnvValue::InJobCache(PathBuf::from("cargo"))
        )));
        assert!(
            sandbox
                .env
                .contains(&("JOB".to_owned(), EnvValue::InJobCache(PathBuf::new())))
        );
        assert!(sandbox.env.contains(&(
            "RUSTUP_HOME".to_owned(),
            EnvValue::Literal("/home/r/.rustup".to_owned())
        )));
        assert_eq!(parse("s", raw("")).expect("empty"), RepoSandbox::default());
    }

    #[test]
    fn egress_rules_are_dns_names() {
        for good in [
            "index.crates.io",
            "static.crates.io:443",
            "*.crates.io",
            "*.pkg.example.com:8443",
            "registry-1.docker.io",
            "Index.Crates.IO",
        ] {
            assert!(egress_rule_ok(good), "{good}");
        }
        for bad in [
            "localhost",
            "crates",
            "*.io",
            "*",
            "*.*.io",
            "a.*.io",
            "10.0.0.1",
            "10.0.0.1:443",
            "169.254.169.254",
            "[::1]:443",
            "::1",
            "crates.io:0",
            "crates.io:70000",
            "crates.io:",
            " crates.io",
            "-a.crates.io",
            "a-.crates.io",
            "a..io",
            "a_b.crates.io",
            "",
            "user@crates.io",
            "crates.io/path",
        ] {
            assert!(!egress_rule_ok(bad), "{bad}");
        }
        let err = refusal("egress = [\"index.crates.io\", \"10.0.0.1\"]");
        assert!(err.starts_with("repos[0].sandbox.egress[1]:"), "{err}");
        assert!(!err.contains("10.0.0.1"), "the value is not echoed: {err}");
        let err = refusal("egress = [\"*.github.io\"]");
        assert!(err.contains("public suffix"), "{err}");
        let many = format!("egress = [{}]", vec!["\"a.io\""; MAX_EGRESS + 1].join(","));
        assert!(refusal(&many).contains("at most"));
    }

    #[test]
    fn egress_wildcards_over_public_suffixes_are_refused() {
        for bad in [
            "*.github.io",
            "*.co.uk",
            "*.CO.UK",
            "*.co.uk:443",
            "*.com.au",
            "*.herokuapp.com",
            "*.s3.amazonaws.com",
            // Shared cloud domains the list does not carry itself.
            "*.amazonaws.com",
            "*.AmazonAWS.com:8443",
            "*.googleusercontent.com",
            "*.cloudfront.net",
            "*.azure.com",
            "*.windows.net",
            // A Unicode rule (`xn--55qx5d.cn` is `公司.cn`) in its A-label form.
            "*.xn--55qx5d.cn",
            // A trailing dot is no valid host here.
            "*.co.uk.",
            // `*.ck` makes every `x.ck` a public suffix.
            "*.anything.ck",
        ] {
            assert!(!egress_rule_ok(bad), "{bad}");
        }
        for good in [
            "*.crates.io",
            "*.crates.io:443",
            "*.example.co.uk",
            "*.mybucket.s3.amazonaws.com",
            "*.example.xn--55qx5d.cn",
            "*.user.github.io",
            // An exception rule: `www.ck` is registrable.
            "*.www.ck",
            // Only wildcards are checked: a public suffix's own host is one host.
            "github.io",
        ] {
            assert!(egress_rule_ok(good), "{good}");
        }
        assert!(is_public_suffix("io") && is_public_suffix("github.io"));
        assert!(!is_public_suffix("crates.io"));
        assert!(is_public_suffix("xn--55qx5d.cn"));
        assert!(!is_public_suffix("example.xn--55qx5d.cn"));
    }

    #[test]
    fn a_refused_wildcard_says_why() {
        let err = refusal("egress = [\"*.amazonaws.com\"]");
        assert!(err.contains("shared cloud domain"), "{err}");
        let err = refusal("egress = [\"*.co.uk:443\"]");
        assert!(err.contains("public suffix"), "{err}");
        assert!(!err.contains("co.uk"), "the value is not echoed: {err}");
    }

    #[test]
    fn the_vendored_list_is_all_ascii_and_has_the_unicode_rules_as_punycode() {
        let list = &*PUBLIC_SUFFIXES;
        for set in [&list.exact, &list.wildcard, &list.exception] {
            assert!(set.iter().all(|name| name.is_ascii()));
        }
        // Every non-ASCII line of the vendored file converted, none was dropped.
        let unicode = PUBLIC_SUFFIX_LIST
            .lines()
            .filter(|l| !l.starts_with("//") && !l.is_ascii())
            .count();
        assert!(unicode > 100, "{unicode}");
        let kept = list
            .exact
            .iter()
            .chain(&list.wildcard)
            .chain(&list.exception)
            .filter(|name| name.split('.').any(|label| label.starts_with("xn--")))
            .count();
        assert!(kept >= unicode, "{kept} < {unicode}");
        assert!(list.exact.contains("xn--55qx5d.cn"));
    }

    #[test]
    fn the_list_parser_reads_exact_wildcard_and_exception_rules() {
        let parsed = parse_public_suffixes(
            "// comment\n\n// ===BEGIN ICANN DOMAINS===\ncom\nco.uk // trailing text\n\
             *.ck\n!www.ck\n\t\n\u{516c}\u{53f8}.cn\n*.\u{516c}\u{53f8}.hk\n",
        );
        let set = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<HashSet<_>>();
        assert_eq!(parsed.exact, set(&["com", "co.uk", "xn--55qx5d.cn"]));
        assert_eq!(parsed.wildcard, set(&["ck", "xn--55qx5d.hk"]));
        assert_eq!(parsed.exception, set(&["www.ck"]));
    }

    #[test]
    fn exposed_directories_are_absolute_and_normal() {
        for bad in [
            "rel/dir", "/", "/a/../b", "/a/./b", "/a/b/", "//a", "/a//b", "",
        ] {
            let err = refusal(&format!("expose = [{bad:?}]"));
            assert!(
                err.starts_with("repos[0].sandbox.expose[0]:"),
                "{bad}: {err}"
            );
        }
        let err = refusal("expose = [\"/opt/a\", \"/opt/a\"]");
        assert!(err.contains("appears twice"), "{err}");
    }

    #[test]
    fn path_entries_must_be_inside_an_exposure() {
        let err = refusal("expose = [\"/opt/a\"]\npath = [\"/opt/b/bin\"]");
        assert!(err.contains("path[0]: must be inside"), "{err}");
        let err = refusal("expose = [\"/opt/a\"]\npath = [\"/opt/a:/usr/evil\"]");
        assert!(err.contains("path[0]: must be an absolute path"), "{err}");
        let err = refusal("expose = [\"/opt/a\"]\npath = [\"/opt/abc\"]");
        assert!(
            err.contains("must be inside"),
            "a prefix is not containment: {err}"
        );
        parse(
            "s",
            raw("expose = [\"/opt/a\"]\npath = [\"/opt/a\", \"/opt/a/bin\"]"),
        )
        .expect("inside");
    }

    #[test]
    fn owned_and_credential_names_are_refused() {
        for name in [
            "PATH",
            "HOME",
            "TMPDIR",
            "HTTPS_PROXY",
            "NO_PROXY",
            "LD_PRELOAD",
            "SAVVAGENT_API_TOKEN",
            "ANTHROPIC_BASE_URL",
            "CLAUDE_CONFIG_DIR",
            "DISABLE_TELEMETRY",
            "GH_HOST",
            "GITHUB_ACTIONS",
            "GIT_SSH_COMMAND",
            "SSH_AUTH_SOCK",
            "XDG_RUNTIME_DIR",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "PERL5OPT",
            "RUBYOPT",
            "JAVA_TOOL_OPTIONS",
            "BASH_ENV",
            "ENV",
            "GCONV_PATH",
            "SSL_CERT_FILE",
            "NPM_TOKEN",
            "CARGO_REGISTRY_TOKEN",
            "AWS_SECRET_ACCESS_KEY",
            "DB_PASSWORD",
            "OPENAI_API_KEY",
            "SOME_APIKEY",
            "NETRC_AUTH",
            "lower",
            "1ABC",
            "A-B",
        ] {
            let err = refusal(&format!("env = {{ {name:?} = \"x\" }}"));
            assert!(
                err.starts_with(&format!("repos[0].sandbox.env.{name}: the name")),
                "{name}: {err}"
            );
        }
        parse(
            "s",
            raw("env = { RUSTUP_HOME = \"/x\", CARGO_HOME = \"/y\", RUSTFLAGS = \"-D warnings\" }"),
        )
        .expect("plain names");
    }

    #[test]
    fn values_are_plain_or_a_path_in_the_job_cache() {
        for bad in [
            "{job_cache}/../escape",
            "{job_cache}/./x",
            "{job_cache}//x",
            "{job_cache}x",
            "{job_cache}/",
            "{job_cache}/a/",
            "/abs/{job_cache}",
            "{job_cache}/{job_cache}",
            "https://user:token@registry.example.com/simple",
            "sparse+https://u@example.com/index/",
            "a\nb",
        ] {
            let err = refusal(&format!("env = {{ CARGO_HOME = {bad:?} }}"));
            assert!(
                err.starts_with("repos[0].sandbox.env.CARGO_HOME:"),
                "{bad:?}: {err}"
            );
        }
        let err = refusal("env = { CARGO_HOME = \"a\\u0007b\" }");
        assert!(err.starts_with("repos[0].sandbox.env.CARGO_HOME:"), "{err}");
        let long = "x".repeat(MAX_VALUE_BYTES + 1);
        assert!(refusal(&format!("env = {{ A = {long:?} }}")).contains("at most"));
        assert_eq!(
            env_value("--cfg foo=\"{x}\""),
            Some(EnvValue::Literal("--cfg foo=\"{x}\"".to_owned())),
            "other braces are plain text"
        );
        assert_eq!(
            env_value("{job_cache}/a/b"),
            Some(EnvValue::InJobCache(PathBuf::from("a/b")))
        );
    }

    #[test]
    fn unknown_keys_are_refused() {
        assert!(toml::from_str::<RawSandbox>("writable = [\"/x\"]").is_err());
    }

    fn sandbox_exposing(dirs: &[&Path]) -> RepoSandbox {
        RepoSandbox {
            expose: dirs.iter().map(|d| d.to_path_buf()).collect(),
            ..RepoSandbox::default()
        }
    }

    /// A fake runner home with a toolchain, credentials and state in it.
    struct Home {
        _tmp: tempfile::TempDir,
        home: PathBuf,
        protected: Protected,
    }

    fn home() -> Home {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = std::fs::canonicalize(tmp.path())
            .expect("canonical")
            .join("home");
        for dir in [
            ".rustup/toolchains",
            ".cargo/bin",
            ".ssh",
            ".config/gh",
            ".local/state/savvagent-runner",
            ".local/share/savvagent-runner/runs",
            "clones/runner",
            "tools/with-netrc",
            "tools/with-config",
        ] {
            std::fs::create_dir_all(home.join(dir)).expect("dir");
        }
        std::fs::write(home.join(".cargo/credentials.toml"), "token = \"x\"").expect("creds");
        std::fs::write(home.join("tools/with-netrc/.netrc"), "machine x").expect("netrc");
        std::fs::write(home.join("tools/with-config/config.toml"), "").expect("config");
        let protected = Protected::new(
            vec![home.clone()],
            [
                home.join(".local/state/savvagent-runner"),
                home.join(".local/share/savvagent-runner/runs"),
                home.join("clones/runner"),
            ],
        );
        Home {
            _tmp: tmp,
            home,
            protected,
        }
    }

    #[test]
    fn a_toolchain_under_the_home_may_be_exposed() {
        let h = home();
        let sandbox = sandbox_exposing(&[&h.home.join(".rustup"), &h.home.join(".cargo/bin")]);
        check_exposures("repos[0].sandbox", &sandbox, &h.protected).expect("allowed");
    }

    #[test]
    fn protected_locations_and_their_parents_are_refused() {
        let h = home();
        for (dir, why) in [
            (h.home.clone(), "contains the runner's home"),
            (
                h.home.parent().expect("parent").to_path_buf(),
                "contains the runner's home",
            ),
            (h.home.join(".ssh"), "overlaps"),
            (h.home.join(".config"), "overlaps"),
            (h.home.join(".config/gh"), "overlaps"),
            (h.home.join(".local"), "overlaps"),
            (h.home.join(".local/state/savvagent-runner"), "overlaps"),
            (
                h.home.join(".local/share/savvagent-runner/runs"),
                "overlaps",
            ),
            (h.home.join("clones"), "overlaps"),
            (h.home.join("clones/runner"), "overlaps"),
            (h.home.join(".cargo"), "overlaps"),
            (h.home.join("tools/with-config"), "holds `config.toml`"),
            (h.home.join("tools/with-netrc"), "holds `.netrc`"),
            (h.home.join("absent"), "cannot be resolved"),
        ] {
            let err = check_exposures("r", &sandbox_exposing(&[&dir]), &h.protected)
                .expect_err(&dir.display().to_string());
            assert!(err.contains(why), "{}: {err}", dir.display());
        }
    }

    /// The passwd home and `$HOME` may differ; the sandbox hides both, so neither may be exposed
    /// back, and `~/.cargo` is refused before a token is ever written into it.
    #[test]
    fn every_home_is_protected_and_cargos_config_counts_before_it_exists() {
        let h = home();
        let passwd_home = h.home.parent().expect("parent").join("passwd-home");
        std::fs::create_dir_all(passwd_home.join(".cargo/bin")).expect("cargo");
        std::fs::create_dir_all(passwd_home.join(".config")).expect("config");
        let protected = Protected::new(vec![h.home.clone(), passwd_home.clone()], []);
        for (dir, why) in [
            (passwd_home.clone(), "contains the runner's home"),
            (passwd_home.join(".config"), "overlaps"),
            (passwd_home.join(".cargo"), "overlaps"),
        ] {
            let err = check_exposures("r", &sandbox_exposing(&[&dir]), &protected)
                .expect_err(&dir.display().to_string());
            assert!(err.contains(why), "{}: {err}", dir.display());
        }
        check_exposures(
            "r",
            &sandbox_exposing(&[&passwd_home.join(".cargo/bin")]),
            &protected,
        )
        .expect("the binaries alone");
    }

    #[test]
    fn exposing_needs_a_home_and_protected_paths_resolve_through_symlinked_parents() {
        let h = home();
        let rustup = h.home.join(".rustup");
        let no_home = Protected::default();
        let err =
            check_exposures("r", &sandbox_exposing(&[&rustup]), &no_home).expect_err("no home");
        assert!(err.contains("home must be known"), "{err}");
        check_exposures("r", &RepoSandbox::default(), &no_home).expect("nothing exposed");

        // A state directory not made yet, under a symlink to the exposed tree.
        let link = h.home.join("state-link");
        std::os::unix::fs::symlink(&rustup, &link).expect("symlink");
        let protected = Protected::new(vec![h.home.clone()], [link.join("not-yet/state")]);
        let err = check_exposures("r", &sandbox_exposing(&[&rustup]), &protected)
            .expect_err("overlap through the link");
        assert!(err.contains("overlaps"), "{err}");
        assert_eq!(resolved(&link.join("a/b")), rustup.join("a/b"));
    }

    #[test]
    fn a_symlinked_exposure_is_refused() {
        let h = home();
        let link = h.home.join("rustup-link");
        std::os::unix::fs::symlink(h.home.join(".rustup"), &link).expect("symlink");
        let err =
            check_exposures("r", &sandbox_exposing(&[&link]), &h.protected).expect_err("link");
        assert!(err.contains("canonical path"), "{err}");
        // A symlink to a protected directory is refused the same way, before any overlap check.
        let ssh = h.home.join("tools/ssh-link");
        std::os::unix::fs::symlink(h.home.join(".ssh"), &ssh).expect("symlink");
        let err = check_exposures("r", &sandbox_exposing(&[&ssh]), &h.protected).expect_err("link");
        assert!(err.contains("canonical path"), "{err}");
        // A file is not a directory.
        let file = h.home.join(".cargo/bin/cargo");
        std::fs::write(&file, "").expect("file");
        let err =
            check_exposures("r", &sandbox_exposing(&[&file]), &h.protected).expect_err("file");
        assert!(err.contains("must be a directory"), "{err}");
    }
}
