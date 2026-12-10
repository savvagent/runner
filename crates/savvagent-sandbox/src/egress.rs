//! Which `host:port` pairs a sandboxed command may reach through the egress proxy.

use crate::error::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostPattern {
    /// `api.anthropic.com`: that name only.
    Exact(String),
    /// `*.crates.io`: any name ending in `.crates.io`, not `crates.io` itself.
    Suffix(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    host: HostPattern,
    port: u16,
}

/// An allowlist of egress destinations. Empty means no egress at all.
///
/// Rules are `host`, `host:port`, `*.domain` or `*.domain:port`; the port defaults to 443. Hosts
/// are compared case-insensitively, as names: an IP literal matches only a rule naming that same
/// literal (IPv6 in brackets, `[::1]:443`). Name resolution happens on the runner side, so a
/// sandboxed command can neither resolve nor reach anything the list doesn't name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressAllowlist {
    rules: Vec<Rule>,
}

fn normalize_host(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_' | b'*'))
}

/// Split `host[:port]`, accepting a bracketed IPv6 host. Returns the host without brackets.
pub(crate) fn split_host_port(s: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let after = &rest[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p),
            None if after.is_empty() => None,
            None => return None,
        };
        (host, port)
    } else {
        match s.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            Some(_) => return None,
            None => (s, None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0)?,
        None => default_port?,
    };
    let host = normalize_host(host);
    valid_host(&host).then_some((host, port))
}

impl EgressAllowlist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a rule; see the type's docs for the syntax.
    pub fn allow(mut self, rule: &str) -> Result<Self> {
        let invalid = || Error::Invalid(format!("egress rule {rule:?} is not host[:port]"));
        let (host, port) = split_host_port(rule.trim(), Some(443)).ok_or_else(invalid)?;
        let host = match host.strip_prefix("*.") {
            Some(suffix) if !suffix.is_empty() && !suffix.contains('*') => {
                HostPattern::Suffix(suffix.to_string())
            }
            Some(_) => return Err(invalid()),
            None if host.contains('*') => return Err(invalid()),
            None => HostPattern::Exact(host),
        };
        self.rules.push(Rule { host, port });
        Ok(self)
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Whether `host:port` (as named in a CONNECT request) is allowed.
    pub fn allows(&self, host: &str, port: u16) -> bool {
        let host = normalize_host(host);
        self.rules.iter().any(|rule| {
            rule.port == port
                && match &rule.host {
                    HostPattern::Exact(h) => *h == host,
                    // A wildcard names domains: `*.0.1` must not match the address 10.0.0.1.
                    HostPattern::Suffix(s) => {
                        host.parse::<std::net::IpAddr>().is_err()
                            && host
                                .strip_suffix(s.as_str())
                                .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
                    }
                }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list() -> EgressAllowlist {
        EgressAllowlist::new()
            .allow("api.anthropic.com")
            .and_then(|l| l.allow("*.crates.io:443"))
            .and_then(|l| l.allow("github.com:443"))
            .and_then(|l| l.allow("127.0.0.1:8080"))
            .and_then(|l| l.allow("[::1]:9000"))
            .expect("valid rules")
    }

    #[test]
    fn exact_hosts_match_on_host_and_port() {
        let l = list();
        assert!(l.allows("api.anthropic.com", 443));
        assert!(l.allows("API.Anthropic.COM.", 443));
        assert!(!l.allows("api.anthropic.com", 80));
        assert!(!l.allows("evil.api.anthropic.com", 443));
        assert!(!l.allows("api.anthropic.com.evil.net", 443));
        assert!(l.allows("127.0.0.1", 8080));
        assert!(!l.allows("127.0.0.1", 8081));
        assert!(l.allows("::1", 9000));
    }

    #[test]
    fn wildcards_match_subdomains_only() {
        let l = list();
        assert!(l.allows("static.crates.io", 443));
        assert!(l.allows("a.b.crates.io", 443));
        assert!(!l.allows("crates.io", 443));
        assert!(!l.allows("evilcrates.io", 443));
        let numeric = EgressAllowlist::new().allow("*.0.1:443").expect("rule");
        assert!(!numeric.allows("10.0.0.1", 443));
    }

    #[test]
    fn empty_list_allows_nothing() {
        assert!(!EgressAllowlist::new().allows("github.com", 443));
    }

    #[test]
    fn malformed_rules_are_refused() {
        for bad in [
            "",
            "a b",
            "host:0",
            "host:99999",
            "*",
            "*.",
            "a.*.com",
            "h:x",
            "::1:80",
        ] {
            assert!(EgressAllowlist::new().allow(bad).is_err(), "{bad:?}");
        }
    }
}
