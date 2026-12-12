//! Keeps tokens out of run-store files (RUN-3 guardrail; repo invariant "tokens never appear in
//! files the slot user can read").
//!
//! Two layers, both byte-level so non-UTF-8 gate output is covered too: every exact secret the
//! runner registers (its claim, lease and agent tokens, API keys), and the known token shapes, so
//! a token the runner never saw (one an agent printed) is caught as well.

use std::sync::RwLock;

/// What a redacted token is replaced with. Plain ASCII with no quote or backslash, so redacting
/// inside a JSON string keeps the JSON valid.
pub const REDACTED: &[u8] = b"[REDACTED]";

/// Exact secrets shorter than this are not registered: replacing every short common string would
/// shred the record without protecting anything a real token needs.
const MIN_SECRET_LEN: usize = 8;

/// A token shape: a literal prefix, then at least `min_tail` bytes allowed by `tail`.
struct Shape {
    /// What kind of token this is, for [`SecretKind::Shape`].
    label: &'static str,
    prefix: &'static [u8],
    min_tail: usize,
    tail: fn(u8) -> bool,
    /// Match only at the start of the input or after a non-token byte. Set for prefixes common
    /// inside ordinary words (`disk-usage-...` contains `sk-`), so logs aren't shredded.
    boundary: bool,
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn alnum_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn upper_alnum(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

const SHAPES: &[Shape] = &[
    // Anthropic API keys. Ahead of `sk-`, which would match them too, so they get their own
    // label (the redaction is the same either way).
    Shape {
        label: "anthropic-key",
        prefix: b"sk-ant-",
        min_tail: 16,
        tail: token_byte,
        boundary: false,
    },
    // OpenAI-style keys (`sk-proj-...`, `sk-...`); `sk-ant-` is matched by the same rule.
    Shape {
        label: "openai-key",
        prefix: b"sk-",
        min_tail: 20,
        tail: token_byte,
        boundary: true,
    },
    // AWS access key ids.
    Shape {
        label: "aws-access-key",
        prefix: b"AKIA",
        min_tail: 16,
        tail: upper_alnum,
        boundary: true,
    },
    // Slack tokens.
    Shape {
        label: "slack-token",
        prefix: b"xoxb-",
        min_tail: 10,
        tail: token_byte,
        boundary: false,
    },
    Shape {
        label: "slack-token",
        prefix: b"xoxp-",
        min_tail: 10,
        tail: token_byte,
        boundary: false,
    },
    Shape {
        label: "slack-token",
        prefix: b"xoxa-",
        min_tail: 10,
        tail: token_byte,
        boundary: false,
    },
    // GitLab personal access tokens.
    Shape {
        label: "gitlab-token",
        prefix: b"glpat-",
        min_tail: 20,
        tail: token_byte,
        boundary: false,
    },
    // GitHub tokens.
    Shape {
        label: "github-token",
        prefix: b"github_pat_",
        min_tail: 20,
        tail: alnum_underscore,
        boundary: false,
    },
    Shape {
        label: "github-token",
        prefix: b"ghp_",
        min_tail: 20,
        tail: alnum,
        boundary: false,
    },
    Shape {
        label: "github-token",
        prefix: b"gho_",
        min_tail: 20,
        tail: alnum,
        boundary: false,
    },
    Shape {
        label: "github-token",
        prefix: b"ghs_",
        min_tail: 20,
        tail: alnum,
        boundary: false,
    },
    Shape {
        label: "github-token",
        prefix: b"ghu_",
        min_tail: 20,
        tail: alnum,
        boundary: false,
    },
    Shape {
        label: "github-token",
        prefix: b"ghr_",
        min_tail: 20,
        tail: alnum,
        boundary: false,
    },
];

/// Which kind of secret [`Redactor::find`] found. It never carries the secret itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretKind {
    /// A secret registered with [`Redactor::register`].
    Registered,
    /// A known token shape, by label: `anthropic-key`, `openai-key`, `github-token`,
    /// `savvagent-token`, `aws-access-key`, `slack-token` or `gitlab-token`.
    Shape(&'static str),
}

/// Replaces registered secrets and token shapes with [`REDACTED`].
#[derive(Debug, Default)]
pub struct Redactor {
    secrets: RwLock<Vec<Vec<u8>>>,
}

impl Redactor {
    /// Adds an exact secret. Returns false, registering nothing, for one shorter than 8 bytes
    /// (see `MIN_SECRET_LEN`). The secret's JSON-escaped form is registered too, because
    /// `events.jsonl` and `summary.json` are redacted after serialization, where a `"` or `\`
    /// in the secret has already been escaped.
    pub fn register(&self, secret: &str) -> bool {
        if secret.len() < MIN_SECRET_LEN {
            return false;
        }
        let escaped = serde_json::to_string(secret)
            .ok()
            .and_then(|quoted| Some(quoted.get(1..quoted.len().checked_sub(1)?)?.to_owned()));
        // A poisoned lock only means another thread panicked mid-push; the list is still usable.
        let mut secrets = self.secrets.write().unwrap_or_else(|e| e.into_inner());
        for form in std::iter::once(secret.to_owned()).chain(escaped) {
            if !secrets.iter().any(|s| s == form.as_bytes()) {
                secrets.push(form.into_bytes());
            }
        }
        // Longest first, so a secret containing another is replaced whole.
        secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        true
    }

    /// Returns `input` with every registered secret and token shape replaced.
    pub fn redact(&self, input: &[u8]) -> Vec<u8> {
        let mut bytes = input.to_vec();
        let secrets = self.secrets.read().unwrap_or_else(|e| e.into_inner());
        for secret in secrets.iter() {
            bytes = replace_all(&bytes, secret);
        }
        drop(secrets);
        redact_shapes(&bytes)
    }
}

impl Redactor {
    /// The first secret `input` holds, by the same rules [`Redactor::redact`] replaces them:
    /// registered secrets first, then token shapes. `None` when `redact` would change nothing.
    pub fn find(&self, input: &[u8]) -> Option<SecretKind> {
        let secrets = self.secrets.read().unwrap_or_else(|e| e.into_inner());
        if secrets
            .iter()
            .any(|s| input.windows(s.len()).any(|w| w == s.as_slice()))
        {
            return Some(SecretKind::Registered);
        }
        drop(secrets);
        (0..input.len()).find_map(|i| {
            let at_boundary = i == 0 || !token_byte(input[i - 1]);
            shape_at(&input[i..], at_boundary).map(|(_, label)| SecretKind::Shape(label))
        })
    }
}

/// One secret found in some bytes: its kind and the matched bytes. The bytes are for comparing
/// two inputs in memory; they never leave the process, and `Debug` leaves them out.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretMatch {
    pub kind: SecretKind,
    /// The matched token. Empty for [`SecretKind::Registered`], which is never compared.
    text: Vec<u8>,
}

impl SecretMatch {
    /// The matched bytes of a token shape (empty for a registered secret).
    pub fn text(&self) -> &[u8] {
        &self.text
    }
}

impl std::fmt::Debug for SecretMatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretMatch")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Redactor {
    /// Everything [`Redactor::find`] would count in `input`: one [`SecretKind::Registered`]
    /// entry when any registered secret occurs (first, never filtered away by callers), then
    /// each token-shaped match, in order, with its bytes. Empty when `find` returns `None`.
    pub fn find_all(&self, input: &[u8]) -> Vec<SecretMatch> {
        let mut found = Vec::new();
        let secrets = self.secrets.read().unwrap_or_else(|e| e.into_inner());
        if secrets
            .iter()
            .any(|s| input.windows(s.len()).any(|w| w == s.as_slice()))
        {
            found.push(SecretMatch {
                kind: SecretKind::Registered,
                text: Vec::new(),
            });
        }
        drop(secrets);
        let mut i = 0;
        while i < input.len() {
            let at_boundary = i == 0 || !token_byte(input[i - 1]);
            match shape_at(&input[i..], at_boundary) {
                Some((len, label)) => {
                    found.push(SecretMatch {
                        kind: SecretKind::Shape(label),
                        text: input[i..i + len].to_vec(),
                    });
                    i += len;
                }
                None => i += 1,
            }
        }
        found
    }
}

fn replace_all(haystack: &[u8], needle: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(haystack.len());
    let mut i = 0;
    while i < haystack.len() {
        if haystack[i..].starts_with(needle) {
            out.extend_from_slice(REDACTED);
            i += needle.len();
        } else {
            out.push(haystack[i]);
            i += 1;
        }
    }
    out
}

/// The length of a Savvagent token at the start of `bytes`: `sav_<3 lowercase>_<16+ token
/// bytes>` (claim `sav_clm_`, agent `sav_agt_`, lease `sav_lse_`, client `sav_client_` is
/// longer and handled by the 3-to-6 letter kind).
fn savvagent_token_len(bytes: &[u8]) -> Option<usize> {
    let rest = bytes.strip_prefix(b"sav_")?;
    let kind = rest.iter().take_while(|b| b.is_ascii_lowercase()).count();
    if !(3..=6).contains(&kind) || rest.get(kind) != Some(&b'_') {
        return None;
    }
    let tail = rest[kind + 1..]
        .iter()
        .take_while(|b| token_byte(**b))
        .count();
    (tail >= 16).then_some(4 + kind + 1 + tail)
}

fn shape_len(bytes: &[u8], at_boundary: bool) -> Option<usize> {
    shape_at(bytes, at_boundary).map(|(len, _)| len)
}

/// The length and label of the token shape starting at `bytes`, if one does.
fn shape_at(bytes: &[u8], at_boundary: bool) -> Option<(usize, &'static str)> {
    if let Some(len) = savvagent_token_len(bytes) {
        return Some((len, "savvagent-token"));
    }
    SHAPES.iter().find_map(|shape| {
        if shape.boundary && !at_boundary {
            return None;
        }
        let rest = bytes.strip_prefix(shape.prefix)?;
        let tail = rest.iter().take_while(|b| (shape.tail)(**b)).count();
        (tail >= shape.min_tail).then_some((shape.prefix.len() + tail, shape.label))
    })
}

fn redact_shapes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        // Most shapes match anywhere: a token glued to other text (`Bearerghp_...`) is still a
        // token. Only shapes marked `boundary` need a word boundary.
        let at_boundary = i == 0 || !token_byte(input[i - 1]);
        match shape_len(&input[i..], at_boundary) {
            Some(len) => {
                out.extend_from_slice(REDACTED);
                i += len;
            }
            None => {
                out.push(input[i]);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Redactor, SecretKind};

    #[test]
    fn find_reports_registered_secrets_and_shapes() {
        let r = Redactor::default();
        assert!(r.register("my-registered-secret-value"));
        assert_eq!(
            r.find(b"x my-registered-secret-value y"),
            Some(SecretKind::Registered)
        );
        for (text, label) in [
            ("key sk-ant-api03-abcdefghijklmnopqrstu", "anthropic-key"),
            ("key sk-proj-abcdefghijklmnopqrstuvwxyz", "openai-key"),
            ("sav_clm_NhgnOICZyAAAAAAAAAAAAAAAAAAAA", "savvagent-token"),
            ("token=ghp_abcdefghijklmnopqrstuvwxyz", "github-token"),
            ("AKIAABCDEFGHIJKLMNOP", "aws-access-key"),
        ] {
            assert_eq!(
                r.find(text.as_bytes()),
                Some(SecretKind::Shape(label)),
                "{text}"
            );
        }
        assert_eq!(r.find(b"nothing secret here"), None);
        // A boundary shape inside a word is not a token, as for `redact`.
        assert_eq!(r.find(b"disk-usage-abcdefghijklmnopqrstuvwxyz"), None);
        assert_eq!(r.find(b""), None);
    }

    fn redact(r: &Redactor, s: &str) -> String {
        String::from_utf8(r.redact(s.as_bytes())).expect("utf-8 stays utf-8")
    }

    #[test]
    fn shapes_are_redacted() {
        let r = Redactor::default();
        for token in [
            "sav_clm_NhgnOICZyAAAAAAAAAAAAAAAAAAAA",
            "sav_client_sOhTL29wwSblLVNKEaN92z0CkUFD",
            "sk-ant-api03-abcdefghijklmnopqrstu",
            "ghp_abcdefghijklmnopqrstuvwxyz",
            "github_pat_11AAAAAAAAAAAAAAAAAAAA_bbbb",
        ] {
            assert_eq!(redact(&r, &format!("x {token} y")), "x [REDACTED] y");
            assert_eq!(redact(&r, &format!("\"{token}\"")), "\"[REDACTED]\"");
            assert_eq!(redact(&r, &format!("Bearer{token}")), "Bearer[REDACTED]");
        }
    }

    #[test]
    fn look_alikes_are_kept() {
        let r = Redactor::default();
        for text in [
            "sav_clm_short",
            "sav_x_abcdefghijklmnopqrstuvwxyz",
            "ghp_short",
            "disk-usage-monitoring-dashboard-tests",
            "task-scheduler-integration-tests",
            "MYAKIAABCDEFGHIJKLMNOP",
            "the sk-ant- prefix",
        ] {
            assert_eq!(redact(&r, text), text);
        }
    }

    #[test]
    fn registered_secrets_are_redacted_and_short_ones_ignored() {
        let r = Redactor::default();
        assert!(!r.register("hunter2"));
        assert!(r.register("correct-horse-battery"));
        assert!(r.register("correct-horse-battery-staple"));
        assert_eq!(
            redact(
                &r,
                "hunter2 correct-horse-battery-staple correct-horse-battery"
            ),
            "hunter2 [REDACTED] [REDACTED]"
        );
    }

    #[test]
    fn json_escaped_secrets_are_redacted() {
        let r = Redactor::default();
        assert!(r.register("pa\"ss\\word-123"));
        let line = serde_json::to_vec(&serde_json::json!({"t": "x pa\"ss\\word-123 y"}))
            .expect("serializes");
        assert_eq!(
            String::from_utf8(r.redact(&line)).expect("utf-8"),
            "{\"t\":\"x [REDACTED] y\"}"
        );
    }

    #[test]
    fn more_shapes_are_redacted() {
        let r = Redactor::default();
        for token in [
            "sk-proj-AbCdEfGhIjKlMnOpQrStUv",
            "AKIAABCDEFGHIJKLMNOP",
            "xoxb-1234567890-abcdef",
            "glpat-AbCdEfGhIjKlMnOpQrSt",
        ] {
            assert_eq!(redact(&r, &format!("x {token} y")), "x [REDACTED] y");
        }
    }

    #[test]
    fn non_utf8_is_redacted() {
        let r = Redactor::default();
        let mut input = b"\xff\xfe ".to_vec();
        input.extend_from_slice(b"ghp_abcdefghijklmnopqrstuvwxyz");
        assert_eq!(r.redact(&input), b"\xff\xfe [REDACTED]");
    }
}
