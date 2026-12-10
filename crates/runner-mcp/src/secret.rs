//! A secret string (an API, agent or claim token) that can't be printed or serialized by
//! accident.

use serde::Deserialize;

/// A token. It has no `Display` and no `Serialize`, and its `Debug` prints `Secret(<redacted>)`,
/// so `{:?}` in a log line or an error never leaks it, and it can't slip into a run event or a
/// tracing field through a derived `Serialize`. The few places that must write one (request
/// arguments and the private state file) opt in field by field with
/// `#[serde(with = "crate::secret::expose")]`.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The token itself, for a request header or argument.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// Serde helpers that write a [`Secret`] as its plain string: `#[serde(with =
/// "crate::secret::expose")]` for a `Secret`.
pub(crate) mod expose {
    use super::Secret;
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(crate) fn serialize<S: Serializer>(secret: &Secret, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(secret.expose())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Secret, D::Error> {
        Secret::deserialize(d)
    }
}

#[cfg(test)]
mod tests {
    use super::Secret;
    use serde::{Deserialize, Serialize};

    #[test]
    fn debug_is_redacted() {
        let secret = Secret::new("sav_clm_".repeat(3));
        assert_eq!(format!("{secret:?}"), "Secret(<redacted>)");
        assert_eq!(format!("{:?}", Some(&secret)), "Some(Secret(<redacted>))");
    }

    #[derive(Serialize, Deserialize)]
    struct Holder {
        #[serde(with = "crate::secret::expose")]
        token: Secret,
    }

    #[test]
    fn opted_in_fields_serialize_as_the_plain_string() {
        let holder = Holder {
            token: Secret::new("sav_clm_abcdefgh"),
        };
        let json = serde_json::to_string(&holder).expect("serializes");
        assert_eq!(json, r#"{"token":"sav_clm_abcdefgh"}"#);
        let back: Holder = serde_json::from_str(r#"{"token":"t-1"}"#).expect("parses");
        assert_eq!(back.token.expose(), "t-1");
    }
}
