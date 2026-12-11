//! PKCE (RFC 7636, S256) and the random values a login needs.

use std::io::Read as _;

use sha2::{Digest as _, Sha256};

use super::OAuthError;
use crate::Secret;

/// `bytes` as unpadded base64url (RFC 4648 §5), as PKCE and `state` use it.
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
        // Each 6-bit group: 2, 3 or 4 of them for 1, 2 or 3 bytes.
        for i in 0..=chunk.len() {
            let index = (n >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(ALPHABET[index as usize]));
        }
    }
    out
}

/// 32 random bytes from `/dev/urandom`, base64url: 43 characters, 256 bits.
pub fn random_secret() -> Result<Secret, OAuthError> {
    let mut bytes = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|err| OAuthError::Local(format!("cannot read /dev/urandom: {err}")))?;
    Ok(Secret::new(base64url(&bytes)))
}

/// A PKCE pair: the secret verifier and its S256 challenge.
#[derive(Debug, Clone)]
pub struct Pkce {
    verifier: Secret,
    challenge: String,
}

impl Pkce {
    /// A fresh verifier (43 characters from 32 random bytes).
    pub fn generate() -> Result<Self, OAuthError> {
        Ok(Self::from_verifier(random_secret()?))
    }

    pub fn from_verifier(verifier: Secret) -> Self {
        let challenge = base64url(&Sha256::digest(verifier.expose().as_bytes()));
        Self {
            verifier,
            challenge,
        }
    }

    pub fn verifier(&self) -> &Secret {
        &self.verifier
    }

    /// `BASE64URL(SHA256(verifier))`.
    pub fn challenge(&self) -> &str {
        &self.challenge
    }
}

#[cfg(test)]
mod tests {
    use super::{Pkce, base64url, random_secret};
    use crate::Secret;

    /// The challenge as Python's `hashlib.sha256` and `base64.urlsafe_b64encode` (padding
    /// stripped) compute it for the same verifier.
    #[test]
    fn the_challenge_is_base64url_sha256() {
        let pkce = Pkce::from_verifier(Secret::new("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWbFXN8Q"));
        assert_eq!(
            pkce.challenge(),
            "a2tuWspa19tmMnyGkdMrAHwJrVRJ5-n7uSvkIKTpEos"
        );
    }

    #[test]
    fn base64url_has_no_padding_and_the_url_alphabet() {
        assert_eq!(base64url(b""), "");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"fo"), "Zm8");
        assert_eq!(base64url(b"foo"), "Zm9v");
        assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn random_secrets_are_long_and_differ() {
        let a = random_secret().expect("random");
        let b = random_secret().expect("random");
        assert_eq!(a.expose().len(), 43);
        assert_ne!(a, b);
        let pkce = Pkce::generate().expect("pkce");
        assert_eq!(pkce.verifier().expose().len(), 43);
    }
}
