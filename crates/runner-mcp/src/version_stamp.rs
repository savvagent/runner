//! How the build stamps the runner's version with the commit it was built from (RUN-58).
//!
//! Shared by `build.rs` (which includes this file by path) and this crate's tests, so the rule
//! the build applies is the rule the tests check.

/// The commit `git rev-parse HEAD` printed: 40 (SHA-1) or 64 (SHA-256) lowercase hex digits and
/// a newline. Anything else is no commit.
pub fn parse_commit(stdout: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(stdout).ok()?.trim_end_matches('\n');
    is_commit(text).then(|| text.to_owned())
}

/// Whether `text` is a full commit id: 40 or 64 lowercase hex digits.
pub fn is_commit(text: &str) -> bool {
    matches!(text.len(), 40 | 64) && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The digits of a commit the version carries: a fixed width, unlike `git rev-parse --short`.
pub const SHORT: usize = 12;

/// The runner's version: `package`, with `+g` and the commit's first [`SHORT`] digits (semver
/// build metadata) when the commit is known.
pub fn version(package: &str, commit: Option<&str>) -> String {
    match commit.and_then(|c| c.get(..SHORT)) {
        Some(short) => format!("{package}+g{short}"),
        None => package.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA1: &str = "54a6570d1c8375a38377019e82be5c74f5c76920";

    #[test]
    fn parses_what_rev_parse_prints() {
        assert_eq!(
            parse_commit(format!("{SHA1}\n").as_bytes()).as_deref(),
            Some(SHA1)
        );
        let sha256 = "a".repeat(64);
        assert_eq!(
            parse_commit(sha256.as_bytes()).as_deref(),
            Some(sha256.as_str())
        );
    }

    #[test]
    fn anything_else_is_no_commit() {
        for bad in [
            &b""[..],
            b"\n",
            b"HEAD\n",
            b"54a6570\n",
            b"54A6570D1C8375A38377019E82BE5C74F5C76920\n",
            b"54a6570d1c8375a38377019e82be5c74f5c7692g\n",
            b" 54a6570d1c8375a38377019e82be5c74f5c76920\n",
            b"54a6570d1c8375a38377019e82be5c74f5c76920\n54a6570d1c8375a38377019e82be5c74f5c76920\n",
            b"\xff\xfe",
        ] {
            assert_eq!(parse_commit(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn version_carries_twelve_digits_of_the_commit() {
        assert_eq!(version("0.1.0", Some(SHA1)), "0.1.0+g54a6570d1c83");
    }

    #[test]
    fn version_without_a_commit_is_the_package_version() {
        assert_eq!(version("0.1.0", None), "0.1.0");
    }
}
