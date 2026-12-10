//! The `claude` versions this adapter's flags and stream mapping were checked against.

use std::fmt;

/// A `major.minor.patch` version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// The lowest supported version: the one the flags were verified on (`claude --help`) and the
/// replay fixtures were recorded with.
pub const MIN_SUPPORTED: Version = Version(2, 1, 341);
/// The first unsupported version. Claude Code changes flags and stream details even in patch
/// releases, so the range is the one verified version; widen it only after re-checking the flags
/// against `claude --help` and re-recording the fixtures with the new version.
pub const MAX_EXCLUSIVE: Version = Version(2, 1, 342);

/// The supported range, for messages.
pub fn supported_range() -> String {
    format!(">= {MIN_SUPPORTED}, < {MAX_EXCLUSIVE}")
}

/// Parse `claude --version` output, such as `2.1.341 (Claude Code)`.
pub fn parse(output: &str) -> Option<Version> {
    let first = output.split_whitespace().next()?;
    let mut parts = first.split('.');
    let mut next = || -> Option<u32> {
        let p = parts.next()?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse().ok()
    };
    let v = Version(next()?, next()?, next()?);
    parts.next().is_none().then_some(v)
}

/// Whether this adapter supports `v`.
pub fn is_supported(v: Version) -> bool {
    (MIN_SUPPORTED..MAX_EXCLUSIVE).contains(&v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_claude_version_output() {
        assert_eq!(parse("2.1.341 (Claude Code)\n"), Some(Version(2, 1, 341)));
        assert_eq!(parse("2.1.341"), Some(Version(2, 1, 341)));
    }

    #[test]
    fn rejects_garbage() {
        for bad in [
            "",
            "Claude Code 2.1.341",
            "2.1",
            "2.1.x",
            "2.1.341.1",
            "v2.1.341",
            "2.-1.3",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn range_is_min_inclusive_max_exclusive() {
        assert!(is_supported(Version(2, 1, 341)));
        assert!(!is_supported(Version(2, 1, 342)));
        assert!(!is_supported(Version(2, 1, 340)));
        assert!(!is_supported(Version(2, 2, 0)));
        assert!(!is_supported(Version(1, 9, 999)));
        assert!(!is_supported(Version(3, 0, 0)));
    }
}
