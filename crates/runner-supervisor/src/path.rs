//! Repository-relative paths as git reports them.

use std::fmt;

/// A path inside the worktree, relative to its root, as git prints it with `-z`: `/`-separated,
/// with no empty, `.` or `..` component, no NUL and no leading `/`. A trailing `/` (git's way of
/// listing an untracked directory it did not descend into, such as a nested repository) is
/// removed and remembered in [`RepoPath::is_dir_entry`].
///
/// The agent chooses these names, so every path the supervisor acts on is one of these: nothing
/// it builds from one can name a file outside the worktree.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RepoPath {
    path: String,
    dir_entry: bool,
}

/// A path that can't be a [`RepoPath`]. The message never quotes the path: it is untrusted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a usable repository path: {0}")]
pub struct PathError(&'static str);

impl RepoPath {
    /// Validates one path as git printed it.
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        let (path, dir_entry) = match raw.strip_suffix('/') {
            Some(stripped) => (stripped, true),
            None => (raw, false),
        };
        if path.is_empty() {
            return Err(PathError("empty"));
        }
        if path.len() > 4096 {
            return Err(PathError("longer than 4096 bytes"));
        }
        if path.contains('\0') {
            return Err(PathError("contains NUL"));
        }
        if path.starts_with('/') {
            return Err(PathError("absolute"));
        }
        for component in path.split('/') {
            match component {
                "" => return Err(PathError("has an empty component")),
                "." | ".." => return Err(PathError("has a `.` or `..` component")),
                _ => {}
            }
        }
        Ok(Self {
            path: path.to_owned(),
            dir_entry,
        })
    }

    /// Parses bytes from git's `-z` output; a name that isn't UTF-8 is refused.
    pub fn parse_bytes(raw: &[u8]) -> Result<Self, PathError> {
        let text = std::str::from_utf8(raw).map_err(|_| PathError("not UTF-8"))?;
        Self::parse(text)
    }

    /// The path, without any trailing `/`.
    pub fn as_str(&self) -> &str {
        &self.path
    }

    /// Whether git listed it as a directory (`sub/`), which it does for an untracked directory
    /// holding a `.git`: a nested repository.
    pub fn is_dir_entry(&self) -> bool {
        self.dir_entry
    }

    /// The components, root first.
    pub fn components(&self) -> impl Iterator<Item = &str> {
        self.path.split('/')
    }

    /// Whether any component is `.git` (a repository's own directory or gitfile).
    pub fn has_git_component(&self) -> bool {
        self.components().any(|c| c == ".git")
    }
}

impl fmt::Display for RepoPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.path)?;
        if self.dir_entry {
            f.write_str("/")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::RepoPath;

    #[test]
    fn accepts_plain_relative_paths() {
        let p = RepoPath::parse("crates/a/src/lib.rs").expect("valid");
        assert_eq!(p.as_str(), "crates/a/src/lib.rs");
        assert!(!p.is_dir_entry());
        let d = RepoPath::parse("vendor/repo/").expect("valid");
        assert_eq!(d.as_str(), "vendor/repo");
        assert!(d.is_dir_entry());
        assert_eq!(d.to_string(), "vendor/repo/");
    }

    #[test]
    fn refuses_paths_that_could_leave_the_tree() {
        for bad in [
            "",
            "/",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a/./b",
            "a//b",
            ".",
            "a\0b",
            "//",
        ] {
            assert!(RepoPath::parse(bad).is_err(), "{bad:?}");
        }
        assert!(RepoPath::parse_bytes(b"a/\xff").is_err());
    }

    #[test]
    fn finds_git_components() {
        assert!(RepoPath::parse(".git").expect("valid").has_git_component());
        assert!(
            RepoPath::parse("sub/.git/config")
                .expect("valid")
                .has_git_component()
        );
        assert!(
            !RepoPath::parse("a/.gitignore")
                .expect("valid")
                .has_git_component()
        );
    }
}
