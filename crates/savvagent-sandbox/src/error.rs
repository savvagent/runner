use std::fmt;
use std::io;
use std::path::Path;

/// Everything the sandbox can refuse or fail at.
///
/// Messages never carry environment values: a refused variable is named, its value is not.
#[derive(Debug)]
pub enum Error {
    /// The host can't run the sandbox: a missing tool, no subordinate id range, an id outside it.
    /// The README's "Sandbox host setup" section says how to fix each one.
    HostSetup(String),
    /// The request or configuration is invalid (a relative path, a malformed egress rule).
    Invalid(String),
    /// The request asked for an environment variable the sandbox never passes.
    ForbiddenEnv { name: String, reason: &'static str },
    /// An I/O operation failed; `context` says which.
    Io { context: String, source: io::Error },
}

impl Error {
    pub(crate) fn io(context: impl Into<String>, source: io::Error) -> Self {
        Error::Io {
            context: context.into(),
            source,
        }
    }

    pub(crate) fn path_io(what: &str, path: &Path, source: io::Error) -> Self {
        Error::io(format!("{what} {}", path.display()), source)
    }

    pub(crate) fn not_absolute(what: &str, path: &Path) -> Self {
        Error::Invalid(format!(
            "{what} must be an absolute path: {}",
            path.display()
        ))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::HostSetup(msg) => write!(
                f,
                "sandbox host setup: {msg} (see the README's \"Sandbox host setup\" section)"
            ),
            Error::Invalid(msg) => write!(f, "invalid sandbox request: {msg}"),
            Error::ForbiddenEnv { name, reason } => {
                write!(
                    f,
                    "environment variable {name} is not allowed in the sandbox: {reason}"
                )
            }
            Error::Io { context, source } => write!(f, "{context}: {source}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
