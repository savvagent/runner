//! Private files: directories 0700 and files 0600, owned by the runner's user, so the slot user
//! (and anyone else) can't read a run record. Only write paths live here; reads never create,
//! chmod or write anything.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::StoreError;

pub(crate) const DIR_MODE: u32 = 0o700;
pub(crate) const FILE_MODE: u32 = 0o600;

pub(crate) fn io_error(path: &Path) -> impl FnOnce(io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Creates `dir` and any missing parents with mode 0700, then sets `dir` itself to 0700, so a
/// directory that already existed with looser permissions (or a permissive umask) is tightened.
/// A symlink at `dir` is refused.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), StoreError> {
    DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(dir)
        .map_err(io_error(dir))?;
    let meta = fs::symlink_metadata(dir).map_err(io_error(dir))?;
    if !meta.is_dir() {
        return Err(StoreError::NotRegularFile {
            path: dir.to_owned(),
        });
    }
    fs::set_permissions(dir, Permissions::from_mode(DIR_MODE)).map_err(io_error(dir))
}

/// Creates the directory `dir` (whose parent must exist) with mode 0700. `Ok(false)` when it
/// already exists.
pub(crate) fn create_private_dir(dir: &Path) -> Result<bool, StoreError> {
    match DirBuilder::new().mode(DIR_MODE).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Ok(false),
        Err(err) => return Err(io_error(dir)(err)),
    }
    fs::set_permissions(dir, Permissions::from_mode(DIR_MODE)).map_err(io_error(dir))?;
    Ok(true)
}

/// Refuses a path that exists but isn't a regular file (a symlink, above all: following one
/// would write the record somewhere else, possibly somewhere the slot user can read).
fn refuse_non_file(path: &Path) -> Result<(), StoreError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(()),
        Ok(_) => Err(StoreError::NotRegularFile {
            path: path.to_owned(),
        }),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_error(path)(err)),
    }
}

fn tighten(file: &File, path: &Path) -> Result<(), StoreError> {
    file.set_permissions(Permissions::from_mode(FILE_MODE))
        .map_err(io_error(path))
}

/// Replaces `path` with `bytes` atomically: a 0600 temporary file in the same directory, synced,
/// then renamed over `path`. Readers see the old or the new contents, never a mix. `rename`
/// replaces a symlink at `path` rather than following it, but one is refused anyway.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    refuse_non_file(path)?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp: PathBuf = path.with_file_name(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(io_error(&tmp))?;
        tighten(&file, &tmp)?;
        file.write_all(bytes).map_err(io_error(&tmp))?;
        file.sync_all().map_err(io_error(&tmp))?;
        fs::rename(&tmp, path).map_err(io_error(path))
    })();
    if result.is_err() {
        // Best effort: the temporary file is private and the error below is what matters.
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Appends `bytes` to `path`, creating it 0600.
pub(crate) fn append(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    refuse_non_file(path)?;
    let mut file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(FILE_MODE)
        // Closes the gap between the check above and this open: a symlink put there since is
        // refused by the kernel (ELOOP) rather than followed.
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| match err.raw_os_error() {
            Some(libc::ELOOP) => StoreError::NotRegularFile {
                path: path.to_owned(),
            },
            _ => io_error(path)(err),
        })?;
    tighten(&file, path)?;
    file.write_all(bytes).map_err(io_error(path))
}
