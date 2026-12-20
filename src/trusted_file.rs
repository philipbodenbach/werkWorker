//! One trusted-file model for small files that carry host authority (`native-sandbox.json`,
//! `network-hosts.json`): they are read and written only through this module.
//!
//! Reading ([`read_trusted`]) never follows a link **at the final path component** and
//! accepts a file only when
//!
//! - Unix: it is a plain file opened with `O_NOFOLLOW | O_NONBLOCK` and checked by
//!   descriptor, owned by this user or root, not writable by group or others, and its folder
//!   passes the same owner and mode check. A link in a *parent* folder is followed and its
//!   target is the folder that is checked;
//! - Windows: it is an ordinary file (no reparse point), owned by the current user,
//!   Administrators or SYSTEM, and neither it nor its folder grants write, delete or
//!   ACL-change access to anyone else. A folder that is a reparse point is refused.
//!
//! Writing ([`write_trusted`]) first applies the folder rule ([`ensure_trusted_directory`]:
//! every missing folder is created private, then the folder is checked the way the reader
//! will), then creates a temporary file `<name>.<uuid>.tmp` next to the target (never
//! replacing anything, mode 0600 or a protected ACL), writes and fsyncs it, and renames it
//! over the target. The temporary file is removed on every error path. The lock code of the
//! host list uses the same folder rule ([`open_lock_file`]), so on every platform nothing is
//! created in a folder that fails the check.
//!
//! Both functions **block**: file I/O, and on Windows [`write_trusted`] and the reader retry
//! a few times when another process holds the file for a moment (the rename retry waits up
//! to about 0.5 s, the reader's open retry up to about 50 ms). Async callers run them with
//! `spawn_blocking`.
//!
//! Every error about a file or folder names it in its message. The code tells the callers
//! apart: [`UNTRUSTED`] (a trust check failed, or the file could not be opened safely),
//! [`TOO_LARGE`], and `io_error` for a pure I/O failure (stat, read, write, rename, create
//! a file or folder).
use crate::core::{Result, WorkerError};
use std::io::Write;
use std::path::Path;
#[cfg(any(unix, windows))]
use std::time::{Duration, Instant};

/// A trust check failed, or the file could not be opened without following a link. The same
/// text is the code at the construction site in [`invalid`] (the error catalog scans for
/// literals); a unit test keeps both in step.
pub const UNTRUSTED: &str = "trusted_file_untrusted";
/// The file is larger than the caller's limit (same literal as in [`too_large`]).
pub const TOO_LARGE: &str = "trusted_file_too_large";
/// A pure I/O failure; the code every `?` on an `std::io::Error` gives (same literal as in
/// [`io_error`]).
pub const IO: &str = "io_error";

fn invalid(message: impl Into<String>) -> WorkerError {
    WorkerError::new("trusted_file_untrusted", message)
}

fn too_large(path: &Path, max_bytes: u64) -> WorkerError {
    WorkerError::new(
        "trusted_file_too_large",
        format!("{} is larger than {max_bytes} bytes", path.display()),
    )
}

fn io_error(path: &Path, what: &str, error: &std::io::Error) -> WorkerError {
    WorkerError::new("io_error", format!("{} {what}: {error}", path.display()))
}

/// Owner is the current user or root, and group and others cannot write.
#[cfg(unix)]
fn trusted_mode(owner: u32, mode: u32, euid: u32) -> bool {
    (owner == euid || owner == 0) && mode & 0o022 == 0
}

/// The folder of `path`, with `.` for a bare file name.
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Reads `path` after the trust checks. `Ok(None)` only when the file does not exist;
/// anything untrusted, oversized or unreadable is an error with a reason.
#[cfg(unix)]
pub fn read_trusted(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let untrusted = |what: &str| {
        invalid(format!(
            "{} {what}; it must be owned by this user or root and not writable by group or others",
            path.display()
        ))
    };
    // Never follow a link at the final component: the file is opened with O_NOFOLLOW and
    // checked by descriptor, so nothing can be swapped between the check and the read.
    // O_NONBLOCK keeps a FIFO from blocking the open; the type check below refuses it.
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(invalid(format!(
                "{} is a link; links are refused",
                path.display()
            )));
        }
        // A file that cannot be opened safely (no permission, a file where a folder should
        // be) cannot be trusted; the old reader gave the same answer.
        Err(e) => {
            return Err(invalid(format!(
                "{} cannot be opened as a plain file: {e}",
                path.display()
            )));
        }
    };
    let metadata = file
        .metadata()
        .map_err(|e| io_error(path, "cannot be inspected", &e))?;
    if !metadata.is_file() {
        return Err(invalid(format!("{} is not a plain file", path.display())));
    }
    if metadata.len() > max_bytes {
        return Err(too_large(path, max_bytes));
    }
    if !trusted_mode(metadata.uid(), metadata.mode(), euid) {
        return Err(untrusted("is not trusted"));
    }
    let parent = parent_of(path);
    let directory =
        std::fs::metadata(parent).map_err(|e| io_error(parent, "cannot be inspected", &e))?;
    if !trusted_mode(directory.uid(), directory.mode(), euid) {
        return Err(untrusted("lies in a directory that is not trusted"));
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_error(path, "cannot be read", &e))?;
    if bytes.len() as u64 > max_bytes {
        return Err(too_large(path, max_bytes));
    }
    Ok(Some(bytes))
}

/// Opens with a short, bounded retry. While another process replaces the file, a Windows
/// open can fail for a moment with access denied (5) or a sharing violation (32), or find
/// nothing between the two names: those cases are retried a few times (about 50 ms in all,
/// blocking). `Ok(None)` when the file stays missing; any other error, and a transient one
/// after the last attempt, is returned as it is. The same policy as `net_proxy::grants`.
#[cfg(any(windows, test))]
fn open_retrying(
    mut open: impl FnMut() -> std::io::Result<std::fs::File>,
) -> std::io::Result<Option<std::fs::File>> {
    const ATTEMPTS: u32 = 6;
    let mut attempt = 0;
    loop {
        match open() {
            Ok(file) => return Ok(Some(file)),
            Err(e) => {
                attempt += 1;
                let missing = e.kind() == std::io::ErrorKind::NotFound;
                let transient = cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32));
                if attempt >= ATTEMPTS || !(missing || transient) {
                    return if missing { Ok(None) } else { Err(e) };
                }
                std::thread::sleep(std::time::Duration::from_millis(if missing {
                    2
                } else {
                    10
                }));
            }
        }
    }
}

#[cfg(windows)]
pub fn read_trusted(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => {}
    }
    let opened = open_retrying(|| acl::open_for_verification(path))
        .map_err(|e| invalid(format!("Cannot open {}: {e}", path.display())))?;
    // The file vanished between the check above and the open, and stayed gone.
    let Some(mut file) = opened else {
        return Ok(None);
    };
    acl::verify_trusted_file(&file, path)?;
    let length = file
        .metadata()
        .map_err(|e| io_error(path, "cannot be inspected", &e))?
        .len();
    if length > max_bytes {
        return Err(too_large(path, max_bytes));
    }
    let mut bytes = Vec::new();
    (&mut file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| io_error(path, "cannot be read", &e))?;
    if bytes.len() as u64 > max_bytes {
        return Err(too_large(path, max_bytes));
    }
    Ok(Some(bytes))
}

#[cfg(not(any(unix, windows)))]
pub fn read_trusted(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_error(path, "cannot be inspected", &e)),
    };
    if !metadata.is_file() {
        return Err(invalid(format!("{} is not a plain file", path.display())));
    }
    if metadata.len() > max_bytes {
        return Err(too_large(path, max_bytes));
    }
    std::fs::read(path)
        .map(Some)
        .map_err(|e| io_error(path, "cannot be read", &e))
}

/// Writes `bytes` to `path`: a new private temporary file in the same folder, fsync, then
/// rename over the target. The temporary file is removed when anything fails.
pub fn write_trusted(path: &Path, bytes: &[u8]) -> Result<()> {
    write_with(path, |file| file.write_all(bytes))
}

/// The temporary file name next to `path`: `<name>.<uuid>.tmp`.
fn temp_path(path: &Path) -> Result<std::path::PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid(format!("{} has no file name", path.display())))?;
    let mut temp = name.to_os_string();
    temp.push(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    Ok(parent_of(path).join(temp))
}

/// The one folder rule of the writers and the lock code: the folder of a trusted file exists
/// (every missing folder is created private, then checked) and passes the trust check of the
/// reader. Nothing is created inside a folder that fails it.
///
/// - `io_error`, path named: a stat or a creation fails at the OS level;
/// - [`UNTRUSTED`]: a non-directory sits at the path, or the folder fails the trust check
///   (Unix: owner is this user or root and group and others cannot write; a link in a parent
///   is followed. Windows: no reparse point and no write access for anyone but this user,
///   Administrators and SYSTEM).
#[cfg(unix)]
pub(crate) fn ensure_trusted_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    // A folder that a purge tidies away (`tidy_empty_dirs`) can vanish between the stat and
    // the creation, or right after it: such a step is simply tried again, a bounded number of
    // times. Anything else is a real failure.
    const ATTEMPTS: u32 = 100;
    let vanished = |e: &std::io::Error| {
        matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::AlreadyExists
        )
    };
    let mut attempt = 0;
    let metadata = loop {
        attempt += 1;
        match std::fs::metadata(path) {
            Ok(metadata) => break metadata,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && attempt >= ATTEMPTS => {
                return Err(io_error(path, "cannot be inspected", &e));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // A new folder is private, so the file passes the trust check on the next
                // read even under a group-writable umask. A lost creation race is fine here;
                // the check below judges the folder.
                match std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(path)
                {
                    Ok(()) => {}
                    Err(e) if vanished(&e) && attempt < ATTEMPTS => {}
                    Err(e) => return Err(io_error(path, "cannot be created", &e)),
                }
            }
            Err(e) => return Err(io_error(path, "cannot be inspected", &e)),
        }
        // Looks again: the folder is there now, or it was tidied away once more.
    };
    if !metadata.is_dir() {
        return Err(invalid(format!("{} is not a folder", path.display())));
    }
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if !trusted_mode(metadata.uid(), metadata.mode(), euid) {
        return Err(invalid(format!(
            "{} is not trusted; it must be owned by this user or root and not writable by group or others",
            path.display()
        )));
    }
    Ok(())
}

/// See the Unix variant: a protected folder is created per missing component, then checked.
#[cfg(windows)]
pub(crate) fn ensure_trusted_directory(path: &Path) -> Result<()> {
    acl::ensure_protected_directory(path)
}

/// Opens the lock file of a list (`network-hosts.lock`), creating it private when missing
/// (mode 0600, or a protected ACL on Windows). The folder rule ([`ensure_trusted_directory`])
/// is applied first, so nothing is created in a folder that fails it. The file is opened
/// without following a link and without truncation, and it must be an ordinary file:
///
/// - a link, a reparse point, a folder or any other file type at the path: [`UNTRUSTED`];
/// - any other failure of the open: `io_error`, path named.
///
/// A purge can delete the lock file or the then empty folder between the folder check and the
/// open (and on Windows a delete can be pending or its handle open): such an open is retried,
/// with the folder ensured again, until `deadline` (the caller's lock deadline); at the
/// deadline the last error is reported. A link or non-file at the path is refused at once.
/// The retried errors are `NotFound` and, while the path is absent or a plain file, Windows
/// errors 5 and 32 and macOS `EINVAL` (see `lock_open_is_transient`).
#[cfg(unix)]
pub(crate) fn open_lock_file(path: &Path, deadline: Instant) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    open_lock_with(path, deadline, ensure_trusted_directory, |path| {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    })
}

#[cfg(windows)]
pub(crate) fn open_lock_file(path: &Path, deadline: Instant) -> Result<std::fs::File> {
    acl::open_lock_file(path, deadline)
}

/// The pause between two tries of a lock open that is retried.
#[cfg(any(unix, windows))]
const LOCK_OPEN_PAUSE: Duration = Duration::from_millis(5);

/// The loop of [`open_lock_file`], with the folder check and the platform open injected so
/// tests can fail an open on purpose. Each try ensures the folder first, so a folder that a
/// purge tidied away is created again.
#[cfg(any(unix, windows))]
fn open_lock_with(
    path: &Path,
    deadline: Instant,
    mut ensure: impl FnMut(&Path) -> Result<()>,
    mut open: impl FnMut(&Path) -> std::io::Result<std::fs::File>,
) -> Result<std::fs::File> {
    loop {
        ensure(parent_of(path))?;
        match open(path) {
            Ok(file) => {
                let metadata = file
                    .metadata()
                    .map_err(|e| io_error(path, "cannot be inspected", &e))?;
                return if is_plain_file(&metadata) {
                    Ok(file)
                } else {
                    Err(not_an_ordinary_file(path))
                };
            }
            Err(e) => {
                if Instant::now() < deadline && lock_open_is_transient(path, &e) {
                    std::thread::sleep(LOCK_OPEN_PAUSE);
                    continue;
                }
                return Err(lock_open_failure(path, &e));
            }
        }
    }
}

/// An ordinary file: not a folder, link or other type, and on Windows no reparse point.
#[cfg(any(unix, windows))]
fn is_plain_file(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
    }
    #[cfg(not(windows))]
    {
        metadata.is_file()
    }
}

/// Whether a failed lock open is worth another try: `NotFound` (the folder or the file went
/// away between the check and the open: Unix ENOENT, Windows errors 2 and 3), and, while the
/// path is absent or a plain file:
///
/// - Windows: access denied (5) or a sharing violation (32) (a delete is pending, or the
///   purge's delete handle is open);
/// - macOS: `EINVAL` (22), which `open(O_CREAT)` gives in a folder that was removed after the
///   path lookup (seen in the race test; Linux gives `ENOENT` there).
///
/// Judged on the error kind and the OS code, never on text. A link, reparse point, folder or
/// other non-file at the path is not transient: it is refused at once.
#[cfg(any(unix, windows))]
fn lock_open_is_transient(path: &Path, error: &std::io::Error) -> bool {
    if error.kind() == std::io::ErrorKind::NotFound {
        return true;
    }
    let transient_code = if cfg!(windows) {
        matches!(error.raw_os_error(), Some(5 | 32))
    } else if cfg!(target_os = "macos") {
        error.raw_os_error() == Some(22)
    } else {
        false
    };
    transient_code
        && match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata.is_file(),
            // Windows: a file whose delete is pending may not even be inspectable (5 or 32).
            // Trying again is safe: an open that succeeds is checked on its handle
            // (`is_plain_file`), and a folder at the path is inspectable and refused at once.
            Err(e) => {
                e.kind() == std::io::ErrorKind::NotFound
                    || (cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32)))
            }
        }
}

fn not_an_ordinary_file(path: &Path) -> WorkerError {
    invalid(format!(
        "{} must be an ordinary file, not a link or a folder",
        path.display()
    ))
}

/// Classifies a failed lock open: something that is not a plain file at the path is
/// untrusted (this also covers the `ELOOP` of a link and the `EISDIR` of a folder),
/// everything else is an I/O failure.
fn lock_open_failure(path: &Path, error: &std::io::Error) -> WorkerError {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() => not_an_ordinary_file(path),
        _ => io_error(path, "cannot be opened", error),
    }
}

/// Shared by [`write_trusted`] and the tests (which inject a failing writer).
#[cfg(not(windows))]
fn write_with(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let parent = parent_of(path);
    // Creates the folder private when it is missing and refuses one that the read check
    // would refuse, before anything is written.
    ensure_trusted_directory(parent)?;
    let temp = temp_path(path)?;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(|e| io_error(&temp, "cannot be created", &e))?;
    let result = (|| {
        write(&mut file).map_err(|e| io_error(&temp, "cannot be written", &e))?;
        file.sync_all()
            .map_err(|e| io_error(&temp, "cannot be flushed", &e))?;
        drop(file);
        std::fs::rename(&temp, path).map_err(|e| io_error(path, "cannot be replaced", &e))?;
        Ok(())
    })();
    match &result {
        // Best effort: persist the rename itself.
        Ok(()) => {
            if let Ok(directory) = std::fs::File::open(parent) {
                let _ = directory.sync_all();
            }
        }
        Err(_) => {
            let _ = std::fs::remove_file(&temp);
        }
    }
    result
}

#[cfg(windows)]
fn write_with(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    let parent = parent_of(path);
    // Creates the folder protected when it is missing and, like the reader, refuses one that
    // is a link or grants write access to others, before anything is written.
    acl::ensure_protected_directory(parent)?;
    let temp = temp_path(path)?;
    let mut file = acl::create_protected_file(&temp, false)?;
    let result = (|| {
        write(&mut file).map_err(|e| io_error(&temp, "cannot be written", &e))?;
        file.sync_all()
            .map_err(|e| io_error(&temp, "cannot be flushed", &e))?;
        drop(file);
        rename_retrying(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Rename over `to`. A reader or a virus scanner can hold the target for a moment: access
/// denied (5) and sharing violation (32) are retried a bounded number of times. **Blocks**
/// for up to about 0.5 s (20 attempts, 25 ms apart) before it gives up.
#[cfg(windows)]
fn rename_retrying(from: &Path, to: &Path) -> Result<()> {
    const ATTEMPTS: u32 = 20;
    let mut attempt = 0;
    loop {
        match std::fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) => {
                attempt += 1;
                let transient = matches!(e.raw_os_error(), Some(5 | 32));
                if attempt >= ATTEMPTS || !transient {
                    return Err(io_error(to, "cannot be replaced", &e));
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }
}

/// Deletes the file at `path`. A file that is already gone counts as success on every
/// platform. On Windows a reader or a virus scanner can hold the file for a moment, so access
/// denied (5) and sharing violation (32) are retried a bounded number of times, the same bound
/// as [`rename_retrying`]: this **blocks** for up to about 0.5 s (20 attempts, 25 ms apart)
/// before it gives up. On Unix it is one attempt. Any other failure is an `io_error` that
/// names the path.
pub(crate) fn remove_file_retrying(path: &Path) -> Result<()> {
    match remove_file_retrying_io(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_error(path, "cannot be deleted", &e)),
    }
}

/// The retry loop of [`remove_file_retrying`] with the raw `io::Error` (also `NotFound`), for
/// callers that report in their own way (`ww data purge`). The one copy of the loop.
pub(crate) fn remove_file_retrying_io(path: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    const ATTEMPTS: u32 = 20;
    #[cfg(not(windows))]
    const ATTEMPTS: u32 = 1;
    let mut attempt = 0;
    loop {
        match std::fs::remove_file(path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                attempt += 1;
                let transient = cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32));
                if attempt >= ATTEMPTS || !transient {
                    return Err(e);
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        }
    }
}

#[cfg(windows)]
pub(crate) mod acl {
    use super::*;
    use std::{
        fs::{File, OpenOptions},
        os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::{AsRawHandle, FromRawHandle},
        },
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::*,
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    const ADMIN: &str = "S-1-5-32-544";
    const SYSTEM: &str = "S-1-5-18";
    const CREATOR_OWNER: &str = "S-1-3-0";
    const ALLOW_ACE: u8 = 0;
    // Anything that lets a principal change content, delete, or rewrite the ACL/owner.
    const WRITE_MASK: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL;

    fn wide(path: &Path) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    fn sid_to_string(sid: PSID) -> Result<String> {
        let mut text = null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(invalid("Cannot read a security identifier"));
        }
        let mut len = 0;
        while unsafe { *text.add(len) } != 0 {
            len += 1;
        }
        let value = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
        unsafe {
            LocalFree(text.cast());
        }
        Ok(value)
    }

    /// SID of the current process user.
    pub fn current_sid_string() -> Result<String> {
        let mut token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(invalid("Cannot open the current user token"));
        }
        let mut size = 0u32;
        unsafe {
            GetTokenInformation(token, TokenUser, null_mut(), 0, &mut size);
        }
        let mut buffer = vec![0u8; size.max(1) as usize];
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size,
                &mut size,
            )
        };
        unsafe {
            CloseHandle(token);
        }
        if ok == 0 {
            return Err(invalid("Cannot read the current user SID"));
        }
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        sid_to_string(user.User.Sid)
    }

    struct Descriptor(PSECURITY_DESCRIPTOR);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    /// Whether an ACE type grants access (an "allow" entry in any of its forms): ALLOWED (0x00),
    /// ALLOWED_COMPOUND (0x04), ALLOWED_OBJECT (0x05), ALLOWED_CALLBACK (0x09) and
    /// ALLOWED_CALLBACK_OBJECT (0x0b). Every other type (deny, audit, alarm, mandatory label,
    /// 0x0d SYSTEM_AUDIT_CALLBACK included) cannot widen access. Only the plain ALLOWED
    /// entry is understood by the check; any other allow form is refused as unsupported.
    pub(super) fn is_allow_variant(ace_type: u8) -> bool {
        matches!(ace_type, 0x00 | 0x04 | 0x05 | 0x09 | 0x0b)
    }

    /// Check owner (optional) and every allow ACE of an open handle.
    fn check_handle(handle: HANDLE, user: &str, what: &str, require_owner: bool) -> Result<()> {
        let (mut owner, mut dacl, mut sd) = (null_mut(), null_mut(), null_mut());
        let code = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut sd,
            )
        };
        if code != 0 {
            return Err(invalid(format!("Cannot read the permissions of {what}")));
        }
        let _sd = Descriptor(sd);
        let trusted = |sid: &str| sid == user || sid == ADMIN || sid == SYSTEM;
        if require_owner && !trusted(&sid_to_string(owner)?) {
            return Err(invalid(format!(
                "{what} is owned by an untrusted account; only you, Administrators or SYSTEM may own it"
            )));
        }
        if dacl.is_null() {
            return Err(invalid(format!(
                "{what} has no access list (everyone can write)"
            )));
        }
        for index in 0..unsafe { (*dacl).AceCount } as u32 {
            let mut ace = null_mut();
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return Err(invalid(format!("Cannot read the access list of {what}")));
            }
            let header = unsafe { &*ace.cast::<ACE_HEADER>() };
            // Deny, audit and alarm entries cannot widen access.
            if !is_allow_variant(header.AceType) {
                continue;
            }
            if header.AceType != ALLOW_ACE {
                return Err(invalid(format!(
                    "{what} has an access entry of an unsupported kind"
                )));
            }
            if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
                continue;
            }
            let allow = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            let principal = sid_to_string(std::ptr::addr_of!(allow.SidStart).cast_mut().cast())?;
            if allow.Mask & WRITE_MASK != 0 && !trusted(&principal) && principal != CREATOR_OWNER {
                return Err(invalid(format!(
                    "{what} grants write access to {principal}; only you, Administrators and SYSTEM may write it"
                )));
            }
        }
        Ok(())
    }

    /// Verify an opened file and its directory against the trust rules.
    pub fn verify_trusted_file(file: &File, path: &Path) -> Result<()> {
        let user = current_sid_string()?;
        let metadata = file
            .metadata()
            .map_err(|e| io_error(path, "cannot be inspected", &e))?;
        if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid(format!(
                "{} must be an ordinary file, not a link",
                path.display()
            )));
        }
        check_handle(
            file.as_raw_handle(),
            &user,
            &path.display().to_string(),
            true,
        )?;
        verify_directory(parent_of(path))
    }

    /// The folder rule of the reader, on its own so the writer can apply it before it writes:
    /// an ordinary directory (no reparse point) that grants write access to no one but the
    /// current user, Administrators and SYSTEM.
    pub fn verify_directory(parent: &Path) -> Result<()> {
        let user = current_sid_string()?;
        let directory = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(parent)
            .map_err(|e| {
                invalid(format!(
                    "Cannot open the directory {}: {e}",
                    parent.display()
                ))
            })?;
        let metadata = directory
            .metadata()
            .map_err(|e| io_error(parent, "cannot be inspected", &e))?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid(format!(
                "The directory {} must be an ordinary directory, not a link",
                parent.display()
            )));
        }
        check_handle(
            directory.as_raw_handle(),
            &user,
            &format!("The directory {}", parent.display()),
            false,
        )
    }

    /// Opens without following links (the caller verifies the handle with
    /// [`verify_trusted_file`]). Readers share READ and DELETE, so a rename over the file
    /// while it is read can succeed.
    pub fn open_for_verification(path: &Path) -> std::io::Result<File> {
        OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | READ_CONTROL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
    }

    /// Ensures the folder, then opens (creating it protected when missing) the lock file for
    /// `network-hosts.lock`, with the retry of [`super::open_lock_file`] until `deadline`.
    /// Every process shares READ and WRITE, so a concurrent open never fails with a sharing
    /// violation (the lock itself is a byte-range lock). The file is opened with
    /// `FILE_FLAG_OPEN_REPARSE_POINT`, so a link is opened as itself and then refused, like a
    /// folder or any other non-file: those are [`UNTRUSTED`]; any other failure is `io_error`
    /// with the path.
    pub fn open_lock_file(path: &Path, deadline: std::time::Instant) -> Result<File> {
        let (attributes, _descriptor) = security_attributes(&protected_sddl(false)?)?;
        open_lock_with(path, deadline, super::ensure_trusted_directory, |path| {
            let handle = unsafe {
                CreateFileW(
                    wide(path).as_ptr(),
                    GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    &attributes,
                    OPEN_ALWAYS,
                    FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                    null_mut(),
                )
            };
            if handle == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            Ok(unsafe { File::from_raw_handle(handle) })
        })
    }

    fn security_attributes(sddl: &str) -> Result<(SECURITY_ATTRIBUTES, Descriptor)> {
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(invalid("Cannot build the protected access list"));
        }
        Ok((
            SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            },
            Descriptor(descriptor),
        ))
    }

    pub(crate) fn protected_sddl(inherit: bool) -> Result<String> {
        let user = current_sid_string()?;
        let flags = if inherit { "OICI" } else { "" };
        Ok(format!(
            "D:P(A;{flags};FA;;;SY)(A;{flags};FA;;;BA)(A;{flags};FA;;;{user})"
        ))
    }

    /// New file (never replaces) readable and writable by SYSTEM, Administrators and the
    /// current user only. Other processes cannot open it for writing while it is held.
    pub fn create_protected_file(path: &Path, share_read: bool) -> Result<File> {
        create_file_with_sddl(path, &protected_sddl(false)?, share_read)
    }

    pub fn create_file_with_sddl(path: &Path, sddl: &str, share_read: bool) -> Result<File> {
        let (attributes, _descriptor) = security_attributes(sddl)?;
        let handle = unsafe {
            CreateFileW(
                wide(path).as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                if share_read { FILE_SHARE_READ } else { 0 },
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io_error(
                path,
                "cannot be created",
                &std::io::Error::last_os_error(),
            ));
        }
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    /// Creates one folder with `sddl`. A failed OS call is `io_error` with the path (as on
    /// Unix); a bad SDDL string keeps its own code.
    pub fn create_directory_with_sddl(path: &Path, sddl: &str) -> Result<()> {
        let (attributes, _descriptor) = security_attributes(sddl)?;
        if unsafe { CreateDirectoryW(wide(path).as_ptr(), &attributes) } == 0 {
            return Err(io_error(
                path,
                "cannot be created",
                &std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }

    /// Creates every missing folder of `path` with a protected, inheritable DACL (top-most
    /// first); an existing folder keeps its permissions. Either way the folder is then
    /// checked with [`verify_directory`], so a folder the reader would refuse is refused
    /// before anything is written. Another process that creates a folder first is not an
    /// error: the folder it made is checked instead.
    pub fn ensure_protected_directory(path: &Path) -> Result<()> {
        ensure_protected_directory_with(path, create_directory_with_sddl)
    }

    /// [`ensure_protected_directory`] with the folder creator injected (tests make the
    /// "other process" win the race).
    pub(crate) fn ensure_protected_directory_with(
        path: &Path,
        create: impl Fn(&Path, &str) -> Result<()>,
    ) -> Result<()> {
        let mut missing = Vec::new();
        let mut current = Some(path);
        while let Some(folder) = current.filter(|f| !f.as_os_str().is_empty()) {
            if folder.symlink_metadata().is_ok() {
                break;
            }
            missing.push(folder);
            current = folder.parent();
        }
        if !missing.is_empty() {
            let sddl = protected_sddl(true)?;
            for folder in missing.into_iter().rev() {
                if let Err(error) = create(folder, &sddl) {
                    // A lost race ("already exists") is fine, but the folder the other
                    // process made is judged like any existing one.
                    if folder.symlink_metadata().is_err() {
                        return Err(error);
                    }
                    verify_directory(folder)?;
                }
            }
        }
        verify_directory(path)
    }
}

/// Helpers of the Windows tests in this module and in `net_proxy::user_hosts`.
#[cfg(all(test, windows))]
pub(crate) mod test_support {
    use std::path::Path;

    /// Creates a file symlink, which needs the symlink privilege (os error 1314 without it).
    /// `false` means "skipped": the privilege is missing and `REQUIRE_SANDBOX` is unset (a
    /// developer machine). With `REQUIRE_SANDBOX` set (CI) a missing privilege panics, so CI
    /// enforces the test.
    pub(crate) fn file_symlink(test: &str, target: &Path, link: &Path) -> bool {
        match std::os::windows::fs::symlink_file(target, link) {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(1314) => {
                assert!(
                    std::env::var_os("REQUIRE_SANDBOX").is_none(),
                    "{test}: no symlink privilege: {e}"
                );
                eprintln!("SKIP {test}: no symlink privilege; set REQUIRE_SANDBOX=1 in CI");
                false
            }
            Err(e) => panic!("{test}: cannot create the symlink: {e}"),
        }
    }

    /// A directory junction (no privilege needed), as `tests/native_workspace.rs` does.
    pub(crate) fn junction(link: &Path, target: &Path) {
        let result = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }

    /// The `icacls` listing of `path`.
    pub(crate) fn icacls(path: &Path) -> String {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).to_string()
    }

    /// A folder is protected when exactly SYSTEM, Administrators and the user have full
    /// access (`(F)` three times; folders show `(OI)(CI)(F)`) and nothing is inherited.
    pub(crate) fn assert_protected_folder(path: &Path) {
        let text = icacls(path);
        assert_eq!(text.matches("(F)").count(), 3, "{text}");
        assert!(!text.contains("(I)"), "{text}");
    }

    /// Same for a file, which shows `:(F)`.
    pub(crate) fn assert_protected_file(path: &Path) {
        let text = icacls(path);
        assert_eq!(text.matches(":(F)").count(), 3, "{text}");
        assert!(!text.contains("(I)"), "{text}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A folder that passes the folder check: private on Unix, a protected DACL on Windows
    /// (the machine temp folder can carry extra ACEs that the check rightly rejects).
    struct TrustedDir {
        _outer: tempfile::TempDir,
        path: PathBuf,
    }
    impl TrustedDir {
        fn path(&self) -> &Path {
            &self.path
        }
    }
    fn trusted_dir() -> TrustedDir {
        let outer = tempfile::tempdir().unwrap();
        let path = outer.path().join("trusted");
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .unwrap();
        }
        #[cfg(windows)]
        acl::create_directory_with_sddl(&path, &acl::protected_sddl(true).unwrap()).unwrap();
        TrustedDir {
            _outer: outer,
            path,
        }
    }

    fn leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn the_code_constants_match_the_literals_at_the_construction_sites() {
        let path = Path::new("/x");
        assert_eq!(invalid("m").code, UNTRUSTED);
        assert_eq!(too_large(path, 1).code, TOO_LARGE);
        let io = std::io::Error::other("e");
        assert_eq!(io_error(path, "w", &io).code, IO);
        assert!(io_error(path, "w", &io).message.contains("/x"));
    }

    #[test]
    fn the_open_retry_is_bounded_and_retries_only_what_can_pass() {
        let not_found = || std::io::Error::from(std::io::ErrorKind::NotFound);
        let calls = std::cell::Cell::new(0);
        let tmp = tempfile::NamedTempFile::new().unwrap();
        // Gone for a moment, then there.
        let found = open_retrying(|| {
            calls.set(calls.get() + 1);
            if calls.get() < 3 {
                Err(not_found())
            } else {
                std::fs::File::open(tmp.path())
            }
        })
        .unwrap();
        assert!(found.is_some());
        assert_eq!(calls.get(), 3);
        // Gone for good: six attempts, then "missing".
        calls.set(0);
        let gone = open_retrying(|| {
            calls.set(calls.get() + 1);
            Err(not_found())
        })
        .unwrap();
        assert!(gone.is_none());
        assert_eq!(calls.get(), 6);
        // A real error is returned at once.
        calls.set(0);
        let denied = open_retrying(|| {
            calls.set(calls.get() + 1);
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        });
        assert!(denied.is_err());
        assert_eq!(calls.get(), 1);
        // Codes 5 and 32 are transient on Windows only (on Unix they are other errors).
        for code in [5, 32] {
            calls.set(0);
            let result = open_retrying(|| {
                calls.set(calls.get() + 1);
                Err(std::io::Error::from_raw_os_error(code))
            });
            assert!(result.is_err());
            assert_eq!(calls.get(), if cfg!(windows) { 6 } else { 1 }, "{code}");
        }
    }

    fn plain_open(path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)
    }

    /// Catches: a lock open that gives up on the first `NotFound` (a purge tidied the folder or
    /// the file away between the folder check and the open), or that retries without checking
    /// the folder again.
    #[test]
    fn a_lock_open_that_finds_nothing_once_ensures_the_folder_again_and_succeeds() {
        let dir = trusted_dir();
        let lock = dir.path().join("sub").join("x.lock");
        let ensured = std::cell::Cell::new(0);
        let opened = std::cell::Cell::new(0);
        let file = open_lock_with(
            &lock,
            Instant::now() + Duration::from_secs(5),
            |folder| {
                ensured.set(ensured.get() + 1);
                ensure_trusted_directory(folder)
            },
            |path| {
                opened.set(opened.get() + 1);
                if opened.get() == 1 {
                    Err(std::io::Error::from(std::io::ErrorKind::NotFound))
                } else {
                    plain_open(path)
                }
            },
        );
        file.unwrap();
        assert_eq!((ensured.get(), opened.get()), (2, 2));
        assert!(lock.is_file());
    }

    /// At the deadline the last error is reported as an `io_error` that names the path, and
    /// an open that fails for another reason is not retried at all.
    #[test]
    fn a_lock_open_reports_the_last_error_at_the_deadline_and_does_not_retry_other_errors() {
        let dir = trusted_dir();
        let lock = dir.path().join("x.lock");
        let opened = std::cell::Cell::new(0);
        let started = Instant::now();
        let error = open_lock_with(
            &lock,
            started + Duration::from_millis(100),
            ensure_trusted_directory,
            |_| {
                opened.set(opened.get() + 1);
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            },
        )
        .unwrap_err();
        assert_eq!(error.code, IO);
        assert!(error.message.contains("x.lock"), "{}", error.message);
        assert!(opened.get() > 1, "no retry before the deadline");
        assert!(started.elapsed() < Duration::from_secs(5));

        opened.set(0);
        let error = open_lock_with(
            &lock,
            Instant::now() + Duration::from_secs(30),
            ensure_trusted_directory,
            |_| {
                opened.set(opened.get() + 1);
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            },
        )
        .unwrap_err();
        assert_eq!((error.code.as_str(), opened.get()), (IO, 1));
    }

    #[test]
    fn a_written_file_reads_back_and_a_missing_one_is_none() {
        let dir = trusted_dir();
        let path = dir.path().join("a.json");
        assert_eq!(read_trusted(&path, 1024).unwrap(), None);
        write_trusted(&path, b"one").unwrap();
        assert_eq!(read_trusted(&path, 1024).unwrap().unwrap(), b"one");
        write_trusted(&path, b"two").unwrap();
        assert_eq!(read_trusted(&path, 1024).unwrap().unwrap(), b"two");
        assert!(leftovers(dir.path()).is_empty());
    }

    #[test]
    fn a_new_folder_is_created_and_the_file_inside_is_trusted() {
        let dir = trusted_dir();
        let path = dir.path().join("nested").join("deeper").join("a.json");
        write_trusted(&path, b"x").unwrap();
        assert_eq!(read_trusted(&path, 1024).unwrap().unwrap(), b"x");
    }

    #[test]
    fn an_oversized_file_is_an_error_with_its_own_code() {
        let dir = trusted_dir();
        let path = dir.path().join("big.json");
        write_trusted(&path, &[b' '; 100]).unwrap();
        let error = read_trusted(&path, 99).unwrap_err();
        assert_eq!(error.code, TOO_LARGE);
        assert!(error.message.contains("99"), "{}", error.message);
        assert!(read_trusted(&path, 100).unwrap().is_some());
    }

    /// Review net-3 M-4: a delete that finds nothing is a success on every platform.
    #[test]
    fn removing_an_existing_or_a_missing_file_succeeds() {
        let dir = trusted_dir();
        let path = dir.path().join("a.json");
        write_trusted(&path, b"x").unwrap();
        remove_file_retrying(&path).unwrap();
        assert!(!path.exists());
        remove_file_retrying(&path).unwrap();
        // Another error is an `io_error` that names the path (a non-empty folder is not a file).
        let folder = dir.path().join("folder");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("inner"), b"x").unwrap();
        let error = remove_file_retrying(&folder).unwrap_err();
        assert_eq!(error.code, IO);
        assert!(error.message.contains("folder"), "{}", error.message);
        assert!(
            error.message.contains("cannot be deleted"),
            "{}",
            error.message
        );
    }

    #[test]
    fn the_temporary_file_is_removed_after_a_failed_write() {
        let dir = trusted_dir();
        let path = dir.path().join("a.json");
        let error = write_with(&path, |file| {
            file.write_all(b"partial")?;
            Err(std::io::Error::other("injected"))
        })
        .unwrap_err();
        assert!(error.message.contains("injected"), "{}", error.message);
        assert!(leftovers(dir.path()).is_empty());
        assert!(!path.exists());
    }

    #[test]
    fn the_temporary_file_is_removed_after_a_failed_rename() {
        let dir = trusted_dir();
        // A folder in the way: the rename over it fails after the temporary file is complete.
        let path = dir.path().join("a.json");
        std::fs::create_dir(&path).unwrap();
        let error = write_trusted(&path, b"x").unwrap_err();
        assert_eq!(error.code, IO);
        assert!(leftovers(dir.path()).is_empty());
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::os::unix::fs::{PermissionsExt, symlink};

        /// No test here changes the umask, the current folder or the environment (they are
        /// process-global and tests run in parallel): the mode is checked on the temporary
        /// file itself, inside the writer, before any content is written and before the rename.
        #[test]
        fn the_temporary_file_is_private_before_content_and_rename() {
            let dir = trusted_dir();
            let path = dir.path().join("a.json");
            let mut seen = None;
            write_with(&path, |file| {
                let metadata = file.metadata()?;
                seen = Some((metadata.permissions().mode() & 0o777, metadata.len()));
                assert!(
                    !path.exists(),
                    "the target must not exist before the rename"
                );
                file.write_all(b"x")
            })
            .unwrap();
            assert_eq!(seen, Some((0o600, 0)));
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            assert_eq!(read_trusted(&path, 16).unwrap().unwrap(), b"x");
        }

        #[test]
        fn folders_created_by_a_write_are_private() {
            let dir = trusted_dir();
            let path = dir.path().join("one").join("two").join("a.json");
            write_trusted(&path, b"x").unwrap();
            for folder in [
                path.parent().unwrap(),
                path.parent().unwrap().parent().unwrap(),
            ] {
                let mode = std::fs::metadata(folder).unwrap().permissions().mode();
                assert_eq!(mode & 0o077, 0, "{}: {mode:o}", folder.display());
            }
        }

        #[test]
        fn a_fifo_is_refused_without_blocking() {
            use std::os::unix::ffi::OsStrExt;
            let dir = trusted_dir();
            let path = dir.path().join("pipe.json");
            let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: `name` is a valid NUL-terminated path.
            assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            let (sender, receiver) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = sender.send(read_trusted(&path, 16));
            });
            let result = receiver
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("reading a FIFO must not block");
            let error = result.unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("plain file"), "{}", error.message);
        }

        #[test]
        fn the_size_limit_cannot_overflow() {
            let dir = trusted_dir();
            let path = dir.path().join("a.json");
            write_trusted(&path, b"x").unwrap();
            assert_eq!(read_trusted(&path, u64::MAX).unwrap().unwrap(), b"x");
        }

        #[test]
        fn a_symlink_is_refused_even_to_a_good_file() {
            let dir = trusted_dir();
            let path = dir.path().join("a.json");
            write_trusted(&path, b"x").unwrap();
            let link = dir.path().join("link.json");
            symlink(&path, &link).unwrap();
            let error = read_trusted(&link, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("link"), "{}", error.message);
            // A dangling link is a link too, never "missing".
            let dangling = dir.path().join("dangling.json");
            symlink(dir.path().join("nowhere"), &dangling).unwrap();
            assert_eq!(read_trusted(&dangling, 16).unwrap_err().code, UNTRUSTED);
        }

        #[test]
        fn a_group_or_other_writable_file_is_refused() {
            let dir = trusted_dir();
            let path = dir.path().join("a.json");
            write_trusted(&path, b"x").unwrap();
            for mode in [0o620, 0o602] {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
                let error = read_trusted(&path, 16).unwrap_err();
                assert_eq!(error.code, UNTRUSTED, "{mode:o}");
                assert!(error.message.contains("not trusted"), "{}", error.message);
            }
        }

        #[test]
        fn a_group_writable_folder_is_refused_for_reading_and_writing() {
            let dir = trusted_dir();
            let path = dir.path().join("a.json");
            write_trusted(&path, b"x").unwrap();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
            let error = read_trusted(&path, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("directory"), "{}", error.message);
            let error = write_trusted(&dir.path().join("b.json"), b"y").unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(leftovers(dir.path()).is_empty());
            assert!(!dir.path().join("b.json").exists());
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        #[test]
        fn a_directory_is_not_a_file() {
            let dir = trusted_dir();
            assert_eq!(read_trusted(dir.path(), 16).unwrap_err().code, UNTRUSTED);
        }
    }

    #[cfg(windows)]
    mod windows {
        use super::*;

        /// F6: the allow forms are 0x00, 0x04, 0x05, 0x09 and 0x0b. 0x0d is
        /// SYSTEM_AUDIT_CALLBACK, an audit entry that cannot widen access.
        #[test]
        fn the_allow_ace_forms_are_exactly_the_five_allow_types() {
            let allowed: Vec<u8> = (0x00u8..=0x15)
                .filter(|t| acl::is_allow_variant(*t))
                .collect();
            assert_eq!(allowed, [0x00, 0x04, 0x05, 0x09, 0x0b]);
            assert!(!acl::is_allow_variant(0x0d));
            // Beyond the table nothing is an allow entry.
            assert!(!acl::is_allow_variant(0x16) && !acl::is_allow_variant(0xff));
        }

        #[test]
        fn a_file_symlink_is_refused_as_a_link() {
            let dir = trusted_dir();
            let target = dir.path().join("target.json");
            write_trusted(&target, b"x").unwrap();
            let link = dir.path().join("link.json");
            if !test_support::file_symlink("a_file_symlink_is_refused_as_a_link", &target, &link) {
                return;
            }
            let error = read_trusted(&link, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("not a link"), "{}", error.message);
        }

        #[test]
        fn a_folder_that_grants_write_to_others_is_refused_before_writing() {
            let dir = trusted_dir();
            let user = acl::current_sid_string().unwrap();
            let shared = dir.path().join("shared");
            acl::create_directory_with_sddl(
                &shared,
                &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})(A;OICI;FW;;;WD)"),
            )
            .unwrap();
            let path = shared.join("a.json");
            let error = write_trusted(&path, b"x").unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!path.exists());
            assert!(leftovers(&shared).is_empty());
        }

        #[test]
        fn the_lock_file_can_be_opened_twice_and_a_new_folder_is_checked() {
            let dir = trusted_dir();
            let lock = dir.path().join("fresh").join("x.lock");
            acl::ensure_protected_directory(lock.parent().unwrap()).unwrap();
            // Already existing is fine too (the race of two creators ends here).
            acl::ensure_protected_directory(lock.parent().unwrap()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let first = acl::open_lock_file(&lock, deadline).unwrap();
            let second = acl::open_lock_file(&lock, deadline).unwrap();
            drop((first, second));
        }

        /// Catches: `create_dir_all`/`create_dir` instead of a protected create per
        /// component (inherited ACEs would show `(I)`), and a lock file without the
        /// protected ACL.
        #[test]
        fn new_folders_and_the_lock_file_get_a_protected_acl() {
            let dir = trusted_dir();
            let outer = dir.path().join("one");
            let inner = outer.join("two");
            let lock = inner.join("x.lock");
            open_lock_file(&lock, Instant::now() + Duration::from_secs(5)).unwrap();
            for folder in [&outer, &inner] {
                test_support::assert_protected_folder(folder);
            }
            test_support::assert_protected_file(&lock);
        }

        /// Catches: a lost-race branch that returns early or skips the check of the folder
        /// the other process made.
        #[test]
        fn a_lost_creation_race_is_judged_by_the_folder_the_winner_made() {
            let user = acl::current_sid_string().unwrap();
            let race = |sddl: String| {
                let dir = trusted_dir();
                let folder = dir.path().join("raced");
                let result = acl::ensure_protected_directory_with(&folder, |path, _| {
                    // The other process wins: its folder exists before ours is created.
                    acl::create_directory_with_sddl(path, &sddl).unwrap();
                    Err(io_error(
                        path,
                        "cannot be created",
                        &std::io::Error::from(std::io::ErrorKind::AlreadyExists),
                    ))
                });
                (dir, result)
            };
            let (_dir, result) = race(acl::protected_sddl(true).unwrap());
            result.unwrap();
            let (_dir, result) = race(format!(
                "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})(A;OICI;FW;;;WD)"
            ));
            assert_eq!(result.unwrap_err().code, UNTRUSTED);
            // A creator that fails without making anything is a real failure.
            let dir = trusted_dir();
            let error =
                acl::ensure_protected_directory_with(&dir.path().join("nope"), |path, _| {
                    Err(io_error(
                        path,
                        "cannot be created",
                        &std::io::Error::from(std::io::ErrorKind::PermissionDenied),
                    ))
                })
                .unwrap_err();
            assert_eq!(error.code, IO);
        }

        /// Catches: a folder check that is skipped for the lock file, so a folder with a
        /// write ACE for Everyone gets a lock file.
        #[test]
        fn the_lock_file_is_not_created_in_a_folder_that_grants_write_to_others() {
            let dir = trusted_dir();
            let user = acl::current_sid_string().unwrap();
            let shared = dir.path().join("shared");
            acl::create_directory_with_sddl(
                &shared,
                &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})(A;OICI;FW;;;WD)"),
            )
            .unwrap();
            let error = open_lock_file(
                &shared.join("x.lock"),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!shared.join("x.lock").exists());
        }

        /// Catches: a sharing violation (32) that is reported at once instead of retried while
        /// the path is absent or a plain file (a delete is pending, or the purge's delete handle
        /// is open).
        #[test]
        fn a_sharing_violation_on_the_lock_open_is_retried_until_it_passes() {
            let dir = trusted_dir();
            let lock = dir.path().join("x.lock");
            let calls = std::cell::Cell::new(0);
            let file = open_lock_with(
                &lock,
                Instant::now() + Duration::from_secs(5),
                ensure_trusted_directory,
                |path| {
                    calls.set(calls.get() + 1);
                    if calls.get() == 1 {
                        Err(std::io::Error::from_raw_os_error(32))
                    } else {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .create(true)
                            .truncate(false)
                            .open(path)
                    }
                },
            );
            file.unwrap();
            assert_eq!(calls.get(), 2);
            // Access denied on a plain file (a pending delete) is retried the same way.
            std::fs::write(&lock, b"").unwrap();
            calls.set(0);
            open_lock_with(
                &lock,
                Instant::now() + Duration::from_secs(5),
                ensure_trusted_directory,
                |path| {
                    calls.set(calls.get() + 1);
                    if calls.get() == 1 {
                        Err(std::io::Error::from_raw_os_error(5))
                    } else {
                        std::fs::OpenOptions::new()
                            .read(true)
                            .write(true)
                            .open(path)
                    }
                },
            )
            .unwrap();
            assert_eq!(calls.get(), 2);
        }

        /// Catches: a retry that also waits on a folder (or a link) at the lock path, so the
        /// refusal comes only at the deadline instead of at once.
        #[test]
        fn a_folder_at_the_lock_path_is_refused_at_once_even_with_a_long_deadline() {
            let dir = trusted_dir();
            let lock = dir.path().join("x.lock");
            std::fs::create_dir(&lock).unwrap();
            let started = Instant::now();
            let error = open_lock_with(
                &lock,
                started + Duration::from_secs(30),
                ensure_trusted_directory,
                |_| Err(std::io::Error::from_raw_os_error(5)),
            )
            .unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(started.elapsed() < Duration::from_secs(5));
        }

        #[test]
        fn the_written_file_has_a_protected_acl_without_other_principals() {
            let dir = trusted_dir();
            let path = dir.path().join("a.json");
            write_trusted(&path, b"x").unwrap();
            // Replacing keeps the protected descriptor of the new file.
            write_trusted(&path, b"y").unwrap();
            let output = std::process::Command::new("icacls")
                .arg(&path)
                .output()
                .unwrap();
            let text = String::from_utf8_lossy(&output.stdout).to_string();
            // Locale independent: exactly SYSTEM, Administrators and the user, nothing inherited.
            assert_eq!(text.matches(":(F)").count(), 3, "{text}");
            assert!(!text.contains("(I)"), "{text}");
        }
    }
}
