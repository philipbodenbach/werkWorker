//! One trusted-file model for small files that carry authority: the host files
//! (`native-sandbox.json`, `network-hosts.json`), the settings, connections and saved access of
//! the user (`config.json`, `connections/*`, `workspace-access/*`, `ui.json`), the profiles and
//! the exporter key. They are read and written only through this module (design D-H4, D-H6 to
//! D-H9).
//!
//! The API takes an anchor everywhere: [`read_trusted_in`], [`write_trusted_in`],
//! [`open_lock_file_in`] and [`create_new_trusted_in`] (the exclusive create that never replaces
//! a file, for the observe key). The functions without `_in` ([`read_trusted`],
//! [`write_trusted`]) use the folder of the file as the anchor, for files that are their own
//! anchor and for tests. A file in a subfolder of the real anchor must be given with the real
//! anchor ([`crate::user_dirs::config_anchor`]); see [`crate::user_dirs::anchor_for`].
//!
//! # The anchor
//!
//! Every reader, writer and lock open takes an **anchor**: the folder at which the trusted tree
//! starts, for example `<config root>/werkworker`. The file must lie strictly inside the
//! anchor, with only normal path components between them (no `..`, no root, no prefix); anything
//! else is [`UNTRUSTED`]. The anchor is rebuilt from its components (a trailing `.` is dropped,
//! so `werkworker/.` cannot hide a link at `werkworker`); an anchor whose last component is `..`
//! is [`UNTRUSTED`]. [`read_trusted`], [`write_trusted`] and [`open_lock_file`] are the
//! same functions with the anchor set to the folder of the file.
//!
//! # The folder rule
//!
//! The rule applies to every folder from the file's folder up to **and including** the anchor.
//! Parts (b) and (c) apply to the file too. **Above the anchor** links are followed and nothing
//! is checked, on every platform.
//!
//! - (a) **Not a link.** Unix: the folder is opened with
//!   `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`; `ELOOP` and `ENOTDIR` mean "a link or
//!   not a folder". Windows: no reparse point of any kind (stricter; it fails closed). The file
//!   is opened without following a final link.
//! - (b) **Owner** is this user or root (Unix), or this user, Administrators or SYSTEM
//!   (Windows).
//! - (c) **Nobody else can write.** Unix: `mode & 0o022 == 0`, read from the descriptor. macOS,
//!   in addition: no extended-ACL allow entry, inherited ones included, lets anyone but this
//!   user or root write (`trusted_file_acl_macos.rs`; every group counts as someone else).
//!   Windows: no allow entry of the DACL grants write, delete or ACL-change access to anyone
//!   but this user, Administrators and SYSTEM. On Linux the group bits of `st_mode` are the ACL
//!   mask of a POSIX ACL, so mode 0600 leaves no named entry any write right and no ACL code
//!   is needed.
//!
//! # The order of the reader (D-H7)
//!
//! 1. The file is opened by path without following a final link (Unix
//!    `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`; Windows `FILE_FLAG_OPEN_REPARSE_POINT`). **Not found
//!    is `Ok(None)`, whatever the folders are**; no folder is checked then.
//! 2. The file is checked on its handle (type, then owner, mode or DACL, macOS ACL).
//! 3. Every folder of the chain, from the file's folder up to the anchor, is opened without
//!    following a final link and checked on its handle.
//! 4. The size is checked, then the content is read, at most `max` bytes. The order is the same
//!    on every platform, so "untrusted" always wins over "too large".
//!
//! No folder handle is kept and no `openat` is used: a principal that can write a folder
//! **above the anchor** could swap the anchor between the check and the use, on every
//! platform, and the rule does not defend against it, because such a principal already controls
//! the user's home. It defends against other local accounts.
//!
//! # Writing (D-H7)
//!
//! [`write_trusted_in`] works top-down: from the anchor to the file's folder it checks each
//! folder that exists, and creates a missing one alone (private: Unix 0700, Windows a protected
//! DACL) and checks it, so nothing is ever created inside a folder that has not passed. Then it
//! creates a temporary file `<name>.<uuid>.tmp` next to the target (never replacing anything;
//! Unix mode 0600 with `O_NOFOLLOW`, Windows a protected DACL), writes and fsyncs it, and renames
//! it over the target. The temporary file is removed on every error path. The lock code of the
//! host list uses the same chain check ([`open_lock_file_in`]), so on every platform nothing is
//! created in a folder that fails it.
//!
//! On macOS every folder and file created from the anchor down (the folders of the chain, the
//! temporary file, the lock file) is created **atomically without inherited ACL entries**
//! (`mkdirx_np` / `openx_np` with an empty ACL flagged `ACL_FLAG_NO_INHERIT`,
//! `trusted_file_acl_macos.rs`), like Linux and Windows, which create atomically as well. There is
//! no window in which another account can use an entry that a parent folder passes on. Missing
//! folders **above** the anchor are created private and are not checked.
//!
//! All functions **block**: file I/O, and on Windows the writer and the reader retry a few
//! times when another process holds the file for a moment (the rename retry waits up to about
//! 0.5 s, the reader's open retry up to about 50 ms). Async callers run them with
//! `spawn_blocking`.
//!
//! # Codes (D-H9)
//!
//! Every error about a file or folder names it in its message.
//!
//! - **Readers:** [`UNTRUSTED`] when something that exists fails the rule or cannot be inspected
//!   (any OS error other than not-found while opening the file, `fstat` of it, opening or
//!   stat-ing a folder of the chain, reading owner, mode, ACL or DACL); [`TOO_LARGE`]; `io_error`
//!   only when reading the content fails after every check passed.
//! - **Writers:** `io_error` when the OS refuses a stat, a creation, a write, a flush, a rename
//!   or a removal; [`UNTRUSTED`] when something exists and fails the rule (a non-directory where
//!   a folder must be, a link, the owner, other writers, the ACL).
use crate::core::{Result, WorkerError};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
#[cfg(any(unix, windows))]
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
#[path = "trusted_file_acl_macos.rs"]
mod acl_macos;
#[cfg(unix)]
#[path = "trusted_file_fix.rs"]
mod fix;
#[cfg(unix)]
pub use fix::{
    FileToCheck, FolderFix, TightenEntry, apply_folder_fix, fix_json, fix_text, plan_folder_fix,
};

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

/// Why an owner and a mode fail the Unix rule.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ModeFault {
    /// The owner is neither this user nor root.
    ForeignOwner(u32),
    /// Group or others can write.
    GroupOrOtherWrite,
}

/// The Unix rule for one object: the owner is the current user or root, and group and others
/// cannot write. `None` when it holds. The owner is judged first.
#[cfg(unix)]
pub(crate) fn mode_fault(owner: u32, mode: u32, euid: u32) -> Option<ModeFault> {
    if owner != euid && owner != 0 {
        Some(ModeFault::ForeignOwner(owner))
    } else if mode & 0o022 != 0 {
        Some(ModeFault::GroupOrOtherWrite)
    } else {
        None
    }
}

/// An entry the Unix rule accepts: owned by this user or root and not writable by group or
/// others. The one predicate that the process-tree profile and the bubblewrap launcher check
/// share.
#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn trusted_entry(owner: u32, mode: u32, euid: u32) -> bool {
    mode_fault(owner, mode, euid).is_none()
}

/// The folder of `path`, with `.` for a bare file name.
fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// A file inside an anchor: the normalized file path and the folders of the chain.
struct Chain {
    /// The anchor, rebuilt from its components (a trailing `.` is gone), so the folder that is
    /// checked is the folder that is opened.
    anchor: PathBuf,
    /// `anchor` joined with the normal components of the file's path.
    file: PathBuf,
    /// The folders from the anchor (first) down to the folder of the file (last).
    folders: Vec<PathBuf>,
}

/// Validates that `path` lies strictly inside `anchor` with only normal components in between,
/// and returns the chain. Anything else is [`UNTRUSTED`]. The file path is rebuilt from the
/// normal components, so a `.` that the path spells cannot make the opened path differ from the
/// checked one.
fn chain(anchor: &Path, path: &Path) -> Result<Chain> {
    let outside = |why: &str| {
        invalid(format!(
            "{} {why} the trusted folder {}",
            path.display(),
            anchor.display()
        ))
    };
    // The anchor is rebuilt from its components: `<dir>/werkworker/.` would otherwise be
    // opened through the link `werkworker` (the kernel follows a link that a `.` follows).
    // A last component `..` names no fixed folder, so it is refused.
    if anchor.components().next_back() == Some(Component::ParentDir) {
        return Err(invalid(format!(
            "the trusted folder {} ends in '..', so it names no fixed folder; {} is not read",
            anchor.display(),
            path.display()
        )));
    }
    let rebuilt: PathBuf = anchor.components().collect();
    let anchor = rebuilt.as_path();
    // A bare relative name belongs to the anchor ".", whose first component is spelled out.
    let dotted;
    let path = if anchor == Path::new(".")
        && path.is_relative()
        && path.components().next() != Some(Component::CurDir)
    {
        dotted = Path::new(".").join(path);
        dotted.as_path()
    } else {
        path
    };
    let rest = path
        .strip_prefix(anchor)
        .map_err(|_| outside("does not lie inside"))?;
    let mut names = Vec::new();
    for component in rest.components() {
        match component {
            Component::Normal(name) => names.push(name),
            _ => return Err(outside("is not a plain path (no '..', no root) inside")),
        }
    }
    if names.is_empty() {
        return Err(outside("is the same as"));
    }
    let mut folders = vec![anchor.to_path_buf()];
    for name in &names[..names.len() - 1] {
        let next = folders[folders.len() - 1].join(name);
        folders.push(next);
    }
    let file = folders[folders.len() - 1].join(names[names.len() - 1]);
    Ok(Chain {
        anchor: anchor.to_path_buf(),
        file,
        folders,
    })
}

/// The one helper for "does this path exist" at the places that used to treat any failed
/// `symlink_metadata` as "no file": not found is absent, any other error is an error that says
/// the path cannot be inspected ([`UNTRUSTED`]: something may exist there that cannot be judged).
/// A link counts as present (it is not followed). A regular file in the place of a folder of the
/// path counts as absent on every platform (Unix `ENOTDIR`, Windows `ERROR_PATH_NOT_FOUND`):
/// nothing can exist below it.
pub fn exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if is_missing(&e) => Ok(false),
        Err(e) => Err(invalid(inspect_text(path, &e))),
    }
}

/// Whether an error says that nothing exists at the path: NotFound, and on Unix also `ENOTDIR`
/// (a component of the path is not a folder). Windows already maps that case to NotFound.
fn is_missing(error: &std::io::Error) -> bool {
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ENOTDIR) {
        return true;
    }
    error.kind() == std::io::ErrorKind::NotFound
}

/// The one text of an inspection failure: `cannot inspect <path>: <error>`.
pub(crate) fn inspect_text(path: &Path, error: &std::io::Error) -> String {
    format!("cannot inspect {}: {error}", path.display())
}

/// What kind of object a message is about. A file may carry content that another account
/// changed, which a folder does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    File,
    Folder,
}

#[cfg(unix)]
impl Kind {
    /// "The file" or "The directory", as the messages start.
    fn title(self) -> &'static str {
        match self {
            Kind::File => "The file",
            Kind::Folder => "The directory",
        }
    }

    /// The word a link is to be replaced with.
    fn real(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Folder => "folder",
        }
    }
}

/// The path in single quotes for a shell, with a `'` inside it written as `'\''` (design D-H14).
#[cfg(unix)]
pub(crate) fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.display().to_string().replace('\'', r"'\''"))
}

/// The sentence that a file needs where a folder does not: its content may have been changed by
/// the account that could write it.
const CONTENT_SENTENCE: &str = "Another account may have changed it. Check its content";

/// Who has to run the fix.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Who {
    You,
    Root,
}

/// The end of every message that has a fix: `base`, then for a folder `; run: <command>`, for a
/// file `. <CONTENT_SENTENCE>, then run: <command>` (with "ask root to run" when root has to).
/// The one place that builds these messages (design D-H14).
#[cfg(unix)]
pub(crate) fn with_fix(kind: Kind, base: &str, who: Who, command: &str) -> String {
    let run = match who {
        Who::You => "run",
        Who::Root => "ask root to run",
    };
    match kind {
        Kind::Folder => format!("{base}; {run}: {command}"),
        Kind::File => format!("{base}. {CONTENT_SENTENCE}, then {run}: {command}"),
    }
}

/// The one command that removes group and other write from every folder of the anchor tree. It
/// never follows links and never touches a file: a file is judged by its owner.
#[cfg(unix)]
pub(crate) fn folder_command(anchor: &Path) -> String {
    format!(
        "find {} -type d -exec chmod go-w {{}} +",
        shell_quote(anchor)
    )
}

/// The fix that removes every ACL entry of `path`.
#[cfg(target_os = "macos")]
pub(crate) fn acl_command(path: &Path) -> String {
    format!("chmod -N {}", shell_quote(path))
}

/// The message about a link at `path`.
#[cfg(unix)]
pub(crate) fn link_text(kind: Kind, path: &Path) -> String {
    format!(
        "{} is a link; links are refused. Replace the link with a real {}",
        path.display(),
        kind.real()
    )
}

/// The text of a mode fault for `path` (a file or a folder) and the fix of design D-H14: the
/// folder command for the whole anchor when group or others can write a folder, `chmod go-w`
/// for a file (after a look at its content); a foreign owner means the object is replaced.
/// `owner` is the uid that owns it, `euid` this user: an object that root owns cannot be fixed by
/// this user, so root is asked.
#[cfg(unix)]
pub(crate) fn fault_text(
    fault: ModeFault,
    kind: Kind,
    path: &Path,
    anchor: &Path,
    owner: u32,
    euid: u32,
) -> String {
    let title = kind.title();
    let shown = path.display();
    match fault {
        ModeFault::ForeignOwner(uid) => {
            let advice = match kind {
                Kind::Folder => "Replace it with a folder you own",
                Kind::File => "Delete it",
            };
            format!(
                "{title} {shown} is owned by uid {uid}; it must be owned by this user or root. \
                 {advice}"
            )
        }
        ModeFault::GroupOrOtherWrite => {
            if owner != euid {
                // Root owns it, so this user cannot change the mode: root is asked.
                let command = match kind {
                    Kind::Folder => folder_command(anchor),
                    Kind::File => format!("chmod go-w {}", shell_quote(path)),
                };
                let base = format!(
                    "{title} {shown} is writable by group or others and root owns it, so this \
                     user cannot change it"
                );
                return with_fix(kind, &base, Who::Root, &command);
            }
            let command = match kind {
                Kind::Folder => folder_command(anchor),
                Kind::File => format!("chmod go-w {}, or delete it", shell_quote(path)),
            };
            let base = format!("{title} {shown} is writable by group or others; it must not be");
            with_fix(kind, &base, Who::You, &command)
        }
    }
}

/// The macOS part of rule (c) for an open file or folder: no extended-ACL entry lets anyone but
/// this user or root write it. Everywhere else the mode bits are the whole answer (on Linux the
/// group bits of a POSIX ACL are its mask), so this passes.
#[cfg(unix)]
fn acl_check(
    handle: &std::fs::File,
    path: &Path,
    kind: Kind,
    euid: u32,
) -> std::result::Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        acl_macos::check_fd(handle.as_raw_fd(), path, kind, euid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (handle, path, kind, euid);
        Ok(())
    }
}

/// Opens a folder of the chain without following a final link (rule part a).
#[cfg(unix)]
fn open_folder(folder: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(folder)
}

/// Who asks: the reader gives [`UNTRUSTED`] when something cannot be inspected, the writer gives
/// `io_error` (design D-H9).
#[cfg(any(unix, windows))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Asker {
    Reader,
    Writer,
}

#[cfg(unix)]
fn cannot_inspect(asker: Asker, path: &Path, what: &str, error: &std::io::Error) -> WorkerError {
    match asker {
        Asker::Reader => invalid(format!("{} {what}: {error}", path.display())),
        Asker::Writer => io_error(path, what, error),
    }
}

/// [`cannot_inspect`] for a `stat` that fails, in the one format `cannot inspect <path>: <error>`.
#[cfg(any(unix, windows))]
fn inspect_error(asker: Asker, path: &Path, error: &std::io::Error) -> WorkerError {
    match asker {
        Asker::Reader => invalid(inspect_text(path, error)),
        Asker::Writer => WorkerError::new(IO, inspect_text(path, error)),
    }
}

/// The error of a folder open that failed: a link or a non-folder is untrusted, anything else
/// is an inspection failure.
#[cfg(unix)]
fn folder_open_error(asker: Asker, folder: &Path, error: &std::io::Error) -> WorkerError {
    if matches!(
        error.raw_os_error(),
        Some(code) if code == libc::ELOOP || code == libc::ENOTDIR
    ) {
        invalid(format!(
            "{} is a link or not a folder; links are refused. Replace the link with a real folder",
            folder.display()
        ))
    } else {
        cannot_inspect(asker, folder, "cannot be opened", error)
    }
}

/// Rule parts (b) and (c) for an open folder: a folder, owned by this user or root, not
/// writable by group or others, and on macOS without an ACL entry that lets anyone else write.
#[cfg(unix)]
fn verify_folder(handle: &std::fs::File, folder: &Path, anchor: &Path, asker: Asker) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    let metadata = handle
        .metadata()
        .map_err(|e| inspect_error(asker, folder, &e))?;
    if !metadata.is_dir() {
        return Err(invalid(format!("{} is not a folder", folder.display())));
    }
    if let Some(fault) = mode_fault(metadata.uid(), metadata.mode(), euid) {
        return Err(invalid(fault_text(
            fault,
            Kind::Folder,
            folder,
            anchor,
            metadata.uid(),
            euid,
        )));
    }
    acl_check(handle, folder, Kind::Folder, euid).map_err(invalid)
}

/// [`verify_folder`] for a writer that retries a folder which a purge may tidy away: `Ok(false)`
/// when the open folder is gone (macOS answers `fstat` on a removed folder with NotFound now and
/// then), so the caller looks again; `Ok(true)` when it passed the rule.
#[cfg(unix)]
fn verify_folder_or_gone(handle: &std::fs::File, folder: &Path, anchor: &Path) -> Result<bool> {
    match verify_folder(handle, folder, anchor, Asker::Writer) {
        Ok(()) => Ok(true),
        Err(e)
            if e.code == IO
                && matches!(handle.metadata(), Err(m) if m.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// Reads `path` after the trust checks, with the anchor set to its folder (see the module doc).
/// The callers of ww itself pass their anchor ([`read_trusted_in`]); this one is for files that
/// are their own anchor, and for the tests.
pub fn read_trusted(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    read_trusted_in(parent_of(path), path, max_bytes)
}

/// Reads `path`, which lies inside `anchor`, after the trust checks of the module doc.
/// `Ok(None)` only when the file does not exist (no folder is checked then); anything
/// untrusted, oversized or unreadable is an error with a reason.
#[cfg(unix)]
pub fn read_trusted_in(anchor: &Path, path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let Chain {
        anchor,
        file: path,
        folders,
    } = chain(anchor, path)?;
    let (anchor, path) = (anchor.as_path(), path.as_path());
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    // Step 1: never follow a link at the final component. The file is opened with O_NOFOLLOW
    // and checked by descriptor, so nothing can be swapped between the check and the read.
    // O_NONBLOCK keeps a FIFO from blocking the open; the type check below refuses it.
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        // A missing file stays missing, whatever its folders are; so does a path below a
        // regular file (nothing can exist there, as on Windows).
        Err(e) if is_missing(&e) => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(invalid(link_text(Kind::File, path)));
        }
        // A file that cannot be opened safely (no permission) cannot be trusted.
        Err(e) => {
            return Err(invalid(format!(
                "{} cannot be opened as a plain file: {e}",
                path.display()
            )));
        }
    };
    // Step 2: the file, on its descriptor: type, then owner, mode and ACL.
    let metadata = file
        .metadata()
        .map_err(|e| inspect_error(Asker::Reader, path, &e))?;
    if !metadata.is_file() {
        return Err(invalid(format!("{} is not a plain file", path.display())));
    }
    if let Some(fault) = mode_fault(metadata.uid(), metadata.mode(), euid) {
        return Err(invalid(fault_text(
            fault,
            Kind::File,
            path,
            anchor,
            metadata.uid(),
            euid,
        )));
    }
    acl_check(&file, path, Kind::File, euid).map_err(invalid)?;
    // Step 3: every folder, from the file's folder up to the anchor.
    for folder in folders.iter().rev() {
        let handle =
            open_folder(folder).map_err(|e| folder_open_error(Asker::Reader, folder, &e))?;
        verify_folder(&handle, folder, anchor, Asker::Reader)?;
    }
    // Then the size: "untrusted" wins over "too large" on every platform.
    if metadata.len() > max_bytes {
        return Err(too_large(path, max_bytes));
    }
    // Step 4: the content.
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
pub fn read_trusted_in(anchor: &Path, path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let Chain {
        file: path,
        folders,
        ..
    } = chain(anchor, path)?;
    let path = path.as_path();
    // Step 1: a missing file stays missing, whatever its folders are.
    match path.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        _ => {}
    }
    let opened = open_retrying(|| acl::open_for_verification(path)).map_err(|e| {
        invalid(format!(
            "{} cannot be opened as a plain file: {e}",
            path.display()
        ))
    })?;
    // The file vanished between the check above and the open, and stayed gone.
    let Some(mut file) = opened else {
        return Ok(None);
    };
    // Step 2: the file, on its handle.
    acl::verify_file_only(&file, path)?;
    let length = file
        .metadata()
        .map_err(|e| inspect_error(Asker::Reader, path, &e))?
        .len();
    // Step 3: every folder, from the file's folder up to the anchor.
    for folder in folders.iter().rev() {
        acl::verify_directory(folder)?;
    }
    // Then the size: "untrusted" wins over "too large" on every platform.
    if length > max_bytes {
        return Err(too_large(path, max_bytes));
    }
    // Step 4: the content.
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
pub fn read_trusted_in(anchor: &Path, path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    let Chain { file: path, .. } = chain(anchor, path)?;
    let path = path.as_path();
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

/// Writes `bytes` to `path`, with the anchor set to its folder: a new private temporary file in
/// the same folder, fsync, then rename over the target. The temporary file is removed when
/// anything fails. Like [`read_trusted`], this is the form for files that are their own anchor.
pub fn write_trusted(path: &Path, bytes: &[u8]) -> Result<()> {
    write_trusted_in(parent_of(path), path, bytes)
}

/// [`write_trusted`] for a file inside `anchor`: every missing folder from the anchor down is
/// created private, every folder of the chain is checked with the rule, then the file is
/// written (see the module doc).
pub fn write_trusted_in(anchor: &Path, path: &Path, bytes: &[u8]) -> Result<()> {
    write_with_in(anchor, path, |file| file.write_all(bytes))
}

/// What [`create_new_trusted_in`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Created {
    /// The file did not exist; it was created private and holds the bytes.
    New,
    /// Something is at the path already (a file, a folder or a link, which is not followed):
    /// nothing was changed.
    Exists,
}

/// Creates a new file that must never be replaced silently (the observe key, design D-H4 and
/// F-10): the folder chain is created and checked exactly as [`write_trusted_in`] does it, then
/// the **final** path is created exclusively with [`create_new_private_file`], written and
/// fsynced. Something at the path is [`Created::Exists`], including a link, which `O_EXCL` does
/// not follow. A file that was created and then fails to be written is removed again. A file
/// broken by a crash in between fails the caller's length check loudly; it is replaced with
/// [`write_trusted_in`].
pub fn create_new_trusted_in(anchor: &Path, path: &Path, bytes: &[u8]) -> Result<Created> {
    create_new_with(anchor, path, |file| file.write_all(bytes))
}

/// Shared by [`create_new_trusted_in`] and the tests (which inject a failing writer).
fn create_new_with(
    anchor: &Path,
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<Created> {
    let Chain {
        anchor,
        file: path,
        folders,
    } = chain(anchor, path)?;
    let path = path.as_path();
    ensure_chain(&anchor, &folders)?;
    let mut file = match create_new_private_file(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(Created::Exists),
        Err(e) => return Err(io_error(path, "cannot be created", &e)),
    };
    let written = (|| {
        write(&mut file).map_err(|e| io_error(path, "cannot be written", &e))?;
        file.sync_all()
            .map_err(|e| io_error(path, "cannot be flushed", &e))
    })();
    drop(file);
    if let Err(error) = written {
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    // Best effort: persist the new directory entry itself.
    #[cfg(unix)]
    if let Some(parent) = folders.last()
        && let Ok(directory) = std::fs::File::open(parent)
    {
        let _ = directory.sync_all();
    }
    Ok(Created::New)
}

/// Creates a new file at `path`, never replacing anything and never following a link, readable
/// and writable by this user only, on every platform:
///
/// - Unix: `O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` with mode 0600;
/// - macOS: the atomic creation without inherited ACL entries that the writer uses for its
///   temporary file (`openx_np`, `trusted_file_acl_macos.rs`); the descriptor is checked and a
///   file that fails is removed;
/// - Windows: `CREATE_NEW` with the protected DACL; a folder or junction at the path, which
///   `CREATE_NEW` reports as "access denied", is mapped to "exists".
///
/// An existing path is `ErrorKind::AlreadyExists`.
pub(crate) fn create_new_private_file(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(target_os = "macos")]
    {
        acl_macos::create_private_file(path, libc::O_WRONLY)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    }
    #[cfg(windows)]
    {
        acl::create_protected_file_io(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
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

/// Creates one folder with mode 0700. On macOS the folder is created atomically without the
/// entries that its parent would pass on (`mkdirx_np`, see `trusted_file_acl_macos.rs`); a folder
/// that has to be trusted must never exist, even for a moment, with an entry that another account
/// can use. With `above`, the missing folders above it are created first (private, no checks:
/// the rule starts at the anchor).
///
/// Returns the new folder as opened by [`open_folder`] (`O_NOFOLLOW|O_DIRECTORY`). The caller
/// judges the folder on this handle: a second stat and open would only widen the window in which
/// a purge can tidy the new, empty folder away, and they add no safety. When the open fails with
/// anything but NotFound, the new folder is removed again (best effort).
#[cfg(unix)]
fn create_private_folder(folder: &Path, above: bool) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::DirBuilderExt;
    if above && let Some(parent) = folder.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(parent)?;
    }
    #[cfg(target_os = "macos")]
    {
        acl_macos::create_private_folder(folder)
    }
    #[cfg(not(target_os = "macos"))]
    {
        std::fs::DirBuilder::new().mode(0o700).create(folder)?;
        open_folder(folder).inspect_err(|e| {
            if e.kind() != std::io::ErrorKind::NotFound {
                let _ = std::fs::remove_dir(folder);
            }
        })
    }
}

/// The folder rule of the writers and the lock code: every missing folder from the anchor down
/// to the file's folder is created private (the anchor with every missing folder above it), then
/// every folder of the chain is checked with the rule of the reader. Nothing is created inside a
/// folder that fails it.
///
/// - `io_error`, path named: a stat or a creation fails at the OS level;
/// - [`UNTRUSTED`]: a non-directory or a link sits at a path of the chain, or a folder fails the
///   rule (Unix: owner is this user or root, group and others cannot write, on macOS no ACL
///   entry lets anyone else write. Windows: owner is this user, Administrators or SYSTEM, no
///   reparse point and no write access for anyone else).
#[cfg(unix)]
fn ensure_chain(anchor: &Path, folders: &[PathBuf]) -> Result<()> {
    // A folder that a purge tidies away (`tidy_empty_dirs`) can vanish between the stat and
    // the creation, or right after it: such a step is simply tried again, a bounded number of
    // times (the whole chain again when a parent vanished). Anything else is a real failure.
    const ATTEMPTS: u32 = 100;
    let mut attempts = 0;
    let mut index = 0;
    while index < folders.len() {
        let folder = &folders[index];
        attempts += 1;
        let last_try = attempts >= ATTEMPTS;
        match std::fs::symlink_metadata(folder) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(invalid(link_text(Kind::Folder, folder)));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(invalid(format!("{} is not a folder", folder.display())));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !last_try => {
                // A new folder is private, so the file passes the trust check on the next
                // read even under a group-writable umask. The anchor also creates the folders
                // above it; the folders below it have an existing parent. A lost creation race
                // is fine here: the next pass judges the folder that the other process made.
                //
                // The folder that this call made is judged on the handle of its creation, with
                // no second look. A second stat and open add no safety (the handle was opened
                // with O_NOFOLLOW|O_DIRECTORY and gets the same rule) and only widen the window
                // in which a purge tidies the new, empty folder away.
                match create_private_folder(folder, index == 0) {
                    Ok(handle) => {
                        if verify_folder_or_gone(&handle, folder, anchor)? {
                            index += 1;
                        } else {
                            index = 0;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    // The parent vanished, or the new folder was tidied away: look at the whole
                    // chain again.
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => index = 0,
                    // Something replaced the new folder: a link is untrusted, not an I/O error.
                    Err(e)
                        if matches!(
                            e.raw_os_error(),
                            Some(code) if code == libc::ELOOP || code == libc::ENOTDIR
                        ) =>
                    {
                        return Err(folder_open_error(Asker::Writer, folder, &e));
                    }
                    Err(e) => return Err(io_error(folder, "cannot be created", &e)),
                }
                continue;
            }
            Err(e) => return Err(inspect_error(Asker::Writer, folder, &e)),
        }
        // Looks at the folder itself: opened without following a link, checked on its handle.
        match open_folder(folder) {
            Ok(handle) => {
                // Tidied away after the open: look again as well.
                if !verify_folder_or_gone(&handle, folder, anchor)? {
                    continue;
                }
            }
            // Tidied away between the stat and the open: look again.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !last_try => continue,
            Err(e) => return Err(folder_open_error(Asker::Writer, folder, &e)),
        }
        index += 1;
    }
    Ok(())
}

/// See the Unix variant, top-down as well: the anchor is ensured first (a missing anchor is
/// created protected together with the folders above it, which are not checked), then each folder
/// below it is checked when it exists, or created alone (protected) and checked when it is
/// missing. Nothing is ever created inside a folder that has not passed.
#[cfg(windows)]
fn ensure_chain(_anchor: &Path, folders: &[PathBuf]) -> Result<()> {
    let Some((first, below)) = folders.split_first() else {
        return Ok(());
    };
    acl::ensure_protected_directory(first)?;
    for folder in below {
        acl::ensure_one_protected_directory(folder)?;
    }
    Ok(())
}

/// Opens the lock file of a list (`network-hosts.lock`), with the anchor set to its folder.
#[cfg(any(unix, windows))]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn open_lock_file(path: &Path, deadline: Instant) -> Result<std::fs::File> {
    open_lock_file_in(parent_of(path), path, deadline)
}

/// Opens the lock file at `path` inside `anchor`, creating it private when missing (mode 0600,
/// or a protected ACL on Windows). The chain rule ([`ensure_chain`]) is applied first, so
/// nothing is created in a folder that fails it. The file is opened without following a link and
/// without truncation, and it must be an ordinary file:
///
/// - a link, a reparse point, a folder or any other file type at the path: [`UNTRUSTED`];
/// - any other failure of the open: `io_error`, path named.
///
/// A purge can delete the lock file or the then empty folder between the folder check and the
/// open (and on Windows a delete can be pending or its handle open): such an open is retried,
/// with the chain ensured again, until `deadline` (the caller's lock deadline); at the
/// deadline the last error is reported. A link or non-file at the path is refused at once.
/// The retried errors are `NotFound` and, while the path is absent or a plain file, Windows
/// errors 5 and 32 and macOS `EINVAL` (see `lock_open_is_transient`).
#[cfg(unix)]
pub(crate) fn open_lock_file_in(
    anchor: &Path,
    path: &Path,
    deadline: Instant,
) -> Result<std::fs::File> {
    let Chain {
        anchor,
        file,
        folders,
    } = chain(anchor, path)?;
    open_lock_with(
        &file,
        deadline,
        || ensure_chain(&anchor, &folders),
        open_lock_path,
    )
}

/// The platform open of a lock file: created private when missing, never through a link, never
/// truncated. On macOS a new file is created atomically without inherited ACL entries, and an
/// existing one of this user loses the entries it carries (`trusted_file_acl_macos.rs`).
#[cfg(unix)]
fn open_lock_path(path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(target_os = "macos")]
    {
        acl_macos::open_lock_file(path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
    }
}

#[cfg(windows)]
pub(crate) fn open_lock_file_in(
    anchor: &Path,
    path: &Path,
    deadline: Instant,
) -> Result<std::fs::File> {
    let Chain {
        anchor,
        file,
        folders,
    } = chain(anchor, path)?;
    acl::open_lock_file(&file, deadline, || ensure_chain(&anchor, &folders))
}

/// The pause between two tries of a lock open that is retried.
#[cfg(any(unix, windows))]
const LOCK_OPEN_PAUSE: Duration = Duration::from_millis(5);

/// The loop of [`open_lock_file_in`], with the chain check and the platform open injected so
/// tests can fail an open on purpose. Each try ensures the chain first, so a folder that a
/// purge tidied away is created again.
#[cfg(any(unix, windows))]
fn open_lock_with(
    path: &Path,
    deadline: Instant,
    mut ensure: impl FnMut() -> Result<()>,
    mut open: impl FnMut(&Path) -> std::io::Result<std::fs::File>,
) -> Result<std::fs::File> {
    loop {
        ensure()?;
        match open(path) {
            Ok(file) => {
                let metadata = file
                    .metadata()
                    .map_err(|e| inspect_error(Asker::Writer, path, &e))?;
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

/// [`write_with_in`] with the anchor set to the folder of `path` (the tests use it).
#[cfg(test)]
fn write_with(
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    write_with_in(parent_of(path), path, write)
}

/// Shared by [`write_trusted_in`] and the tests (which inject a failing writer).
#[cfg(not(windows))]
fn write_with_in(
    anchor: &Path,
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    let Chain {
        anchor,
        file: path,
        folders,
    } = chain(anchor, path)?;
    let path = path.as_path();
    // Creates the folders private when they are missing and refuses a chain that the read
    // check would refuse, before anything is written.
    ensure_chain(&anchor, &folders)?;
    let temp = temp_path(path)?;
    // The one creation of a private file (mode 0600, `O_EXCL | O_NOFOLLOW | O_CLOEXEC`; on macOS
    // the atomic creation without inherited ACL entries, which a new file would otherwise get
    // from the `file_inherit` entries of its folder, since the folder check skips them).
    let mut file =
        create_new_private_file(&temp).map_err(|e| io_error(&temp, "cannot be created", &e))?;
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
            if let Some(parent) = folders.last()
                && let Ok(directory) = std::fs::File::open(parent)
            {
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
fn write_with_in(
    anchor: &Path,
    path: &Path,
    write: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
) -> Result<()> {
    let Chain {
        anchor,
        file: path,
        folders,
    } = chain(anchor, path)?;
    let path = path.as_path();
    // Creates the folders protected when they are missing and, like the reader, refuses a chain
    // with a link or a folder that grants write access to others, before anything is written.
    ensure_chain(&anchor, &folders)?;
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

/// Rename over `to`. `std::fs::rename` replaces an existing file on Windows (it uses
/// `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`), so there is no remove-then-rename anywhere
/// and the target is never absent in between. A
/// reader or a virus scanner can hold the target for a moment: access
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
        // SAFETY: `sid` is a valid SID owned by the caller; on success the call stores a
        // NUL-terminated UTF-16 string (allocated with LocalAlloc) in `text`.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(invalid("Cannot read a security identifier"));
        }
        let mut len = 0;
        // SAFETY: `text` points to a NUL-terminated string, so every index up to and including
        // the terminator is readable.
        while unsafe { *text.add(len) } != 0 {
            len += 1;
        }
        // SAFETY: `text` points to `len` initialized UTF-16 units that are not changed meanwhile.
        let value = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
        // SAFETY: `text` came from ConvertSidToStringSidW (LocalAlloc) and is freed exactly once;
        // `value` is a copy.
        unsafe {
            LocalFree(text.cast());
        }
        Ok(value)
    }

    /// SID of the current process user.
    pub fn current_sid_string() -> Result<String> {
        let mut token = null_mut();
        // SAFETY: the pseudo handle of the current process is always valid; `token` receives a
        // handle that is closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(invalid("Cannot open the current user token"));
        }
        let mut size = 0u32;
        // SAFETY: `token` is open; a null buffer of length 0 only asks for the needed size.
        unsafe {
            GetTokenInformation(token, TokenUser, null_mut(), 0, &mut size);
        }
        let mut buffer = vec![0u8; size.max(1) as usize];
        // SAFETY: `token` is open and `buffer` holds at least `size` writable bytes.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size,
                &mut size,
            )
        };
        // SAFETY: `token` was opened above and is closed exactly once.
        unsafe {
            CloseHandle(token);
        }
        if ok == 0 {
            return Err(invalid("Cannot read the current user SID"));
        }
        // SAFETY: the call succeeded, so `buffer` starts with a TOKEN_USER whose SID pointer
        // points into `buffer`, which outlives `user`. The allocation of the `Vec` is aligned for
        // a pointer-sized structure by the allocator's minimum alignment.
        let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
        sid_to_string(user.User.Sid)
    }

    struct Descriptor(PSECURITY_DESCRIPTOR);
    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: the descriptor was allocated by the system with LocalAlloc (or is null,
            // which LocalFree accepts) and is freed only here.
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

    /// Whether a SID may own a trusted object, and may hold write access to it: the current
    /// user, Administrators or SYSTEM (design D-H6 b). Pure, so the decision is tested with
    /// injected SID strings.
    pub(super) fn principal_allowed(sid: &str, user: &str) -> bool {
        sid == user || sid == ADMIN || sid == SYSTEM
    }

    /// Check owner (optional) and every allow ACE of an open handle. Files and folders both
    /// require the owner.
    fn check_handle(
        handle: HANDLE,
        user: &str,
        what: &str,
        kind: Kind,
        require_owner: bool,
    ) -> Result<()> {
        let (mut owner, mut dacl, mut sd) = (null_mut(), null_mut(), null_mut());
        // SAFETY: `handle` is an open file handle that the caller keeps alive; the out pointers
        // are locals. On success `owner` and `dacl` point into the descriptor `sd`, which
        // `Descriptor` frees after the last use below.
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
        let trusted = |sid: &str| principal_allowed(sid, user);
        if require_owner && !trusted(&sid_to_string(owner)?) {
            let advice = match kind {
                Kind::Folder => "Replace it with a folder you own",
                Kind::File => "Delete it",
            };
            return Err(invalid(format!(
                "{what} is owned by an untrusted account; only you, Administrators or SYSTEM may \
                 own it. {advice}"
            )));
        }
        if dacl.is_null() {
            return Err(invalid(format!(
                "{what} has no access list (everyone can write)"
            )));
        }
        // SAFETY: `dacl` is non-null (checked above) and points into the live descriptor `_sd`.
        for index in 0..unsafe { (*dacl).AceCount } as u32 {
            let mut ace = null_mut();
            // SAFETY: `index` is below the ACE count of the live `dacl`.
            if unsafe { GetAce(dacl, index, &mut ace) } == 0 {
                return Err(invalid(format!("Cannot read the access list of {what}")));
            }
            // SAFETY: GetAce gave a pointer to an ACE inside `dacl`, which starts with a header.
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
            // SAFETY: the ACE type is the plain ALLOWED type (checked above), so the entry is an
            // ACCESS_ALLOWED_ACE inside the live `dacl`.
            let allow = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
            let principal = sid_to_string(std::ptr::addr_of!(allow.SidStart).cast_mut().cast())?;
            if allow.Mask & WRITE_MASK != 0 && !trusted(&principal) && principal != CREATOR_OWNER {
                // The principal is named; a file also carries the content sentence (D-H14).
                let content = match kind {
                    Kind::Folder => String::new(),
                    Kind::File => {
                        format!(". {CONTENT_SENTENCE}, then remove that access or delete it")
                    }
                };
                return Err(invalid(format!(
                    "{what} grants write access to {principal}; only you, Administrators and \
                     SYSTEM may write it{content}"
                )));
            }
        }
        Ok(())
    }

    /// Verify an opened file and its directory against the trust rules.
    pub fn verify_trusted_file(file: &File, path: &Path) -> Result<()> {
        verify_file_only(file, path)?;
        verify_directory(parent_of(path))
    }

    /// The file part of [`verify_trusted_file`]: an ordinary file (no reparse point) owned by
    /// the current user, Administrators or SYSTEM, that grants write access to no one else. The
    /// reader checks the folders of its chain separately.
    pub fn verify_file_only(file: &File, path: &Path) -> Result<()> {
        let user = current_sid_string()?;
        let metadata = file
            .metadata()
            .map_err(|e| inspect_error(Asker::Reader, path, &e))?;
        if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid(format!(
                "{} must be an ordinary file, not a link. Replace the link with a real file",
                path.display()
            )));
        }
        check_handle(
            file.as_raw_handle(),
            &user,
            &path.display().to_string(),
            Kind::File,
            true,
        )
    }

    /// The folder rule of the reader (see [`verify_directory_as`]).
    pub fn verify_directory(parent: &Path) -> Result<()> {
        verify_directory_as(parent, Asker::Reader)
    }

    /// The folder rule, on its own so the writer can apply it before it writes: an ordinary
    /// directory (no reparse point), owned by the current user, Administrators or SYSTEM, that
    /// grants write access to no one but them. A folder that cannot be inspected is untrusted
    /// for the reader and an `io_error` for the writer (design D-H9).
    pub fn verify_directory_as(parent: &Path, asker: Asker) -> Result<()> {
        let user = current_sid_string()?;
        let directory = OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(parent)
            .map_err(|e| match asker {
                Asker::Reader => invalid(format!(
                    "Cannot open the directory {}: {e}",
                    parent.display()
                )),
                Asker::Writer => io_error(parent, "cannot be opened", &e),
            })?;
        let metadata = directory
            .metadata()
            .map_err(|e| inspect_error(asker, parent, &e))?;
        if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid(format!(
                "The directory {} must be an ordinary directory, not a link. Replace the link \
                 with a real folder",
                parent.display()
            )));
        }
        check_handle(
            directory.as_raw_handle(),
            &user,
            &format!("The directory {}", parent.display()),
            Kind::Folder,
            true,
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
    pub fn open_lock_file(
        path: &Path,
        deadline: std::time::Instant,
        ensure: impl FnMut() -> Result<()>,
    ) -> Result<File> {
        let (attributes, _descriptor) = security_attributes(&protected_sddl(false)?)?;
        open_lock_with(path, deadline, ensure, |path| {
            // SAFETY: the path is NUL-terminated and lives across the call; `attributes` points
            // to a descriptor kept alive by `_descriptor`.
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
            // SAFETY: `handle` is a valid, owned file handle that nothing else closes.
            Ok(unsafe { File::from_raw_handle(handle) })
        })
    }

    fn security_attributes(sddl: &str) -> Result<(SECURITY_ATTRIBUTES, Descriptor)> {
        let wide_sddl: Vec<u16> = sddl.encode_utf16().chain([0]).collect();
        let mut descriptor = null_mut();
        // SAFETY: `wide_sddl` is NUL-terminated and lives across the call; on success
        // `descriptor` receives a LocalAlloc block that `Descriptor` frees.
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

    /// [`create_protected_file`] with the raw OS error, so a caller can tell "exists"
    /// (`ErrorKind::AlreadyExists`) from a failure ([`create_new_private_file`]). The file is
    /// not shared for reading while it is held.
    ///
    /// `CREATE_NEW` reports a folder or a directory junction at the path as "access denied", not
    /// as "file exists". When that error comes and `symlink_metadata` (which does not follow a
    /// link) finds something at the path, the result is `ErrorKind::AlreadyExists` with the OS
    /// error as its source. Any other failure, also a failed `symlink_metadata`, stays as it is.
    pub fn create_protected_file_io(path: &Path) -> std::io::Result<File> {
        let sddl = protected_sddl(false).map_err(|e| std::io::Error::other(e.message))?;
        let (attributes, _descriptor) =
            security_attributes(&sddl).map_err(|e| std::io::Error::other(e.message))?;
        create_new_handle(path, &attributes, false).map_err(|error| {
            if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32)
                && std::fs::symlink_metadata(path).is_ok()
            {
                std::io::Error::new(std::io::ErrorKind::AlreadyExists, error)
            } else {
                error
            }
        })
    }

    pub fn create_file_with_sddl(path: &Path, sddl: &str, share_read: bool) -> Result<File> {
        let (attributes, _descriptor) = security_attributes(sddl)?;
        create_new_handle(path, &attributes, share_read)
            .map_err(|e| io_error(path, "cannot be created", &e))
    }

    /// `CREATE_NEW` with the given security attributes; the raw OS error on failure.
    fn create_new_handle(
        path: &Path,
        attributes: &SECURITY_ATTRIBUTES,
        share_read: bool,
    ) -> std::io::Result<File> {
        // SAFETY: the wide path is NUL-terminated and lives to the end of the statement;
        // `attributes` is a valid reference whose descriptor the caller keeps alive. Defense in
        // depth: `FILE_FLAG_OPEN_REPARSE_POINT` opens a link as itself, so a link is never
        // followed (`CREATE_NEW` fails on anything that exists anyway).
        let handle = unsafe {
            CreateFileW(
                wide(path).as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                if share_read { FILE_SHARE_READ } else { 0 },
                attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `handle` is a valid, owned file handle that nothing else closes.
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    /// Creates one folder with `sddl`. A failed OS call is `io_error` with the path (as on
    /// Unix); a bad SDDL string keeps its own code.
    pub fn create_directory_with_sddl(path: &Path, sddl: &str) -> Result<()> {
        let (attributes, _descriptor) = security_attributes(sddl)?;
        // SAFETY: the wide path is NUL-terminated and lives across the call; `attributes` points
        // to a descriptor kept alive by `_descriptor`.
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

    /// One folder of the chain below the anchor: a folder that exists is checked, a missing one
    /// is created alone with the protected DACL and then checked ([`verify_directory_as`]). The
    /// parent has passed already, so nothing is created inside a folder that fails the rule. A
    /// lost creation race is fine: the folder the other process made is checked.
    pub fn ensure_one_protected_directory(folder: &Path) -> Result<()> {
        match folder.symlink_metadata() {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let sddl = protected_sddl(true)?;
                if let Err(error) = create_directory_with_sddl(folder, &sddl)
                    && folder.symlink_metadata().is_err()
                {
                    return Err(error);
                }
            }
            Err(e) => return Err(inspect_error(Asker::Writer, folder, &e)),
        }
        verify_directory_as(folder, Asker::Writer)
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
                    // A lost race ("already exists") is fine. A folder above the anchor only
                    // has to exist (nothing above the anchor is checked, on any platform);
                    // the anchor is judged by the final check below.
                    if folder.symlink_metadata().is_err() {
                        return Err(error);
                    }
                }
            }
        }
        verify_directory_as(path, Asker::Writer)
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

    /// Makes `sid` (a SID string) the owner of `path`. Giving an object to another principal
    /// needs `SeRestorePrivilege`: `Ok(false)` means the privilege cannot be enabled in this
    /// token (nothing was changed), so the caller skips; `Err` is any other failure.
    pub(crate) fn set_owner(path: &Path, sid: &str) -> std::result::Result<bool, String> {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::{
            Foundation::*,
            Security::{Authorization::*, *},
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        let wide = |text: &std::ffi::OsStr| -> Vec<u16> { text.encode_wide().chain([0]).collect() };
        // SAFETY: plain Win32 calls with buffers that live across them; the token and the SID
        // are released below, and the token's privilege state is put back before the token is
        // closed (the test process keeps running other tests).
        unsafe {
            let mut token = null_mut();
            if OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                &mut token,
            ) == 0
            {
                return Ok(false);
            }
            let mut wanted: TOKEN_PRIVILEGES = std::mem::zeroed();
            wanted.PrivilegeCount = 1;
            wanted.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            let name = wide(std::ffi::OsStr::new("SeRestorePrivilege"));
            if LookupPrivilegeValueW(null(), name.as_ptr(), &mut wanted.Privileges[0].Luid) == 0 {
                CloseHandle(token);
                return Ok(false);
            }
            // The previous state of the privilege comes back in `previous` (empty when it was
            // enabled already), so it can be restored whatever happens below.
            let mut previous: TOKEN_PRIVILEGES = std::mem::zeroed();
            let mut previous_len = 0u32;
            // AdjustTokenPrivileges reports success even when the privilege is not held; only
            // the last error tells.
            SetLastError(0);
            let adjusted = AdjustTokenPrivileges(
                token,
                0,
                &wanted,
                size_of::<TOKEN_PRIVILEGES>() as u32,
                &mut previous,
                &mut previous_len,
            ) != 0;
            if !(adjusted && GetLastError() == 0) {
                CloseHandle(token);
                return Ok(false);
            }
            let result = (|| {
                let mut owner: PSID = null_mut();
                let sid_wide = wide(std::ffi::OsStr::new(sid));
                if ConvertStringSidToSidW(sid_wide.as_ptr(), &mut owner) == 0 {
                    return Err(format!("{sid} is not a SID"));
                }
                let path_wide = wide(path.as_os_str());
                let status = SetNamedSecurityInfoW(
                    path_wide.as_ptr(),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION,
                    owner,
                    null_mut(),
                    null(),
                    null(),
                );
                LocalFree(owner.cast());
                if status != 0 {
                    return Err(format!(
                        "SetNamedSecurityInfoW failed: Windows error {status}"
                    ));
                }
                Ok(true)
            })();
            // Restore the privilege state even when the owner change failed.
            if previous.PrivilegeCount > 0 {
                AdjustTokenPrivileges(token, 0, &previous, 0, null_mut(), null_mut());
            }
            CloseHandle(token);
            result
        }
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

    /// Every entry name of `dir`, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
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

    /// The chain is pure: no file system is touched (all platforms).
    #[test]
    fn the_chain_runs_from_the_anchor_to_the_folder_of_the_file() {
        let anchor = Path::new(if cfg!(windows) {
            r"C:\cfg\werkworker"
        } else {
            "/cfg/werkworker"
        });
        let nested = anchor.join("connections").join("a.json");
        let found = chain(anchor, &nested).unwrap();
        assert_eq!(found.file, nested);
        assert_eq!(
            found.folders,
            [anchor.to_path_buf(), anchor.join("connections")]
        );
        // A file directly in the anchor: the chain is that one folder.
        let direct = chain(anchor, &anchor.join("a.json")).unwrap();
        assert_eq!(direct.folders, [anchor.to_path_buf()]);
        // A `.` in the middle is normalized away; the file path is rebuilt from the components.
        let dotted = chain(anchor, &anchor.join(".").join("a.json")).unwrap();
        assert_eq!(dotted.file, anchor.join("a.json"));
        // A bare name lies in the anchor ".".
        let bare = chain(Path::new("."), Path::new("a.json")).unwrap();
        assert_eq!(bare.folders, [PathBuf::from(".")]);
        for bad in [
            anchor.to_path_buf(),
            anchor.join("..").join("x"),
            anchor.join("a").join("..").join("b"),
            anchor.parent().unwrap().join("x"),
            anchor.parent().unwrap().join("werkworker2").join("x"),
        ] {
            let error = chain(anchor, &bad).err().unwrap_or_else(|| {
                panic!("{} must be refused", bad.display());
            });
            assert_eq!(error.code, UNTRUSTED, "{}", bad.display());
            assert!(
                error.message.contains(&anchor.display().to_string()),
                "{}",
                error.message
            );
        }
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

    /// The chain check of a lock file at `file` inside `anchor`, as `open_lock_with` takes it.
    fn ensure_for(anchor: &Path, file: &Path) -> impl FnMut() -> Result<()> {
        let anchor = anchor.to_path_buf();
        let folders = chain(&anchor, file).unwrap().folders;
        move || ensure_chain(&anchor, &folders)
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
        let mut ensure = ensure_for(dir.path(), &lock);
        let file = open_lock_with(
            &lock,
            Instant::now() + Duration::from_secs(5),
            || {
                ensured.set(ensured.get() + 1);
                ensure()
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
            ensure_for(dir.path(), &lock),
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
            ensure_for(dir.path(), &lock),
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

    /// D-H4, F-10: the exclusive create makes the file once and never replaces it.
    #[test]
    fn create_new_makes_the_file_once_and_never_replaces_it() {
        let dir = trusted_dir();
        let path = dir.path().join("sub").join("key");
        assert_eq!(
            create_new_trusted_in(dir.path(), &path, b"first").unwrap(),
            Created::New
        );
        assert_eq!(
            read_trusted_in(dir.path(), &path, 99).unwrap().unwrap(),
            b"first"
        );
        assert_eq!(
            create_new_trusted_in(dir.path(), &path, b"second").unwrap(),
            Created::Exists
        );
        assert_eq!(
            read_trusted_in(dir.path(), &path, 99).unwrap().unwrap(),
            b"first"
        );
        // The trusted writer replaces it (the `--force` path), atomically.
        write_trusted_in(dir.path(), &path, b"third").unwrap();
        assert_eq!(
            read_trusted_in(dir.path(), &path, 99).unwrap().unwrap(),
            b"third"
        );
        assert_eq!(names(&dir.path().join("sub")), ["key"]);
    }

    /// A file that was created and then fails to be written is removed again.
    #[test]
    fn create_new_removes_a_file_that_it_could_not_write() {
        let dir = trusted_dir();
        let path = dir.path().join("key");
        let error = create_new_with(dir.path(), &path, |file| {
            file.write_all(b"partial")?;
            Err(std::io::Error::other("injected"))
        })
        .unwrap_err();
        assert_eq!(error.code, IO);
        assert!(error.message.contains("injected"), "{}", error.message);
        assert!(names(dir.path()).is_empty());
        assert_eq!(read_trusted_in(dir.path(), &path, 99).unwrap(), None);
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::os::unix::fs::{PermissionsExt, symlink};

        /// F-10: a link at the path (to a file, to nothing, or to a folder) is "exists": `O_EXCL`
        /// does not follow it, and its target is untouched or never created.
        #[test]
        fn create_new_treats_a_link_at_the_path_as_existing_and_leaves_the_target_alone() {
            let dir = trusted_dir();
            let target = dir.path().join("target");
            std::fs::write(&target, b"keep").unwrap();
            let link = dir.path().join("key");
            symlink(&target, &link).unwrap();
            assert_eq!(
                create_new_trusted_in(dir.path(), &link, b"new").unwrap(),
                Created::Exists
            );
            assert_eq!(std::fs::read(&target).unwrap(), b"keep");
            assert!(
                std::fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink()
            );
            // A dangling link: the file it names is not created.
            let dangling = dir.path().join("dangling-key");
            let nowhere = dir.path().join("nowhere");
            symlink(&nowhere, &dangling).unwrap();
            assert_eq!(
                create_new_trusted_in(dir.path(), &dangling, b"new").unwrap(),
                Created::Exists
            );
            assert!(!nowhere.exists());
            // A link to a folder: nothing is created inside the folder.
            let folder = dir.path().join("folder");
            std::fs::create_dir(&folder).unwrap();
            let folder_link = dir.path().join("folder-key");
            symlink(&folder, &folder_link).unwrap();
            assert_eq!(
                create_new_trusted_in(dir.path(), &folder_link, b"new").unwrap(),
                Created::Exists
            );
            assert!(names(&folder).is_empty(), "nothing was created inside it");
        }

        #[test]
        fn create_new_makes_a_file_of_mode_0600_in_a_private_folder() {
            let dir = trusted_dir();
            let path = dir.path().join("fresh").join("key");
            create_new_trusted_in(dir.path(), &path, b"k").unwrap();
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().unwrap()), 0o700);
        }

        /// A failing folder is reported and never written into (nothing is created in it).
        #[test]
        fn create_new_refuses_a_folder_that_others_can_write_and_creates_nothing() {
            let dir = trusted_dir();
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o775)).unwrap();
            let path = dir.path().join("key");
            let error = create_new_trusted_in(dir.path(), &path, b"k").unwrap_err();
            assert_eq!(error.code, UNTRUSTED, "{}", error.message);
            assert!(error.message.contains("chmod go-w"), "{}", error.message);
            assert!(names(dir.path()).is_empty(), "nothing was created");
            std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }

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
                assert!(
                    error.message.contains("writable by group or others"),
                    "{}",
                    error.message
                );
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

        /// A private anchor inside a temp folder.
        struct Tree {
            _outer: tempfile::TempDir,
            anchor: PathBuf,
        }
        fn tree() -> Tree {
            use std::os::unix::fs::DirBuilderExt;
            let outer = tempfile::tempdir().unwrap();
            let anchor = outer.path().join("anchor");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&anchor)
                .unwrap();
            Tree {
                _outer: outer,
                anchor,
            }
        }

        fn set_mode(path: &Path, bits: u32) {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
        }

        /// Puts a folder back to 0700 when the test ends, also when an assertion failed, so the
        /// `TempDir` drop can remove it.
        struct Restore(PathBuf);
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
            }
        }

        fn is_root() -> bool {
            // SAFETY: geteuid has no preconditions.
            unsafe { libc::geteuid() == 0 }
        }

        #[test]
        fn the_mode_rule_is_a_pure_table() {
            assert_eq!(mode_fault(1000, 0o600, 1000), None);
            assert_eq!(mode_fault(0, 0o644, 1000), None);
            assert_eq!(
                mode_fault(1000, 0o620, 1000),
                Some(ModeFault::GroupOrOtherWrite)
            );
            assert_eq!(
                mode_fault(1000, 0o602, 1000),
                Some(ModeFault::GroupOrOtherWrite)
            );
            assert_eq!(
                mode_fault(1001, 0o600, 1000),
                Some(ModeFault::ForeignOwner(1001))
            );
            // The owner is judged first.
            assert_eq!(
                mode_fault(1001, 0o666, 1000),
                Some(ModeFault::ForeignOwner(1001))
            );
        }

        /// The path must lie strictly inside the anchor with only normal components.
        #[test]
        fn a_path_outside_the_anchor_or_with_dots_is_untrusted() {
            let tree = tree();
            let anchor = &tree.anchor;
            write_trusted_in(anchor, &anchor.join("ok.json"), b"x").unwrap();
            let other = tempfile::tempdir().unwrap();
            let bad = [
                other.path().join("a.json"),
                anchor.join("..").join("a.json"),
                anchor.join("sub").join("..").join("a.json"),
                anchor.clone(),
                anchor.parent().unwrap().join("anchor2").join("a.json"),
            ];
            for path in &bad {
                let error = read_trusted_in(anchor, path, 16).unwrap_err();
                assert_eq!(error.code, UNTRUSTED, "{}", path.display());
                assert_eq!(
                    write_trusted_in(anchor, path, b"y").unwrap_err().code,
                    UNTRUSTED,
                    "{}",
                    path.display()
                );
                let deadline = Instant::now() + Duration::from_secs(1);
                assert_eq!(
                    open_lock_file_in(anchor, path, deadline).unwrap_err().code,
                    UNTRUSTED,
                    "{}",
                    path.display()
                );
            }
            // Nothing was created outside or through the dots.
            assert!(!anchor.parent().unwrap().join("a.json").exists());
            assert!(!anchor.parent().unwrap().join("anchor2").exists());
            assert!(!other.path().join("a.json").exists());
            // A plain `.` spelled in the middle names the same file and is normalized away.
            let dotted = anchor.join(".").join("ok.json");
            assert_eq!(read_trusted_in(anchor, &dotted, 16).unwrap().unwrap(), b"x");
        }

        /// D-H7: a missing file stays missing whatever its folders are; an existing one is
        /// untrusted when its anchor is loose. Catches: a folder check before the open.
        #[test]
        fn a_loose_anchor_gives_missing_without_the_file_and_untrusted_with_it() {
            let tree = tree();
            let file = tree.anchor.join("a.json");
            set_mode(&tree.anchor, 0o775);
            assert_eq!(read_trusted_in(&tree.anchor, &file, 16).unwrap(), None);
            set_mode(&tree.anchor, 0o700);
            write_trusted_in(&tree.anchor, &file, b"x").unwrap();
            assert_eq!(
                read_trusted_in(&tree.anchor, &file, 16).unwrap().unwrap(),
                b"x"
            );
            set_mode(&tree.anchor, 0o775);
            let error = read_trusted_in(&tree.anchor, &file, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("directory"), "{}", error.message);
            assert!(
                error.message.ends_with(&format!(
                    "run: find '{}' -type d -exec chmod go-w {{}} +",
                    tree.anchor.display()
                )),
                "the fix names the anchor: {}",
                error.message
            );
            // The same for a folder that group or others can write to a lesser degree.
            set_mode(&tree.anchor, 0o702);
            assert_eq!(
                read_trusted_in(&tree.anchor, &file, 16).unwrap_err().code,
                UNTRUSTED
            );
        }

        /// D-H7: a link at the anchor is missing without the file and untrusted with it.
        #[test]
        fn a_link_at_the_anchor_gives_missing_without_the_file_and_untrusted_with_it() {
            let tree = tree();
            let real = tree.anchor.clone();
            let link = real.parent().unwrap().join("link");
            symlink(&real, &link).unwrap();
            let through = link.join("a.json");
            assert_eq!(read_trusted_in(&link, &through, 16).unwrap(), None);
            write_trusted_in(&real, &real.join("a.json"), b"x").unwrap();
            let error = read_trusted_in(&link, &through, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("link"), "{}", error.message);
            // The writer refuses to write through it and creates nothing.
            let error = write_trusted_in(&link, &link.join("b.json"), b"y").unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!real.join("b.json").exists());
            let deadline = Instant::now() + Duration::from_secs(1);
            let error = open_lock_file_in(&link, &link.join("x.lock"), deadline).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!real.join("x.lock").exists());
        }

        /// D-H7: a loose or linked subfolder of the anchor makes a file inside it untrusted.
        #[test]
        fn a_loose_or_linked_subfolder_makes_the_file_inside_untrusted() {
            let tree = tree();
            let anchor = &tree.anchor;
            let file = anchor.join("sub").join("a.json");
            write_trusted_in(anchor, &file, b"x").unwrap();
            assert_eq!(read_trusted_in(anchor, &file, 16).unwrap().unwrap(), b"x");
            let sub = anchor.join("sub");
            set_mode(&sub, 0o775);
            let error = read_trusted_in(anchor, &file, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("sub"), "{}", error.message);
            // The writer refuses the same chain and writes nothing.
            let error = write_trusted_in(anchor, &sub.join("b.json"), b"y").unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!sub.join("b.json").exists());
            assert!(leftovers(&sub).is_empty());
            set_mode(&sub, 0o700);
            // A link at the subfolder.
            let real = anchor.join("real");
            write_trusted_in(anchor, &real.join("a.json"), b"z").unwrap();
            symlink(&real, anchor.join("linked")).unwrap();
            let through = anchor.join("linked").join("a.json");
            let error = read_trusted_in(anchor, &through, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("link"), "{}", error.message);
            let error =
                write_trusted_in(anchor, &anchor.join("linked").join("c.json"), b"w").unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!real.join("c.json").exists());
        }

        /// Puts a path's mode back when the test ends, also when an assertion failed.
        struct ModeGuard(PathBuf, u32);
        impl Drop for ModeGuard {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
            }
        }

        /// Sets the mode and returns the guard that puts the old one back.
        fn guarded_mode(path: &Path, bits: u32) -> ModeGuard {
            let before = std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
            set_mode(path, bits);
            ModeGuard(path.to_path_buf(), before)
        }

        /// C5: the file lies in `anchor/sub`, and `sub` passes. A fault at the anchor, which is
        /// not the folder of the file, still makes the file untrusted, for the reader, the writer
        /// and the lock open, and nothing is created. Catches: a check of the last folder only
        /// (in the reader and in `ensure_chain`).
        #[test]
        fn a_loose_anchor_above_a_good_subfolder_is_untrusted_for_all_three() {
            let tree = tree();
            let anchor = &tree.anchor;
            let file = anchor.join("sub").join("a.json");
            write_trusted_in(anchor, &file, b"x").unwrap();
            let _loose = guarded_mode(anchor, 0o775);
            assert_eq!(
                read_trusted_in(anchor, &file, 16).unwrap_err().code,
                UNTRUSTED
            );
            let new = anchor.join("sub").join("b.json");
            assert_eq!(
                write_trusted_in(anchor, &new, b"y").unwrap_err().code,
                UNTRUSTED
            );
            let deadline = Instant::now() + Duration::from_secs(1);
            let lock = anchor.join("sub").join("x.lock");
            assert_eq!(
                open_lock_file_in(anchor, &lock, deadline).unwrap_err().code,
                UNTRUSTED
            );
            assert!(!new.exists() && !lock.exists());
            assert!(leftovers(&anchor.join("sub")).is_empty());
            // A folder that does not exist yet below the loose anchor is not created either.
            let deeper = anchor.join("sub").join("new").join("c.json");
            assert_eq!(
                write_trusted_in(anchor, &deeper, b"z").unwrap_err().code,
                UNTRUSTED
            );
            assert!(!anchor.join("sub").join("new").exists());
        }

        /// C5: a link at the anchor, the file one level deeper.
        #[test]
        fn a_link_at_the_anchor_above_a_good_subfolder_is_untrusted_for_all_three() {
            let tree = tree();
            let real = tree.anchor.clone();
            write_trusted_in(&real, &real.join("sub").join("a.json"), b"x").unwrap();
            let link = real.parent().unwrap().join("link");
            symlink(&real, &link).unwrap();
            let file = link.join("sub").join("a.json");
            let error = read_trusted_in(&link, &file, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("link"), "{}", error.message);
            let new = link.join("sub").join("b.json");
            assert_eq!(
                write_trusted_in(&link, &new, b"y").unwrap_err().code,
                UNTRUSTED
            );
            let deadline = Instant::now() + Duration::from_secs(1);
            let lock = link.join("sub").join("x.lock");
            assert_eq!(
                open_lock_file_in(&link, &lock, deadline).unwrap_err().code,
                UNTRUSTED
            );
            assert!(!real.join("sub").join("b.json").exists());
            assert!(!real.join("sub").join("x.lock").exists());
        }

        /// C9: the anchor is rebuilt from its components. `<dir>/werkworker/.` where `werkworker`
        /// is a link would otherwise be opened through the link (a `.` after a link follows it).
        #[test]
        fn a_trailing_dot_cannot_hide_a_link_at_the_anchor() {
            let tree = tree();
            let real = tree.anchor.clone();
            write_trusted_in(&real, &real.join("a.json"), b"x").unwrap();
            let link = real.parent().unwrap().join("werkworker");
            symlink(&real, &link).unwrap();
            let dotted = link.join(".");
            let file = link.join("a.json");
            let error = read_trusted_in(&dotted, &file, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("link"), "{}", error.message);
            assert_eq!(
                write_trusted_in(&dotted, &file, b"y").unwrap_err().code,
                UNTRUSTED
            );
            let deadline = Instant::now() + Duration::from_secs(1);
            assert_eq!(
                open_lock_file_in(&dotted, &link.join("x.lock"), deadline)
                    .unwrap_err()
                    .code,
                UNTRUSTED
            );
            assert!(!real.join("x.lock").exists());
            // The rebuilt anchor of the chain has no trailing dot.
            assert_eq!(chain(&dotted, &file).unwrap().anchor, link);
        }

        /// C9: an anchor whose last component is `..` names no fixed folder.
        #[test]
        fn an_anchor_ending_in_dot_dot_is_untrusted() {
            let tree = tree();
            let real = tree.anchor.clone();
            write_trusted_in(&real, &real.join("a.json"), b"x").unwrap();
            let up = real.join("sub").join("..");
            let file = up.join("a.json");
            let error = read_trusted_in(&up, &file, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("'..'"), "{}", error.message);
            assert_eq!(
                write_trusted_in(&up, &file, b"y").unwrap_err().code,
                UNTRUSTED
            );
            let deadline = Instant::now() + Duration::from_secs(1);
            assert_eq!(
                open_lock_file_in(&up, &up.join("x.lock"), deadline)
                    .unwrap_err()
                    .code,
                UNTRUSTED
            );
            assert!(!real.join("sub").exists());
        }

        /// C4: the same order on every platform: the file, then the folders, then the size, then
        /// the content, so "untrusted" always wins over "too large".
        #[test]
        fn untrusted_wins_over_too_large() {
            let tree = tree();
            let anchor = &tree.anchor;
            let file = anchor.join("big.json");
            write_trusted_in(anchor, &file, &[b' '; 100]).unwrap();
            // Trusted, too large, correct chain: too large.
            assert_eq!(
                read_trusted_in(anchor, &file, 10).unwrap_err().code,
                TOO_LARGE
            );
            // A file of mode 0666 that is too large: untrusted.
            {
                let _loose = guarded_mode(&file, 0o666);
                assert_eq!(
                    read_trusted_in(anchor, &file, 10).unwrap_err().code,
                    UNTRUSTED
                );
            }
            // A trusted file that is too large in a 0775 anchor: untrusted.
            {
                let _loose = guarded_mode(anchor, 0o775);
                assert_eq!(
                    read_trusted_in(anchor, &file, 10).unwrap_err().code,
                    UNTRUSTED
                );
            }
            assert_eq!(
                read_trusted_in(anchor, &file, 10).unwrap_err().code,
                TOO_LARGE
            );
        }

        /// C2, one message per row. A folder that others can write: the folder command for the
        /// whole anchor, which never follows links and never touches a file.
        #[test]
        fn the_message_of_a_writable_folder_ends_with_the_find_command() {
            let tree = tree();
            let anchor = &tree.anchor;
            let file = anchor.join("a.json");
            write_trusted_in(anchor, &file, b"x").unwrap();
            let _loose = guarded_mode(anchor, 0o775);
            let message = read_trusted_in(anchor, &file, 16).unwrap_err().message;
            assert!(
                message.ends_with(&format!(
                    "; it must not be; run: find '{}' -type d -exec chmod go-w {{}} +",
                    anchor.display()
                )),
                "{message}"
            );
            assert!(!message.contains("chmod -R"), "{message}");
            // A folder is not content: no content sentence.
            assert!(!message.contains("Check its content"), "{message}");
        }

        /// C2: a file that others can write: check the content first, then `chmod go-w` or delete.
        #[test]
        fn the_message_of_a_writable_file_asks_for_a_check_of_its_content() {
            let tree = tree();
            let anchor = &tree.anchor;
            let file = anchor.join("a.json");
            write_trusted_in(anchor, &file, b"x").unwrap();
            let _loose = guarded_mode(&file, 0o664);
            let message = read_trusted_in(anchor, &file, 16).unwrap_err().message;
            assert!(
                message.ends_with(&format!(
                    "Another account may have changed it. Check its content, then run: chmod \
                     go-w '{}', or delete it",
                    file.display()
                )),
                "{message}"
            );
        }

        /// C2: a link at a folder or at a file names the replacement.
        #[test]
        fn the_message_of_a_link_names_the_real_thing_to_use() {
            let tree = tree();
            let anchor = &tree.anchor;
            write_trusted_in(anchor, &anchor.join("real").join("a.json"), b"x").unwrap();
            symlink(anchor.join("real"), anchor.join("linked")).unwrap();
            let message = read_trusted_in(anchor, &anchor.join("linked").join("a.json"), 16)
                .unwrap_err()
                .message;
            assert!(
                message.ends_with("Replace the link with a real folder"),
                "{message}"
            );
            symlink(anchor.join("real").join("a.json"), anchor.join("link.json")).unwrap();
            let message = read_trusted_in(anchor, &anchor.join("link.json"), 16)
                .unwrap_err()
                .message;
            assert!(
                message.ends_with("Replace the link with a real file"),
                "{message}"
            );
        }

        /// C2: a foreign owner (the pure text; a test cannot give away ownership), and a root
        /// owned object that others can write, which only root can fix.
        #[test]
        fn the_messages_of_a_foreign_owner_and_of_root_ownership() {
            let anchor = Path::new("/cfg/werkworker");
            let (folder, file) = (anchor.join("sub"), anchor.join("a.json"));
            let foreign = ModeFault::ForeignOwner(1001);
            let text = fault_text(foreign, Kind::Folder, &folder, anchor, 1001, 501);
            assert!(
                text.ends_with("owned by uid 1001; it must be owned by this user or root. Replace it with a folder you own"),
                "{text}"
            );
            let text = fault_text(foreign, Kind::File, &file, anchor, 1001, 501);
            assert!(text.ends_with("Delete it"), "{text}");
            // Root owns it and others can write it: root is asked to run the same commands.
            let writable = ModeFault::GroupOrOtherWrite;
            let text = fault_text(writable, Kind::Folder, &folder, anchor, 0, 501);
            assert!(
                text.ends_with(
                    "; ask root to run: find '/cfg/werkworker' -type d -exec chmod go-w {} +"
                ),
                "{text}"
            );
            let text = fault_text(writable, Kind::File, &file, anchor, 0, 501);
            assert!(
                text.ends_with(
                    "Check its content, then ask root to run: chmod go-w '/cfg/werkworker/a.json'"
                ),
                "{text}"
            );
            // The owner itself is not asked to ask root.
            let text = fault_text(writable, Kind::Folder, &folder, anchor, 501, 501);
            assert!(!text.contains("root"), "{text}");
        }

        /// C2: every path in a command is in single quotes, with a `'` inside written `'\''`.
        #[test]
        fn a_path_with_a_space_and_a_quote_is_quoted_for_the_shell() {
            assert_eq!(
                shell_quote(Path::new("/tmp/a b/it's")),
                r"'/tmp/a b/it'\''s'"
            );
            let tree = tree();
            let anchor = tree.anchor.parent().unwrap().join("it's here");
            std::fs::rename(&tree.anchor, &anchor).unwrap();
            let file = anchor.join("a.json");
            write_trusted_in(&anchor, &file, b"x").unwrap();
            let _loose = guarded_mode(&anchor, 0o775);
            let message = read_trusted_in(&anchor, &file, 16).unwrap_err().message;
            let quoted = format!("'{}/it'\\''s here'", anchor.parent().unwrap().display());
            assert!(
                message.ends_with(&format!(
                    "run: find {quoted} -type d -exec chmod go-w {{}} +"
                )),
                "{message}"
            );
            drop(_loose);
            let _loose = guarded_mode(&file, 0o664);
            let message = read_trusted_in(&anchor, &file, 16).unwrap_err().message;
            let quoted = format!(
                "'{}/it'\\''s here/a.json'",
                anchor.parent().unwrap().display()
            );
            assert!(
                message.ends_with(&format!("chmod go-w {quoted}, or delete it")),
                "{message}"
            );
        }

        /// D-H7: a correct chain gives the bytes, and every folder the writer made is private.
        #[test]
        fn a_correct_chain_gives_the_bytes() {
            let tree = tree();
            let anchor = &tree.anchor;
            let file = anchor.join("one").join("two").join("a.json");
            write_trusted_in(anchor, &file, b"deep").unwrap();
            assert_eq!(
                read_trusted_in(anchor, &file, 16).unwrap().unwrap(),
                b"deep"
            );
            for folder in [anchor.join("one"), anchor.join("one").join("two")] {
                let mode = std::fs::metadata(&folder).unwrap().permissions().mode();
                assert_eq!(mode & 0o077, 0, "{}: {mode:o}", folder.display());
            }
            // An anchor that does not exist yet is created (private), with the folders above it.
            let new_anchor = tree.anchor.join("x").join("y").join("werkworker");
            let file = new_anchor.join("n.json");
            write_trusted_in(&new_anchor, &file, b"n").unwrap();
            assert_eq!(
                read_trusted_in(&new_anchor, &file, 16).unwrap().unwrap(),
                b"n"
            );
            let mode = std::fs::metadata(&new_anchor).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{mode:o}");
        }

        /// The lock open applies the chain check before it creates the lock file.
        #[test]
        fn a_lock_file_is_not_created_in_a_loose_chain() {
            let tree = tree();
            let anchor = &tree.anchor;
            let deadline = Instant::now() + Duration::from_secs(1);
            let lock = anchor.join("sub").join("x.lock");
            open_lock_file_in(anchor, &lock, deadline).unwrap();
            set_mode(anchor, 0o775);
            let error = open_lock_file_in(anchor, &anchor.join("y.lock"), deadline).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!anchor.join("y.lock").exists());
            set_mode(anchor, 0o700);
            set_mode(&anchor.join("sub"), 0o770);
            let error = open_lock_file_in(anchor, &lock, deadline).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            set_mode(&anchor.join("sub"), 0o700);
            // The wrapper takes the folder of the file as its anchor.
            open_lock_file(&anchor.join("z.lock"), deadline).unwrap();
        }

        /// D-H9: a reader that cannot inspect a folder of the chain says untrusted; a writer
        /// says `io_error` for the same refusal of the OS.
        #[test]
        fn an_uninspectable_folder_is_untrusted_for_the_reader_and_io_error_for_the_writer() {
            if is_root() {
                return;
            }
            let tree = tree();
            let anchor = &tree.anchor;
            let file = anchor.join("a.json");
            write_trusted_in(anchor, &file, b"x").unwrap();
            let _restore = Restore(anchor.clone());
            // No read permission: the file can still be opened by path (search permission), the
            // folder itself cannot be opened for the check.
            set_mode(anchor, 0o300);
            let error = read_trusted_in(anchor, &file, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED, "{}", error.message);
            assert!(
                error.message.contains("cannot be opened"),
                "{}",
                error.message
            );
            let error = write_trusted_in(anchor, &file, b"y").unwrap_err();
            assert_eq!(error.code, IO, "{}", error.message);
            let deadline = Instant::now() + Duration::from_secs(1);
            let error = open_lock_file_in(anchor, &anchor.join("x.lock"), deadline).unwrap_err();
            assert_eq!(error.code, IO, "{}", error.message);
        }

        /// D-H9 for the writer: a non-directory where a folder must be is untrusted, a stat that
        /// the OS refuses (a file in the way of the whole path) is an `io_error`.
        #[test]
        fn a_file_where_a_folder_must_be_follows_the_writer_codes() {
            let tree = tree();
            let anchor = &tree.anchor;
            write_trusted_in(anchor, &anchor.join("blocker"), b"x").unwrap();
            let error =
                write_trusted_in(anchor, &anchor.join("blocker").join("a.json"), b"y").unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("not a folder"), "{}", error.message);
            // The anchor itself lies below a file: the OS refuses the stat.
            let below = anchor.join("blocker").join("inside");
            let error = write_trusted_in(&below, &below.join("a.json"), b"y").unwrap_err();
            assert_eq!(error.code, IO, "{}", error.message);
            assert!(leftovers(anchor).is_empty());
        }

        /// The creation of a folder returns the handle it opened (the writer judges the folder on
        /// it, with no second look), private, of the new folder; an existing one is
        /// `AlreadyExists`; a link planted at the path is not followed.
        #[test]
        fn a_new_folder_comes_back_as_the_handle_of_its_creation() {
            use std::os::unix::fs::MetadataExt;
            let tree = tree();
            let folder = tree.anchor.join("new");
            let handle = create_private_folder(&folder, false).unwrap();
            let metadata = handle.metadata().unwrap();
            assert!(metadata.is_dir());
            assert_eq!(metadata.mode() & 0o777, 0o700);
            assert_eq!(
                metadata.ino(),
                std::fs::symlink_metadata(&folder).unwrap().ino()
            );
            let error = create_private_folder(&folder, false).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        }

        /// m-1: a regular file where a folder of the path must be (the anchor, a folder below it)
        /// means "missing" for the reader and for `exists`, as on Windows; a writer still refuses.
        /// Catches: `ENOTDIR` treated as an error by the reader or by `exists`.
        #[test]
        fn a_regular_file_in_the_path_means_missing_for_readers_and_a_refusal_for_writers() {
            let tree = tree();
            let anchor = &tree.anchor;
            write_trusted_in(anchor, &anchor.join("blocker"), b"x").unwrap();
            let below = anchor.join("blocker").join("sub");
            for (reader_anchor, file) in [
                (anchor.clone(), anchor.join("blocker").join("a.json")),
                (anchor.clone(), below.join("a.json")),
                (below.clone(), below.join("a.json")),
            ] {
                assert_eq!(read_trusted_in(&reader_anchor, &file, 16).unwrap(), None);
                assert!(!exists(&file).unwrap());
                let error = write_trusted_in(&reader_anchor, &file, b"y").unwrap_err();
                assert!(
                    error.code == UNTRUSTED || error.code == IO,
                    "{}",
                    error.message
                );
            }
            assert!(leftovers(anchor).is_empty());
        }

        /// F-3: the one helper for "is something there".
        #[test]
        fn exists_tells_absent_from_present_from_uninspectable() {
            let tree = tree();
            let anchor = &tree.anchor;
            let file = anchor.join("a.json");
            assert!(!exists(&file).unwrap());
            write_trusted_in(anchor, &file, b"x").unwrap();
            assert!(exists(&file).unwrap());
            // A link counts as present, a dangling one too (it is not followed).
            symlink(anchor.join("nowhere"), anchor.join("dangling")).unwrap();
            assert!(exists(&anchor.join("dangling")).unwrap());
            // A path below a regular file is absent (m-1), as on Windows: nothing can be there.
            assert!(!exists(&file.join("inside")).unwrap());
            if !is_root() {
                let _restore = Restore(anchor.clone());
                set_mode(anchor, 0o600);
                let error = exists(&file).unwrap_err();
                assert_eq!(error.code, UNTRUSTED, "{}", error.message);
            }
        }
    }

    /// The macOS extended ACLs (design F-11, D-H6 c). The fixtures use `/bin/chmod +a`; every
    /// fixture that got an entry loses it again before its `TempDir` is dropped.
    #[cfg(target_os = "macos")]
    mod macos_acl {
        use super::*;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        /// Removes every ACL entry of the path when the test ends, also when an assertion failed.
        struct Cleared(PathBuf);
        impl Drop for Cleared {
            fn drop(&mut self) {
                let _ = std::process::Command::new("/bin/chmod")
                    .arg("-N")
                    .arg(&self.0)
                    .status();
            }
        }

        fn add_entry(path: &Path, entry: &str) -> Cleared {
            let output = std::process::Command::new("/bin/chmod")
                .args(["+a", entry])
                .arg(path)
                .output()
                .unwrap();
            let guard = Cleared(path.to_path_buf());
            assert!(
                output.status.success(),
                "chmod +a {entry:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            guard
        }

        /// The ACL entries `ls -le` shows for the path.
        fn entries(path: &Path) -> Vec<String> {
            let output = std::process::Command::new("/bin/ls")
                .arg("-lde")
                .arg(path)
                .output()
                .unwrap();
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .skip(1)
                .map(|line| line.trim().to_owned())
                .collect()
        }

        fn current_user() -> String {
            let output = std::process::Command::new("/usr/bin/id")
                .arg("-un")
                .output()
                .unwrap();
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }

        struct Fixture {
            _outer: tempfile::TempDir,
            anchor: PathBuf,
            file: PathBuf,
        }
        fn fixture() -> Fixture {
            let outer = tempfile::tempdir().unwrap();
            let anchor = outer.path().join("anchor");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&anchor)
                .unwrap();
            let file = anchor.join("a.json");
            write_trusted_in(&anchor, &file, b"x").unwrap();
            Fixture {
                _outer: outer,
                anchor,
                file,
            }
        }

        fn read(fixture: &Fixture) -> Result<Option<Vec<u8>>> {
            read_trusted_in(&fixture.anchor, &fixture.file, 16)
        }

        /// Catches: a file check that looks at the mode only.
        #[test]
        fn write_rights_for_a_group_on_the_file_are_refused() {
            for who in ["everyone", "group:staff", "group:admin"] {
                let f = fixture();
                assert_eq!(read(&f).unwrap().unwrap(), b"x");
                let _cleared = add_entry(&f.file, &format!("{who} allow write"));
                let error = read(&f).unwrap_err();
                assert_eq!(error.code, UNTRUSTED, "{who}: {}", error.message);
                assert!(error.message.contains("gid "), "{who}: {}", error.message);
                assert!(
                    error
                        .message
                        .contains(&format!("chmod -N '{}'", f.file.display())),
                    "{who}: {}",
                    error.message
                );
            }
        }

        /// Catches: a folder check that looks at the mode only.
        #[test]
        fn write_rights_for_a_group_on_a_folder_of_the_chain_are_refused() {
            for who in ["everyone", "group:staff", "group:admin"] {
                let f = fixture();
                let _cleared = add_entry(&f.anchor, &format!("{who} allow write"));
                let error = read(&f).unwrap_err();
                assert_eq!(error.code, UNTRUSTED, "{who}: {}", error.message);
                assert!(
                    error
                        .message
                        .contains(&format!("chmod -N '{}'", f.anchor.display())),
                    "{who}: {}",
                    error.message
                );
                // The writer refuses the folder too and writes nothing.
                let error =
                    write_trusted_in(&f.anchor, &f.anchor.join("b.json"), b"y").unwrap_err();
                assert_eq!(error.code, UNTRUSTED, "{who}");
                assert!(!f.anchor.join("b.json").exists());
            }
            // A folder below the anchor.
            let f = fixture();
            let sub_file = f.anchor.join("sub").join("b.json");
            write_trusted_in(&f.anchor, &sub_file, b"y").unwrap();
            let _cleared = add_entry(&f.anchor.join("sub"), "everyone allow write");
            let error = read_trusted_in(&f.anchor, &sub_file, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED, "{}", error.message);
        }

        /// C2, the ACL row: `chmod -N '<path>'`, and for a file also the content sentence.
        #[test]
        fn the_acl_messages_end_with_the_chmod_command_and_a_file_adds_the_content_sentence() {
            let f = fixture();
            let _file = add_entry(&f.file, "everyone allow write");
            let message = read(&f).unwrap_err().message;
            assert!(
                message.ends_with(&format!(
                    "Another account may have changed it. Check its content, then run: chmod -N '{}'",
                    f.file.display()
                )),
                "{message}"
            );
            drop(_file);
            let _folder = add_entry(&f.anchor, "everyone allow write");
            let message = read(&f).unwrap_err().message;
            assert!(
                message.ends_with(&format!("; run: chmod -N '{}'", f.anchor.display())),
                "{message}"
            );
            assert!(!message.contains("Check its content"), "{message}");
        }

        /// C5 on macOS: an allow-write entry on the anchor, the file one level deeper.
        #[test]
        fn an_acl_entry_on_the_anchor_above_a_good_subfolder_is_untrusted_for_all_three() {
            let f = fixture();
            let file = f.anchor.join("sub").join("a.json");
            write_trusted_in(&f.anchor, &file, b"x").unwrap();
            let _cleared = add_entry(&f.anchor, "everyone allow write");
            assert_eq!(
                read_trusted_in(&f.anchor, &file, 16).unwrap_err().code,
                UNTRUSTED
            );
            let new = f.anchor.join("sub").join("b.json");
            assert_eq!(
                write_trusted_in(&f.anchor, &new, b"y").unwrap_err().code,
                UNTRUSTED
            );
            let lock = f.anchor.join("sub").join("x.lock");
            let deadline = Instant::now() + Duration::from_secs(1);
            assert_eq!(
                open_lock_file_in(&f.anchor, &lock, deadline)
                    .unwrap_err()
                    .code,
                UNTRUSTED
            );
            assert!(!new.exists() && !lock.exists());
            assert!(leftovers(&f.anchor.join("sub")).is_empty());
        }

        /// Catches: a check that accepts any named user.
        #[test]
        fn write_rights_for_another_user_are_refused_and_for_this_user_are_fine() {
            let f = fixture();
            {
                let _cleared = add_entry(&f.file, "user:daemon allow write");
                let error = read(&f).unwrap_err();
                assert_eq!(error.code, UNTRUSTED, "{}", error.message);
                assert!(error.message.contains("uid 1"), "{}", error.message);
            }
            let _cleared = add_entry(&f.file, &format!("user:{} allow write", current_user()));
            assert_eq!(read(&f).unwrap().unwrap(), b"x");
        }

        /// Gives the file an allow-write entry whose qualifier is a UUID that names no user and
        /// no group. `chmod +a` cannot express that (it translates names to UUIDs), so the entry
        /// is built through the ACL functions of libSystem. Constants: `sys/acl.h:102`
        /// (`ACL_TYPE_EXTENDED`), `:96` (`ACL_EXTENDED_ALLOW`), `:35` (`ACL_WRITE_DATA`).
        fn add_unresolvable_entry(path: &Path) -> Cleared {
            use std::ffi::{c_int, c_void};
            use std::os::fd::AsRawFd;
            unsafe extern "C" {
                fn acl_init(count: c_int) -> *mut c_void;
                fn acl_create_entry(acl: *mut *mut c_void, entry: *mut *mut c_void) -> c_int;
                fn acl_set_tag_type(entry: *mut c_void, tag: c_int) -> c_int;
                fn acl_set_qualifier(entry: *mut c_void, qualifier: *const c_void) -> c_int;
                fn acl_get_permset(entry: *mut c_void, permset: *mut *mut c_void) -> c_int;
                fn acl_add_perm(permset: *mut c_void, perm: c_int) -> c_int;
                fn acl_set_fd_np(fd: c_int, acl: *mut c_void, acl_type: c_int) -> c_int;
                fn acl_free(object: *mut c_void) -> c_int;
            }
            let file = std::fs::File::open(path).unwrap();
            let uuid = [0xABu8; 16];
            // SAFETY: every pointer is one that the previous call returned or filled in, and
            // the acl is freed once.
            let ok = unsafe {
                let mut acl = acl_init(1);
                let mut entry = std::ptr::null_mut();
                let mut permset = std::ptr::null_mut();
                let ok = !acl.is_null()
                    && acl_create_entry(&mut acl, &mut entry) == 0
                    && acl_set_tag_type(entry, 1) == 0
                    && acl_set_qualifier(entry, uuid.as_ptr().cast()) == 0
                    && acl_get_permset(entry, &mut permset) == 0
                    && acl_add_perm(permset, 1 << 2) == 0
                    && acl_set_fd_np(file.as_raw_fd(), acl, 0x100) == 0;
                if !acl.is_null() {
                    acl_free(acl);
                }
                ok
            };
            let guard = Cleared(path.to_path_buf());
            assert!(
                ok,
                "cannot set the entry: {}",
                std::io::Error::last_os_error()
            );
            guard
        }

        /// A qualifier that names nobody is never trusted.
        #[test]
        fn an_entry_whose_qualifier_cannot_be_resolved_is_refused() {
            let f = fixture();
            let _cleared = add_unresolvable_entry(&f.file);
            assert!(
                !entries(&f.file).is_empty(),
                "the fixture must carry the entry"
            );
            let error = read(&f).unwrap_err();
            assert_eq!(error.code, UNTRUSTED, "{}", error.message);
        }

        #[test]
        fn deny_entries_and_read_only_rights_pass() {
            let f = fixture();
            let _deny = add_entry(&f.file, "everyone deny write");
            assert_eq!(read(&f).unwrap().unwrap(), b"x");
            let _read = add_entry(&f.file, "everyone allow read");
            assert_eq!(read(&f).unwrap().unwrap(), b"x");
            let _folder = add_entry(&f.anchor, "everyone allow read,list,search");
            assert_eq!(read(&f).unwrap().unwrap(), b"x");
        }

        /// An inherit-only entry does not apply to the folder itself.
        #[test]
        fn an_inherit_only_entry_on_a_folder_does_not_count_for_the_folder() {
            let f = fixture();
            let _cleared = add_entry(&f.anchor, "everyone allow write,file_inherit,only_inherit");
            assert_eq!(read(&f).unwrap().unwrap(), b"x");
        }

        /// C3, the proof that the kernel honors `ACL_FLAG_NO_INHERIT` of the initial ACL: in a
        /// folder with inheritable allow-write entries for `everyone`, the creation helpers give a
        /// file and a folder whose ACL has **no entries**, read on the descriptor right after the
        /// creation and before anything could clear them. The controls (`std::fs`) show that the
        /// entries are inherited otherwise. Catches: a creation without the filesec (the object
        /// would exist, for a moment or for good, with an entry for another account).
        #[test]
        fn new_files_and_folders_are_created_without_inherited_entries() {
            use std::os::fd::AsRawFd;
            let f = fixture();
            let _file_inherit =
                add_entry(&f.anchor, "everyone allow write,file_inherit,only_inherit");
            let _dir_inherit = add_entry(
                &f.anchor,
                "everyone allow write,directory_inherit,only_inherit",
            );
            // Controls: plain creation inherits both entries.
            let plain_file = f.anchor.join("plain.json");
            std::fs::write(&plain_file, b"p").unwrap();
            let plain_dir = f.anchor.join("plain-dir");
            std::fs::create_dir(&plain_dir).unwrap();
            for path in [&plain_file, &plain_dir] {
                let handle = std::fs::File::open(path).unwrap();
                assert!(
                    acl_macos::entry_count(handle.as_raw_fd()) > 0,
                    "the fixture must show the inheritance for {}",
                    path.display()
                );
            }
            // The helpers: no entries on the descriptor, and the modes asked for.
            let file_path = f.anchor.join("new.tmp");
            let file = acl_macos::create_private_file(&file_path, libc::O_WRONLY).unwrap();
            assert_eq!(acl_macos::entry_count(file.as_raw_fd()), 0);
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            let dir_path = f.anchor.join("new-dir");
            acl_macos::create_private_folder(&dir_path).unwrap();
            let dir = open_folder(&dir_path).unwrap();
            assert_eq!(acl_macos::entry_count(dir.as_raw_fd()), 0);
            assert_eq!(dir.metadata().unwrap().permissions().mode() & 0o777, 0o700);
            // A lock file made by the lock open has none.
            let deadline = Instant::now() + Duration::from_secs(5);
            let lock = open_lock_file_in(&f.anchor, &f.anchor.join("x.lock"), deadline).unwrap();
            assert_eq!(acl_macos::entry_count(lock.as_raw_fd()), 0);
            // Every folder the writer makes down the chain has none, and the file inside reads.
            let deep = f.anchor.join("one").join("two").join("a.json");
            write_trusted_in(&f.anchor, &deep, b"deep").unwrap();
            for folder in [f.anchor.join("one"), f.anchor.join("one").join("two")] {
                let handle = open_folder(&folder).unwrap();
                assert_eq!(
                    acl_macos::entry_count(handle.as_raw_fd()),
                    0,
                    "{}",
                    folder.display()
                );
            }
            assert_eq!(
                read_trusted_in(&f.anchor, &deep, 16).unwrap().unwrap(),
                b"deep"
            );
            // A second creation of the same name is refused, as with O_EXCL.
            assert_eq!(
                acl_macos::create_private_file(&file_path, libc::O_WRONLY)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EEXIST)
            );
            assert_eq!(
                acl_macos::create_private_folder(&dir_path)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EEXIST)
            );
        }

        /// C3: an existing lock file of this user that carries an entry (for example an
        /// inherited `read` entry that would let another account `flock` it) is cleared.
        #[test]
        fn an_existing_lock_file_with_an_entry_is_cleared() {
            use std::os::fd::AsRawFd;
            let f = fixture();
            let lock_path = f.anchor.join("x.lock");
            std::fs::write(&lock_path, b"").unwrap();
            std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let _cleared = add_entry(&lock_path, "everyone allow read");
            assert!(!entries(&lock_path).is_empty());
            let deadline = Instant::now() + Duration::from_secs(5);
            let lock = open_lock_file_in(&f.anchor, &lock_path, deadline).unwrap();
            assert_eq!(acl_macos::entry_count(lock.as_raw_fd()), 0);
            assert_eq!(entries(&lock_path), Vec::<String>::new());
        }

        /// Catches: a writer that does not clear the extended ACL of its temporary file. The
        /// folder's inherit-only entry passes the folder check, but a plain new file in it
        /// carries an inherited allow-write entry for everyone (which the reader refuses); the
        /// file the writer makes must carry none.
        #[test]
        fn a_written_file_in_a_folder_with_a_file_inherit_entry_has_no_acl_entries() {
            let f = fixture();
            let _cleared = add_entry(&f.anchor, "everyone allow write,file_inherit,only_inherit");
            // The control: a file that is not made by the writer inherits the entry.
            let plain = f.anchor.join("plain.json");
            std::fs::write(&plain, b"p").unwrap();
            std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o600)).unwrap();
            let inherited = entries(&plain);
            assert!(
                inherited
                    .iter()
                    .any(|e| e.contains("inherited allow write")),
                "the fixture must show the inheritance: {inherited:?}"
            );
            let error = read_trusted_in(&f.anchor, &plain, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED, "{}", error.message);
            // The writer's file has none.
            let written = f.anchor.join("written.json");
            write_trusted_in(&f.anchor, &written, b"w").unwrap();
            assert_eq!(entries(&written), Vec::<String>::new());
            assert_eq!(
                read_trusted_in(&f.anchor, &written, 16).unwrap().unwrap(),
                b"w"
            );
            // Replacing a file keeps it that way.
            write_trusted_in(&f.anchor, &written, b"v").unwrap();
            assert_eq!(entries(&written), Vec::<String>::new());
        }

        /// The exclusive create (the observe key) goes through the same atomic helper: a folder
        /// with an inheritable allow-write entry for `everyone` gives a file without any entry.
        #[test]
        fn an_exclusively_created_file_has_no_acl_entries_in_a_folder_with_a_file_inherit_entry() {
            let f = fixture();
            let _cleared = add_entry(&f.anchor, "everyone allow write,file_inherit,only_inherit");
            let key = f.anchor.join("key");
            assert_eq!(
                create_new_trusted_in(&f.anchor, &key, b"k").unwrap(),
                Created::New
            );
            assert_eq!(entries(&key), Vec::<String>::new());
            assert_eq!(read_trusted_in(&f.anchor, &key, 16).unwrap().unwrap(), b"k");
        }
    }

    #[cfg(windows)]
    mod windows {
        use super::*;

        /// m-1: a regular file at the anchor path means "missing" on Windows (the OS says
        /// path-not-found), the same as on Unix. Runs on the Windows CI only.
        #[test]
        fn a_regular_file_at_the_anchor_path_means_missing() {
            let dir = trusted_dir();
            let anchor = dir.path().join("anchor");
            std::fs::write(&anchor, b"x").unwrap();
            let file = anchor.join("a.json");
            assert!(!exists(&file).unwrap());
            assert_eq!(read_trusted_in(&anchor, &file, 16).unwrap(), None);
        }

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

        /// The owner decision with injected SID strings (design D-H6 b): this user,
        /// Administrators and SYSTEM may own, nobody else, and `CREATOR OWNER` is no owner.
        #[test]
        fn the_owner_decision_is_a_pure_table() {
            let user = "S-1-5-21-1-2-3-1001";
            for allowed in [user, "S-1-5-32-544", "S-1-5-18"] {
                assert!(acl::principal_allowed(allowed, user), "{allowed}");
            }
            for denied in [
                "S-1-5-32-545",
                "S-1-1-0",
                "S-1-3-0",
                "S-1-5-21-1-2-3-1002",
                "",
            ] {
                assert!(!acl::principal_allowed(denied, user), "{denied}");
            }
        }

        /// A folder whose DACL lets Everyone write.
        fn loose_sddl() -> String {
            let user = acl::current_sid_string().unwrap();
            format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})(A;OICI;FW;;;WD)")
        }

        /// D-H7: a missing file stays missing whatever its folders are; an existing one is
        /// untrusted when its anchor is loose. Catches: a folder check before the open.
        #[test]
        fn a_loose_anchor_gives_missing_without_the_file_and_untrusted_with_it() {
            let dir = trusted_dir();
            let anchor = dir.path().join("anchor");
            acl::create_directory_with_sddl(&anchor, &loose_sddl()).unwrap();
            let file = anchor.join("a.json");
            assert_eq!(read_trusted_in(&anchor, &file, 16).unwrap(), None);
            drop(acl::create_protected_file(&file, false).unwrap());
            let error = read_trusted_in(&anchor, &file, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("directory"), "{}", error.message);
        }

        /// D-H7: a junction at the anchor is missing without the file and untrusted with it.
        #[test]
        fn a_junction_at_the_anchor_gives_missing_without_the_file_and_untrusted_with_it() {
            let dir = trusted_dir();
            let real = dir.path().join("real");
            let link = dir.path().join("link");
            acl::create_directory_with_sddl(&real, &acl::protected_sddl(true).unwrap()).unwrap();
            test_support::junction(&link, &real);
            assert_eq!(
                read_trusted_in(&link, &link.join("a.json"), 16).unwrap(),
                None
            );
            write_trusted_in(&real, &real.join("a.json"), b"x").unwrap();
            let error = read_trusted_in(&link, &link.join("a.json"), 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("not a link"), "{}", error.message);
            // The writer creates nothing through it.
            let error = write_trusted_in(&link, &link.join("b.json"), b"y").unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!real.join("b.json").exists());
        }

        /// D-H7: a loose or linked subfolder of the anchor makes the file inside untrusted.
        #[test]
        fn a_loose_or_linked_subfolder_makes_the_file_inside_untrusted() {
            let dir = trusted_dir();
            let anchor = dir.path().join("anchor");
            acl::create_directory_with_sddl(&anchor, &acl::protected_sddl(true).unwrap()).unwrap();
            let sub = anchor.join("sub");
            acl::create_directory_with_sddl(&sub, &loose_sddl()).unwrap();
            drop(acl::create_protected_file(&sub.join("a.json"), false).unwrap());
            let error = read_trusted_in(&anchor, &sub.join("a.json"), 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(error.message.contains("sub"), "{}", error.message);
            let error = write_trusted_in(&anchor, &sub.join("b.json"), b"y").unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!sub.join("b.json").exists());
            // A junction at the subfolder.
            let real = anchor.join("real");
            write_trusted_in(&anchor, &real.join("a.json"), b"z").unwrap();
            test_support::junction(&anchor.join("linked"), &real);
            let error =
                read_trusted_in(&anchor, &anchor.join("linked").join("a.json"), 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
        }

        /// D-H7: a correct chain gives the bytes.
        #[test]
        fn a_correct_chain_gives_the_bytes() {
            let dir = trusted_dir();
            let anchor = dir.path().join("anchor");
            let file = anchor.join("one").join("two").join("a.json");
            write_trusted_in(&anchor, &file, b"deep").unwrap();
            assert_eq!(
                read_trusted_in(&anchor, &file, 16).unwrap().unwrap(),
                b"deep"
            );
        }

        /// C5 (CI only): Everyone-write on the anchor, the file one level deeper in a good
        /// subfolder. Catches: a check of the last folder only (reader and `ensure_chain`).
        #[test]
        fn a_loose_anchor_above_a_good_subfolder_is_untrusted_for_all_three() {
            let dir = trusted_dir();
            let anchor = dir.path().join("anchor");
            acl::create_directory_with_sddl(&anchor, &loose_sddl()).unwrap();
            let sub = anchor.join("sub");
            acl::create_directory_with_sddl(&sub, &acl::protected_sddl(true).unwrap()).unwrap();
            let file = sub.join("a.json");
            drop(acl::create_protected_file(&file, false).unwrap());
            assert_eq!(
                read_trusted_in(&anchor, &file, 16).unwrap_err().code,
                UNTRUSTED
            );
            let new = sub.join("b.json");
            assert_eq!(
                write_trusted_in(&anchor, &new, b"y").unwrap_err().code,
                UNTRUSTED
            );
            let lock = sub.join("x.lock");
            let deadline = Instant::now() + Duration::from_secs(1);
            assert_eq!(
                open_lock_file_in(&anchor, &lock, deadline)
                    .unwrap_err()
                    .code,
                UNTRUSTED
            );
            assert!(!new.exists() && !lock.exists());
            assert!(leftovers(&sub).is_empty());
        }

        /// C5 (CI only): a junction at the anchor, the file one level deeper.
        #[test]
        fn a_junction_at_the_anchor_above_a_good_subfolder_is_untrusted_for_all_three() {
            let dir = trusted_dir();
            let real = dir.path().join("real");
            let link = dir.path().join("link");
            acl::create_directory_with_sddl(&real, &acl::protected_sddl(true).unwrap()).unwrap();
            write_trusted_in(&real, &real.join("sub").join("a.json"), b"x").unwrap();
            test_support::junction(&link, &real);
            let file = link.join("sub").join("a.json");
            assert_eq!(
                read_trusted_in(&link, &file, 16).unwrap_err().code,
                UNTRUSTED
            );
            assert_eq!(
                write_trusted_in(&link, &link.join("sub").join("b.json"), b"y")
                    .unwrap_err()
                    .code,
                UNTRUSTED
            );
            let deadline = Instant::now() + Duration::from_secs(1);
            assert_eq!(
                open_lock_file_in(&link, &link.join("sub").join("x.lock"), deadline)
                    .unwrap_err()
                    .code,
                UNTRUSTED
            );
            assert!(!real.join("sub").join("b.json").exists());
            assert!(!real.join("sub").join("x.lock").exists());
        }

        /// C6 (CI only): the writer works top-down. A junction at `anchor\linked` is refused
        /// before anything is created, so nothing appears at its target. Catches: creating the
        /// last folder first (it would be made through the junction).
        #[test]
        fn a_junction_inside_the_anchor_is_refused_before_anything_is_created() {
            let dir = trusted_dir();
            let anchor = dir.path().join("anchor");
            let target = dir.path().join("target");
            acl::create_directory_with_sddl(&anchor, &acl::protected_sddl(true).unwrap()).unwrap();
            acl::create_directory_with_sddl(&target, &acl::protected_sddl(true).unwrap()).unwrap();
            test_support::junction(&anchor.join("linked"), &target);
            let path = anchor.join("linked").join("new").join("c.json");
            let error = write_trusted_in(&anchor, &path, b"x").unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!target.join("new").exists());
            let deadline = Instant::now() + Duration::from_secs(1);
            let error =
                open_lock_file_in(&anchor, &path.with_file_name("x.lock"), deadline).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!target.join("new").exists());
        }

        /// MI-12 (CI only): a junction and a folder at the path of the exclusive create both give
        /// "exists", and nothing is created through the junction or inside the folder.
        #[test]
        fn create_new_treats_a_junction_and_a_folder_at_the_path_as_existing() {
            let dir = trusted_dir();
            let target = dir.path().join("target");
            acl::create_directory_with_sddl(&target, &acl::protected_sddl(true).unwrap()).unwrap();
            let junction = dir.path().join("key-junction");
            test_support::junction(&junction, &target);
            assert_eq!(
                create_new_trusted_in(dir.path(), &junction, b"new").unwrap(),
                Created::Exists
            );
            assert!(names(&target).is_empty(), "nothing was created through it");
            let folder = dir.path().join("key-folder");
            acl::create_directory_with_sddl(&folder, &acl::protected_sddl(true).unwrap()).unwrap();
            assert_eq!(
                create_new_trusted_in(dir.path(), &folder, b"new").unwrap(),
                Created::Exists
            );
            assert!(names(&folder).is_empty(), "nothing was created inside it");
        }

        /// D-H6 b, a real foreign owner: a folder owned by `BUILTIN\Users` is refused although
        /// its DACL is protected. Setting a foreign owner needs `SeRestorePrivilege`; without it
        /// the test prints `SKIP`, and under `REQUIRE_SANDBOX=1` (CI) it fails instead.
        #[test]
        fn a_folder_owned_by_another_principal_is_refused() {
            let dir = trusted_dir();
            let anchor = dir.path().join("foreign");
            let file = anchor.join("a.json");
            write_trusted_in(&anchor, &file, b"x").unwrap();
            assert_eq!(read_trusted_in(&anchor, &file, 16).unwrap().unwrap(), b"x");
            match test_support::set_owner(&anchor, "S-1-5-32-545") {
                Ok(true) => {}
                Ok(false) => {
                    // CI sets REQUIRE_SANDBOX: the strict test must run there (design §4).
                    assert!(
                        std::env::var_os("REQUIRE_SANDBOX").is_none(),
                        "a_folder_owned_by_another_principal_is_refused: SeRestorePrivilege \
                         cannot be enabled in this token"
                    );
                    eprintln!(
                        "SKIP a_folder_owned_by_another_principal_is_refused: \
                         SeRestorePrivilege cannot be enabled in this token"
                    );
                    return;
                }
                Err(reason) => panic!("{reason}"),
            }
            let error = read_trusted_in(&anchor, &file, 16).unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(
                error.message.contains("owned by an untrusted account"),
                "{}",
                error.message
            );
            let error = write_trusted_in(&anchor, &anchor.join("b.json"), b"y").unwrap_err();
            assert_eq!(error.code, UNTRUSTED);
            assert!(!anchor.join("b.json").exists());
        }

        #[test]
        fn the_lock_file_can_be_opened_twice_and_a_new_folder_is_checked() {
            let dir = trusted_dir();
            let lock = dir.path().join("fresh").join("x.lock");
            acl::ensure_protected_directory(lock.parent().unwrap()).unwrap();
            // Already existing is fine too (the race of two creators ends here).
            acl::ensure_protected_directory(lock.parent().unwrap()).unwrap();
            let deadline = Instant::now() + Duration::from_secs(5);
            let first =
                acl::open_lock_file(&lock, deadline, ensure_for(dir.path(), &lock)).unwrap();
            let second =
                acl::open_lock_file(&lock, deadline, ensure_for(dir.path(), &lock)).unwrap();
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

        /// n-1: nothing above the anchor is checked. The winner of a creation race on a folder
        /// above the anchor made it loose; only the anchor is judged. Catches: a verify of the
        /// folders above the anchor after a lost race. Runs on the Windows CI only.
        #[test]
        fn a_lost_race_on_a_folder_above_the_anchor_only_needs_the_folder_to_exist() {
            let user = acl::current_sid_string().unwrap();
            let loose =
                format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})(A;OICI;FW;;;WD)");
            let dir = trusted_dir();
            let above = dir.path().join("above");
            let anchor = above.join("anchor");
            acl::ensure_protected_directory_with(&anchor, |path, sddl| {
                if path == above {
                    // The other process wins and makes the outer folder loose.
                    acl::create_directory_with_sddl(path, &loose).unwrap();
                    Err(io_error(
                        path,
                        "cannot be created",
                        &std::io::Error::from(std::io::ErrorKind::AlreadyExists),
                    ))
                } else {
                    acl::create_directory_with_sddl(path, sddl)
                }
            })
            .unwrap();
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
                ensure_for(dir.path(), &lock),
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
                ensure_for(dir.path(), &lock),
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
                ensure_for(dir.path(), &lock),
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
