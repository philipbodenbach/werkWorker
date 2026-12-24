//! macOS extended ACLs for the trusted-file folder rule (design D-H6 c, F-11).
//!
//! macOS evaluates the allow entries of an extended ACL before the mode bits, so a file with
//! mode 0600 can still be writable by another account through its own ACL, and a folder's
//! `file_inherit` or `directory_inherit` entry is copied into every new file or folder in it.
//!
//! - [`check_fd`] refuses an object whose ACL lets anyone but this user or root write it.
//! - [`create_private_file`], [`create_private_folder`] and [`open_lock_file`] create what
//!   `trusted_file` creates **atomically without inherited entries**: the new object is made with
//!   `openx_np` / `mkdirx_np` and an initial security descriptor that holds the mode and an empty
//!   ACL with `ACL_FLAG_NO_INHERIT`, so the kernel (`kauth_acl_inherit`) skips the inheritance.
//!   There is no window in which another account can open a new file through an inherited entry.
//!   A new object is checked on its descriptor right after it was made; if that fails it is
//!   removed again (fail closed).
//! - [`clear_fd`] gives an existing lock file of this user an empty ACL: it holds no authority,
//!   but an inherited `read` entry would let another account `flock` it.
//!
//! The functions come from libSystem and are declared here by hand. Every constant is copied
//! from the SDK headers, with the line it comes from:
//! `/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/acl.h` (`acl.h`),
//! `.../usr/include/membership.h` (`membership.h`), `.../usr/include/sys/fcntl.h` (`fcntl.h`) and
//! `.../usr/include/sys/stat.h` (`stat.h`).
use super::Kind;
use std::ffi::{CString, c_char, c_int, c_void};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

type Acl = *mut c_void;
type Entry = *mut c_void;
type Permset = *mut c_void;
type Flagset = *mut c_void;
type Filesec = *mut c_void;

unsafe extern "C" {
    fn acl_init(count: c_int) -> Acl;
    fn acl_free(object: *mut c_void) -> c_int;
    fn acl_get_fd_np(fd: c_int, acl_type: c_int) -> Acl;
    fn acl_set_fd_np(fd: c_int, acl: Acl, acl_type: c_int) -> c_int;
    fn acl_get_entry(acl: Acl, entry_id: c_int, entry: *mut Entry) -> c_int;
    fn acl_get_tag_type(entry: Entry, tag: *mut c_int) -> c_int;
    fn acl_get_permset(entry: Entry, permset: *mut Permset) -> c_int;
    fn acl_get_perm_np(permset: Permset, perm: c_int) -> c_int;
    /// `acl.h:185`.
    fn acl_get_flagset_np(object: *mut c_void, flagset: *mut Flagset) -> c_int;
    fn acl_get_flag_np(flagset: Flagset, flag: c_int) -> c_int;
    /// `acl.h:181`.
    fn acl_add_flag_np(flagset: Flagset, flag: c_int) -> c_int;
    /// `acl.h:186`.
    fn acl_set_flagset_np(object: *mut c_void, flagset: Flagset) -> c_int;
    fn acl_get_qualifier(entry: Entry) -> *mut c_void;
    fn mbr_uuid_to_id(uuid: *const u8, id: *mut u32, id_type: *mut c_int) -> c_int;
    /// `fcntl.h:636`.
    fn filesec_init() -> Filesec;
    /// `fcntl.h:638`.
    fn filesec_free(fsec: Filesec);
    /// `fcntl.h:641`.
    fn filesec_set_property(fsec: Filesec, property: c_int, value: *const c_void) -> c_int;
    /// `fcntl.h:627`: `int openx_np(const char *, int, filesec_t)`. The mode of a new file comes
    /// from `FILESEC_MODE` of the filesec, not from an argument.
    fn openx_np(path: *const c_char, flags: c_int, fsec: Filesec) -> c_int;
    /// `stat.h:426`: `int mkdirx_np(const char *, filesec_t)`.
    fn mkdirx_np(path: *const c_char, fsec: Filesec) -> c_int;
}

/// `acl.h:102`: `ACL_TYPE_EXTENDED = 0x00000100`.
const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
/// `acl.h:119`: `ACL_FIRST_ENTRY = 0`.
const ACL_FIRST_ENTRY: c_int = 0;
/// `acl.h:120`: `ACL_NEXT_ENTRY = -1`.
const ACL_NEXT_ENTRY: c_int = -1;
/// `acl.h:96`: `ACL_EXTENDED_ALLOW = __DARWIN_ACL_EXTENDED_ALLOW` (`acl.h:52`: 1).
const ACL_EXTENDED_ALLOW: c_int = 1;
/// `acl.h:97`: `ACL_EXTENDED_DENY = __DARWIN_ACL_EXTENDED_DENY` (`acl.h:53`: 2).
const ACL_EXTENDED_DENY: c_int = 2;
/// `acl.h:132`: `ACL_ENTRY_ONLY_INHERIT = __DARWIN_ACL_ENTRY_ONLY_INHERIT` (`acl.h:59`: 1<<8).
/// The entry does not apply to the object itself. `ACL_ENTRY_INHERITED` (`acl.h:55`, 1<<4)
/// entries do apply and are checked like any other.
const ACL_ENTRY_ONLY_INHERIT: c_int = 1 << 8;
/// `acl.h:127`: `ACL_FLAG_NO_INHERIT = __DARWIN_ACL_FLAG_NO_INHERIT` (`acl.h:60`: 1<<17). On the
/// ACL itself: nothing is inherited into the object from its parent folder.
const ACL_FLAG_NO_INHERIT: c_int = 1 << 17;
/// `fcntl.h:605`: `FILESEC_MODE = 4` (a `mode_t`).
const FILESEC_MODE: c_int = 4;
/// `fcntl.h:606`: `FILESEC_ACL = 5` (an `acl_t`).
const FILESEC_ACL: c_int = 5;
/// `membership.h:34`: `ID_TYPE_UID 0`.
const ID_TYPE_UID: c_int = 0;
/// `membership.h:41`: `ID_TYPE_GID 1`.
const ID_TYPE_GID: c_int = 1;

/// The rights that let a principal change the object, its content, its attributes or its
/// protection (design D-H6 c), each with the `__DARWIN_` line of `acl.h`. `ACL_ADD_FILE` and
/// `ACL_ADD_SUBDIRECTORY` are the same bits as `ACL_WRITE_DATA` and `ACL_APPEND_DATA`.
const WRITE_RIGHTS: [(&str, c_int); 8] = [
    ("write data / add file", 1 << 2),          // acl.h:35-36
    ("delete", 1 << 4),                         // acl.h:39
    ("append data / add subdirectory", 1 << 5), // acl.h:40-41
    ("delete child", 1 << 6),                   // acl.h:42
    ("write attributes", 1 << 8),               // acl.h:44
    ("write extended attributes", 1 << 10),     // acl.h:46
    ("write security", 1 << 12),                // acl.h:48
    ("change owner", 1 << 13),                  // acl.h:49
];

/// More entries than the kernel format holds (`acl.h:69`: `ACL_MAX_ENTRIES 128`): a bound for
/// the loop, so a broken answer cannot spin.
const ENTRY_LIMIT: usize = 1024;

/// Frees an object that libSystem allocated (`acl_t`, a qualifier).
struct Freed(*mut c_void);
impl Drop for Freed {
    fn drop(&mut self) {
        // SAFETY: the pointer came from acl_get_fd_np, acl_init or acl_get_qualifier, which the
        // caller has not freed; acl_free accepts all three.
        unsafe {
            acl_free(self.0);
        }
    }
}

fn last_error() -> std::io::Error {
    std::io::Error::last_os_error()
}

fn uuid_text(uuid: &[u8; 16]) -> String {
    let hex: String = uuid.iter().map(|byte| format!("{byte:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Whether a principal that an entry names may hold a write right: only a **user** that is this
/// user (`euid`) or root. Every group passes nothing (`everyone`, `staff`, `admin`, any other),
/// and so does a qualifier that cannot be resolved. `None` when it may, else the principal as
/// the message names it. Pure, so the decision is tested without a file system.
fn refused_principal(
    resolved: bool,
    id_type: c_int,
    id: u32,
    euid: u32,
    uuid: &[u8; 16],
) -> Option<String> {
    match (resolved, id_type) {
        (true, ID_TYPE_UID) if id == euid || id == 0 => None,
        (true, ID_TYPE_UID) => Some(format!("uid {id}")),
        (true, ID_TYPE_GID) => Some(format!("gid {id}")),
        _ => Some(format!("{} (not resolvable)", uuid_text(uuid))),
    }
}

/// Refuses an object (a file or a folder, by descriptor) whose extended ACL lets anyone but this
/// user or root write it. `Ok` when there is no ACL. The error text names the object, the
/// principal and the fix (`chmod -N '<path>'`, with the content sentence for a file);
/// "trust cannot be established" (a failing call, an unresolvable qualifier) is an error too.
///
/// Only allow entries matter. An entry that is only inherited (`ACL_ENTRY_ONLY_INHERIT`) does
/// not apply to the object itself and is skipped; an inherited entry that applies is checked.
pub(super) fn check_fd(fd: RawFd, path: &Path, kind: Kind, euid: u32) -> Result<(), String> {
    let fixed =
        |base: String| super::with_fix(kind, &base, super::Who::You, &super::acl_command(path));
    // SAFETY: plain call with a descriptor that the caller keeps open.
    let acl = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = last_error();
        // ENOENT is how libSystem says "no extended ACL".
        return if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(fixed(format!(
                "{} has an access list that cannot be read ({error}), so it cannot be trusted",
                path.display()
            )))
        };
    }
    let _acl = Freed(acl);
    let mut entry_id = ACL_FIRST_ENTRY;
    for _ in 0..ENTRY_LIMIT {
        let mut entry: Entry = std::ptr::null_mut();
        // SAFETY: `acl` is a live acl_t; `entry` is a valid out pointer.
        if unsafe { acl_get_entry(acl, entry_id, &mut entry) } != 0 {
            // libSystem ends the list with EINVAL; any other failure means no trust.
            return match last_error().raw_os_error() {
                Some(libc::EINVAL) => Ok(()),
                _ => Err(fixed(format!(
                    "{} has an access list that cannot be read, so it cannot be trusted",
                    path.display()
                ))),
            };
        }
        entry_id = ACL_NEXT_ENTRY;
        let cannot_read = || {
            fixed(format!(
                "{} has an access entry that cannot be read, so it cannot be trusted",
                path.display()
            ))
        };
        let mut tag: c_int = 0;
        // SAFETY: `entry` came from acl_get_entry and `tag` is a valid out pointer.
        if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 {
            return Err(cannot_read());
        }
        match tag {
            ACL_EXTENDED_DENY => continue,
            ACL_EXTENDED_ALLOW => {}
            _ => return Err(cannot_read()),
        }
        let mut flags: Flagset = std::ptr::null_mut();
        // SAFETY: an entry is a valid object for acl_get_flagset_np; `flags` is an out pointer.
        if unsafe { acl_get_flagset_np(entry, &mut flags) } != 0 {
            return Err(cannot_read());
        }
        // SAFETY: `flags` came from acl_get_flagset_np.
        match unsafe { acl_get_flag_np(flags, ACL_ENTRY_ONLY_INHERIT) } {
            0 => {}
            1 => continue,
            _ => return Err(cannot_read()),
        }
        let mut permset: Permset = std::ptr::null_mut();
        // SAFETY: `entry` came from acl_get_entry and `permset` is an out pointer.
        if unsafe { acl_get_permset(entry, &mut permset) } != 0 {
            return Err(cannot_read());
        }
        let mut write = None;
        for (name, perm) in WRITE_RIGHTS {
            // SAFETY: `permset` came from acl_get_permset.
            match unsafe { acl_get_perm_np(permset, perm) } {
                0 => {}
                1 => {
                    write = Some(name);
                    break;
                }
                _ => return Err(cannot_read()),
            }
        }
        let Some(right) = write else {
            continue;
        };
        // SAFETY: `entry` came from acl_get_entry; the result is freed below.
        let qualifier = unsafe { acl_get_qualifier(entry) };
        if qualifier.is_null() {
            return Err(cannot_read());
        }
        let _qualifier = Freed(qualifier);
        // SAFETY: a qualifier of an extended entry is a 16-byte uuid_t (guid_t).
        let uuid: [u8; 16] = unsafe { std::ptr::read_unaligned(qualifier.cast::<[u8; 16]>()) };
        let (mut id, mut id_type) = (0u32, -1 as c_int);
        // SAFETY: `uuid` is 16 bytes; both out pointers are valid.
        let resolved = unsafe { mbr_uuid_to_id(uuid.as_ptr(), &mut id, &mut id_type) } == 0;
        if let Some(principal) = refused_principal(resolved, id_type, id, euid, &uuid) {
            return Err(fixed(format!(
                "{} has an access entry that lets {principal} write it ({right}); only you and \
                 root may",
                path.display()
            )));
        }
    }
    Err(fixed(format!(
        "{} has more access entries than the system allows, so it cannot be trusted",
        path.display()
    )))
}

/// Gives the file an empty extended ACL. Used for an existing lock file of this user that carries
/// entries (a new object is created without any, see the module doc).
pub(super) fn clear_fd(fd: RawFd) -> std::io::Result<()> {
    // SAFETY: acl_init has no preconditions; the result is checked and freed below.
    let empty = unsafe { acl_init(0) };
    if empty.is_null() {
        return Err(last_error());
    }
    let _empty = Freed(empty);
    // SAFETY: `empty` is a live acl_t and the descriptor is open for the caller.
    if unsafe { acl_set_fd_np(fd, empty, ACL_TYPE_EXTENDED) } != 0 {
        return Err(last_error());
    }
    Ok(())
}

/// The initial security descriptor of a new object: its mode and an empty ACL that is flagged
/// `ACL_FLAG_NO_INHERIT`. Frees both on drop.
struct Initial {
    fsec: Filesec,
    acl: Acl,
}

impl Initial {
    fn new(mode: libc::mode_t) -> std::io::Result<Self> {
        // SAFETY: filesec_init has no preconditions; a null result is an error.
        let fsec = unsafe { filesec_init() };
        if fsec.is_null() {
            return Err(last_error());
        }
        // From here on `Drop` frees what exists.
        let mut initial = Initial {
            fsec,
            acl: std::ptr::null_mut(),
        };
        // SAFETY: `fsec` is live; `mode` outlives the call, which copies it.
        if unsafe { filesec_set_property(fsec, FILESEC_MODE, (&raw const mode).cast()) } != 0 {
            return Err(last_error());
        }
        // SAFETY: acl_init has no preconditions; a null result is an error.
        let acl = unsafe { acl_init(0) };
        if acl.is_null() {
            return Err(last_error());
        }
        initial.acl = acl;
        let mut flags: Flagset = std::ptr::null_mut();
        // SAFETY: `acl` is a live acl_t (the ACL's own flagset, not an entry's); `flags` is an
        // out pointer that acl_add_flag_np and acl_set_flagset_np take back.
        let flagged = unsafe {
            acl_get_flagset_np(acl, &mut flags) == 0
                && acl_add_flag_np(flags, ACL_FLAG_NO_INHERIT) == 0
                && acl_set_flagset_np(acl, flags) == 0
        };
        if !flagged {
            return Err(last_error());
        }
        // SAFETY: `fsec` and `acl` are live; the filesec copies the ACL.
        if unsafe { filesec_set_property(fsec, FILESEC_ACL, (&raw const acl).cast()) } != 0 {
            return Err(last_error());
        }
        Ok(initial)
    }
}

impl Drop for Initial {
    fn drop(&mut self) {
        // SAFETY: both were allocated by libSystem and are freed once, here.
        unsafe {
            if !self.acl.is_null() {
                acl_free(self.acl);
            }
            filesec_free(self.fsec);
        }
    }
}

fn c_path(path: &Path) -> std::io::Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))
}

/// Checks a just-created object on its descriptor; when it fails the object is removed again
/// (a file or an empty folder, by `kind`) and the failure is an `io::Error` (fail closed).
fn verify_new(fd: RawFd, path: &Path, kind: Kind) -> std::io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    check_fd(fd, path, kind, euid).map_err(|message| {
        let _ = match kind {
            Kind::File => std::fs::remove_file(path),
            Kind::Folder => std::fs::remove_dir(path),
        };
        std::io::Error::other(message)
    })
}

/// Creates a new file (never replacing anything, never through a link) with mode 0600 and no ACL
/// entries, atomically. `access` is `O_WRONLY` or `O_RDWR`. The new file is checked on its
/// descriptor; a file that fails is removed.
pub(super) fn create_private_file(path: &Path, access: c_int) -> std::io::Result<std::fs::File> {
    let name = c_path(path)?;
    let initial = Initial::new(0o600)?;
    let flags = access | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name` is a NUL-terminated path and `initial.fsec` is a live filesec.
    let fd = unsafe { openx_np(name.as_ptr(), flags, initial.fsec) };
    if fd < 0 {
        return Err(last_error());
    }
    // SAFETY: `fd` is a descriptor that this call just opened and nothing else owns.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    verify_new(file.as_raw_fd(), path, Kind::File)?;
    Ok(file)
}

/// Creates one folder with mode 0700 and no ACL entries, atomically (`mkdirx_np`). The new folder
/// is checked on its descriptor; a folder that fails is removed. An existing path is
/// `AlreadyExists`, as with `mkdir`. Returns the handle that was opened and checked, so the caller
/// can judge the folder on it without a second look.
pub(super) fn create_private_folder(path: &Path) -> std::io::Result<std::fs::File> {
    let name = c_path(path)?;
    let initial = Initial::new(0o700)?;
    // SAFETY: `name` is a NUL-terminated path and `initial.fsec` is a live filesec.
    if unsafe { mkdirx_np(name.as_ptr(), initial.fsec) } != 0 {
        return Err(last_error());
    }
    let folder = match super::open_folder(path) {
        Ok(folder) => folder,
        Err(e) => {
            // Tidied away already: nothing is left. Anything else leaves the new folder behind.
            if e.kind() != std::io::ErrorKind::NotFound {
                let _ = std::fs::remove_dir(path);
            }
            return Err(e);
        }
    };
    verify_new(folder.as_raw_fd(), path, Kind::Folder)?;
    Ok(folder)
}

/// The open of a lock file: a missing file is created private without entries (atomically); an
/// existing one is opened without following a link, and when this user owns it and it carries
/// extended entries they are removed (see the module doc). Never truncates.
pub(super) fn open_lock_file(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::MetadataExt;
    match create_private_file(path, libc::O_RDWR) {
        Ok(file) => return Ok(file),
        Err(e) if e.raw_os_error() == Some(libc::EEXIST) => {}
        Err(e) => return Err(e),
    }
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?
    };
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if file.metadata()?.uid() == euid {
        clear_fd(file.as_raw_fd())?;
    }
    Ok(file)
}

/// The number of entries of the extended ACL of an open object (test helper: 0 when there is
/// none).
#[cfg(test)]
pub(super) fn entry_count(fd: RawFd) -> usize {
    // SAFETY: plain call with a descriptor that the caller keeps open.
    let acl = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        assert_eq!(last_error().raw_os_error(), Some(libc::ENOENT));
        return 0;
    }
    let _acl = Freed(acl);
    let mut count = 0;
    let mut entry_id = ACL_FIRST_ENTRY;
    loop {
        let mut entry: Entry = std::ptr::null_mut();
        // SAFETY: `acl` is a live acl_t; `entry` is a valid out pointer.
        if unsafe { acl_get_entry(acl, entry_id, &mut entry) } != 0 {
            return count;
        }
        entry_id = ACL_NEXT_ENTRY;
        count += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// n8: the qualifier decision as a pure function.
    #[test]
    fn the_qualifier_decision_is_a_pure_table() {
        let uuid = [0xABu8; 16];
        let euid = 501;
        // This user and root pass, as users.
        assert_eq!(
            refused_principal(true, ID_TYPE_UID, euid, euid, &uuid),
            None
        );
        assert_eq!(refused_principal(true, ID_TYPE_UID, 0, euid, &uuid), None);
        // Another user does not.
        assert_eq!(
            refused_principal(true, ID_TYPE_UID, 502, euid, &uuid).as_deref(),
            Some("uid 502")
        );
        // A group never passes, not even one whose id equals the euid or 0.
        for gid in [0, euid, 20, 80] {
            assert_eq!(
                refused_principal(true, ID_TYPE_GID, gid, euid, &uuid),
                Some(format!("gid {gid}"))
            );
        }
        // An unresolvable qualifier, or a type that is neither user nor group, never passes.
        for (resolved, id_type) in [(false, -1), (false, ID_TYPE_UID), (true, 7), (true, -1)] {
            let text = refused_principal(resolved, id_type, euid, euid, &uuid).unwrap();
            assert!(text.contains("not resolvable"), "{text}");
            assert!(
                text.contains("ABABABAB-ABAB-ABAB-ABAB-ABABABABABAB"),
                "{text}"
            );
        }
    }
}
