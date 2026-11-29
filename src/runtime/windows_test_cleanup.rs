//! Test-only: temporary folders that always disappear, even when a test left links or
//! restrictive permissions inside them.
//!
//! `tempfile::TempDir` removes its tree silently and gives up on the first failure. Tests that
//! plant a junction with a locked-down DACL (no DELETE for the owner) or that strip the owner's
//! rights from a folder therefore leaked the whole tree on every run. [`ScratchDir`] first gives
//! the owner its rights back on every object, entry by entry and never through a reparse point,
//! removes links as links, and only then lets `TempDir` do its normal removal.
use super::attach::is_link;
use super::{
    DACL_SECURITY_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL, SetKernelObjectSecurity,
    WRITE_DAC, current_sid, descriptor,
};
use std::fs::OpenOptions;
use std::os::windows::{
    fs::{MetadataExt, OpenOptionsExt},
    io::AsRawHandle,
};
use std::path::Path;

/// A temporary folder that is scrubbed before it is removed.
pub(crate) struct ScratchDir {
    // `ScratchDir::drop` runs before this field is dropped, so the scrub happens before TempDir removes the root.
    inner: tempfile::TempDir,
}

/// `tempfile::tempdir()` with the scrubbing teardown. Runs on drop, so also when a test panics.
pub(crate) fn scratch_dir() -> ScratchDir {
    behave_like_an_ordinary_user();
    ScratchDir {
        inner: tempfile::tempdir().unwrap(),
    }
}

/// Makes this test process act like the ordinary user the product is written for, once.
///
/// A full administrator that is not split by UAC (the GitHub `windows-2022` runner) differs from a
/// user in two ways that change what the fixtures prove. New objects get the owner
/// BUILTIN\Administrators (the default owner of the token) instead of the user, so every
/// "only folders you own can be attached" check refuses them; and the product turns on
/// SeBackupPrivilege/SeRestorePrivilege while it works, which lets the process open objects
/// whose access list denies it, so a test that seals an object sees it open. In production the
/// user creates the folders unelevated, and only the provisioning helper runs elevated.
///
/// So the default owner of the process token becomes the token's own user, and the two
/// privileges are removed from it for good. Unelevated this changes nothing: the default owner
/// already is the user and the privileges are not held (removing them is then a no-op).
fn behave_like_an_ordinary_user() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| unsafe {
        use std::mem::{size_of, zeroed};
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::{
            Foundation::CloseHandle,
            Security::{
                AdjustTokenPrivileges, GetTokenInformation, LookupPrivilegeValueW,
                SE_PRIVILEGE_REMOVED, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
                TOKEN_ADJUST_PRIVILEGES, TOKEN_OWNER, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER,
                TokenOwner, TokenUser,
            },
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        };
        let mut token = null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_PRIVILEGES,
            &mut token,
        ) == 0
        {
            return;
        }
        let mut bytes = 0;
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut bytes);
        if bytes != 0 && bytes <= 65536 {
            let mut storage = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
            if GetTokenInformation(
                token,
                TokenUser,
                storage.as_mut_ptr().cast(),
                bytes,
                &mut bytes,
            ) != 0
            {
                let user = &*storage.as_ptr().cast::<TOKEN_USER>();
                let owner = TOKEN_OWNER {
                    Owner: user.User.Sid,
                };
                SetTokenInformation(
                    token,
                    TokenOwner,
                    (&owner as *const TOKEN_OWNER).cast(),
                    size_of::<TOKEN_OWNER>() as u32,
                );
            }
        }
        for name in ["SeRestorePrivilege", "SeBackupPrivilege"] {
            let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            let mut privileges: TOKEN_PRIVILEGES = zeroed();
            privileges.PrivilegeCount = 1;
            privileges.Privileges[0].Attributes = SE_PRIVILEGE_REMOVED;
            if LookupPrivilegeValueW(null(), wide.as_ptr(), &mut privileges.Privileges[0].Luid) != 0
            {
                AdjustTokenPrivileges(token, 0, &privileges, 0, null_mut(), null_mut());
            }
        }
        CloseHandle(token);
    });
}

impl ScratchDir {
    pub(crate) fn path(&self) -> &Path {
        self.inner.path()
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        force_remove_contents(self.inner.path());
        // The inner TempDir removes the (now empty) root when it drops after this.
    }
}

/// Gives the current user full control of one object, opened as itself (a link is never
/// followed). The owner holds WRITE_DAC implicitly, so this works whatever the DACL says.
fn restore_owner_access(path: &Path) {
    let Ok(host) = current_sid() else {
        return;
    };
    let Ok(sd) = descriptor(&format!("D:(A;OICI;FA;;;{host})")) else {
        icacls_reset(path);
        return;
    };
    // READ_CONTROL and WRITE_DAC only: the owner has both implicitly, while WRITE_OWNER and
    // FILE_READ_ATTRIBUTES (what open_object asks for) it does not. Opened as the object itself, so a link is never followed.
    let Ok(file) = OpenOptions::new()
        .access_mode(READ_CONTROL | WRITE_DAC)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    else {
        icacls_reset(path);
        return;
    };
    unsafe { SetKernelObjectSecurity(file.as_raw_handle(), DACL_SECURITY_INFORMATION, sd.0) };
}

/// Fallback when the object cannot be opened for WRITE_DAC directly (some restricted tokens do
/// not get the owner's implicit rights): `icacls /reset /L` resets the object itself to its
/// inherited permissions and, with /L, never follows a link.
fn icacls_reset(path: &Path) {
    let _ = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(["/reset", "/L", "/Q"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

/// Removes everything below `dir` without ever entering a reparse point: a link is made
/// deletable itself and removed as a link, so its target is never read or changed.
pub(crate) fn force_remove_contents(dir: &Path) {
    restore_owner_access(dir);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        restore_owner_access(&path);
        if is_link(metadata.file_attributes()) {
            // A directory link (junction or directory symlink) goes by remove_dir, a file
            // link by remove_file; neither follows it.
            if std::fs::remove_dir(&path).is_err() {
                let _ = std::fs::remove_file(&path);
            }
        } else if metadata.is_dir() {
            force_remove_contents(&path);
            let _ = std::fs::remove_dir(&path);
        } else {
            let mut permissions = metadata.permissions();
            if permissions.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                permissions.set_readonly(false);
                let _ = std::fs::set_permissions(&path, permissions);
            }
            let _ = std::fs::remove_file(&path);
        }
    }
}
