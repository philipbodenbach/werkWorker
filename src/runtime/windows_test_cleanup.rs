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
    ScratchDir {
        inner: tempfile::tempdir().unwrap(),
    }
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
