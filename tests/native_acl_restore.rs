//! `ww sandbox remove-workspace-profiles` also takes back the ACL and Low integrity label that
//! `create-workspace` set, but only when they are exactly the ones it set.
#![cfg(windows)]
use std::{path::Path, process::Command};
use werk_worker::runtime::{AclRestore, Sandbox, Workspace};

/// SDDL of the object including its mandatory label, as written by `icacls /save`
/// (UTF-16 text, the second line of the file).
fn sddl(path: &Path) -> String {
    let save = tempfile::NamedTempFile::new().unwrap();
    let out = Command::new("icacls")
        .arg(path)
        .arg("/save")
        .arg(save.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let bytes = std::fs::read(save.path()).unwrap();
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Removes the AppContainer profiles even when an assertion fails before the test did.
struct Profiles(Option<Workspace>);
impl Drop for Profiles {
    fn drop(&mut self) {
        if let Some(workspace) = self.0.take() {
            let _ = Sandbox::default().remove_native_workspace_profiles(&workspace);
        }
    }
}

#[tokio::test]
async fn acl_and_label_are_restored_when_unchanged_and_left_when_modified() {
    for tampered in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("workspace");
        let sandbox = Sandbox::default();
        let workspace = sandbox.create_native_workspace(&path).await.unwrap();
        let guard = Profiles(Some(workspace));
        let workspace_ref = guard.0.as_ref().unwrap();
        std::fs::write(path.join("child.txt"), "user file").unwrap();
        let before = sddl(&path);
        assert!(before.contains("D:P"), "{before}");
        assert!(before.contains(";;;LW)"), "{before}");
        if tampered {
            // Someone else changed the DACL since create-workspace.
            let status = Command::new("icacls")
                .arg(&path)
                .args(["/grant", "*S-1-5-32-545:(R)"])
                .output()
                .unwrap();
            assert!(status.status.success(), "{status:?}");
        }
        let restore = sandbox
            .remove_native_workspace_profiles_and_acl(workspace_ref)
            .unwrap();
        let after = sddl(&path);
        if tampered {
            assert!(matches!(restore, AclRestore::Left(_)), "{restore:?}");
            assert!(after.contains("D:P") && after.contains(";;;LW)"), "{after}");
        } else {
            assert_eq!(restore, AclRestore::Restored);
            assert!(!after.contains("D:P"), "{after}");
            assert!(!after.contains(";;;LW)"), "{after}");
            let child = sddl(&path.join("child.txt"));
            assert!(!child.contains(";;;LW)"), "{child}");
        }
        // The profiles are gone either way; the workspace itself is untouched.
        assert!(path.join("child.txt").exists());
        drop(Workspace::open(&path).await.unwrap());
        drop(guard);
    }
}
