//! The one async pair for the files of the trusted configuration folder that the CLI reads and
//! writes (`config.json`, `connections/*`, `workspace-access/*`, `ui.json`; design D-H4). Both
//! functions call the blocking `trusted_file` readers and writers on the blocking pool, so the
//! async callers never block a worker thread. A task that did not finish is an `io_error`; it never
//! panics and never reads as "missing".
//!
//! Callers pass the **anchor** (`<config root>/werkworker`, from [`config_anchor`]) and the file
//! below it. The `trusted_file` error is returned unchanged: its code and its message, which names
//! the file or folder and, where one exists, the command that fixes it (design D-H14), are what
//! the user sees.
use serde::Serialize;
use std::path::{Path, PathBuf};
use werk_worker::{Result, WorkerError, trusted_file};

/// The most a file of the configuration folder may hold (64 KiB, as the readers of these files
/// have always allowed).
pub(crate) const MAX_BYTES: u64 = 65_536;

/// The anchor `<config root>/werkworker`: the one function for every caller of the bin.
pub(crate) fn config_anchor() -> Result<PathBuf> {
    werk_worker::user_dirs::config_anchor()
        .path
        .ok_or_else(|| WorkerError::new("config_path", "No user configuration directory available"))
}

fn unfinished(path: &Path) -> WorkerError {
    WorkerError::new(
        "io_error",
        format!(
            "The access to {} did not finish; it was not used",
            path.display()
        ),
    )
}

/// Reads `path` below `anchor` with the trusted reader, at most `max` bytes. `Ok(None)` only when
/// the file does not exist; a file that fails the rule, is too large or cannot be read is an error.
pub(crate) async fn read(anchor: &Path, path: &Path, max: u64) -> Result<Option<Vec<u8>>> {
    let (anchor_owned, path_owned) = (anchor.to_path_buf(), path.to_path_buf());
    tokio::task::spawn_blocking(move || {
        trusted_file::read_trusted_in(&anchor_owned, &path_owned, max)
    })
    .await
    .map_err(|_| unfinished(path))?
}

/// Writes `bytes` to `path` below `anchor` with the trusted writer (a private temporary file, then
/// an atomic rename over the target; every folder of the chain is created private or checked
/// first).
pub(crate) async fn write(anchor: &Path, path: &Path, bytes: Vec<u8>) -> Result<()> {
    let (anchor_owned, path_owned) = (anchor.to_path_buf(), path.to_path_buf());
    tokio::task::spawn_blocking(move || {
        trusted_file::write_trusted_in(&anchor_owned, &path_owned, &bytes)
    })
    .await
    .map_err(|_| unfinished(path))?
}

/// [`write`] of `value` as pretty JSON.
pub(crate) async fn write_json(anchor: &Path, path: &Path, value: &impl Serialize) -> Result<()> {
    write(anchor, path, serde_json::to_vec_pretty(value)?).await
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A 0700 anchor holding `a.json` (0600).
    fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("werkworker");
        std::fs::create_dir(&anchor).unwrap();
        mode(&anchor, 0o700);
        let file = anchor.join("a.json");
        std::fs::write(&file, b"{}").unwrap();
        mode(&file, 0o600);
        (dir, anchor, file)
    }

    /// Callers pass the message of `trusted_file` through unchanged (design D-H14): the same
    /// code and the same text, one family after the other.
    #[tokio::test]
    async fn the_message_of_trusted_file_is_passed_through_unchanged() {
        let (_dir, anchor, file) = fixture();
        let direct = |anchor: &Path, file: &Path| {
            trusted_file::read_trusted_in(anchor, file, MAX_BYTES).unwrap_err()
        };
        let through = |anchor: PathBuf, file: PathBuf| async move {
            read(&anchor, &file, MAX_BYTES).await.unwrap_err()
        };
        // Mode of the file.
        mode(&file, 0o666);
        let (a, b) = (
            direct(&anchor, &file),
            through(anchor.clone(), file.clone()).await,
        );
        assert_eq!((&a.code, &a.message), (&b.code, &b.message));
        assert!(
            b.message
                .contains(&format!("chmod go-w '{}'", file.display()))
        );
        mode(&file, 0o600);
        // Mode of the folder.
        mode(&anchor, 0o775);
        let (a, b) = (
            direct(&anchor, &file),
            through(anchor.clone(), file.clone()).await,
        );
        assert_eq!((&a.code, &a.message), (&b.code, &b.message));
        assert!(b.message.ends_with(&format!(
            "run: find '{}' -type d -exec chmod go-w {{}} +",
            anchor.display()
        )));
        mode(&anchor, 0o700);
        // A link.
        let real = anchor.join("real.json");
        std::fs::rename(&file, &real).unwrap();
        symlink(&real, &file).unwrap();
        let (a, b) = (
            direct(&anchor, &file),
            through(anchor.clone(), file.clone()).await,
        );
        assert_eq!((&a.code, &a.message), (&b.code, &b.message));
        assert!(b.message.contains("is a link"));
        // Too large.
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, vec![b' '; 70_000]).unwrap();
        mode(&file, 0o600);
        let b = through(anchor.clone(), file.clone()).await;
        assert_eq!(b.code, "trusted_file_too_large");
    }

    /// The macOS ACL family: the message ends with `chmod -N '<path>'` (after the content
    /// sentence for a file), passed through unchanged. The fixture's entry is removed again.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn an_acl_fault_passes_through_with_its_fix() {
        struct Cleared(PathBuf);
        impl Drop for Cleared {
            fn drop(&mut self) {
                let _ = std::process::Command::new("/bin/chmod")
                    .arg("-N")
                    .arg(&self.0)
                    .status();
            }
        }
        let (_dir, anchor, file) = fixture();
        let _cleared = Cleared(file.clone());
        let added = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow write"])
            .arg(&file)
            .output()
            .unwrap();
        assert!(added.status.success(), "{added:?}");
        let direct = trusted_file::read_trusted_in(&anchor, &file, MAX_BYTES).unwrap_err();
        let through = read(&anchor, &file, MAX_BYTES).await.unwrap_err();
        assert_eq!(
            (&direct.code, &direct.message),
            (&through.code, &through.message)
        );
        assert!(
            through
                .message
                .ends_with(&format!("then run: chmod -N '{}'", file.display())),
            "{}",
            through.message
        );
    }
}
