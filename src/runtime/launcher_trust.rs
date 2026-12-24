//! The trust check of the bubblewrap launcher (design D-H15).
//!
//! The launcher runs on the host before any isolation. If another account can replace it, that
//! account gets code execution as this user and a sandbox bypass nobody notices. So before ww
//! executes a launcher, whatever its source (detection, `--bubblewrap`, a library caller), the
//! canonical file and every folder from its anchor down to it must be owned by this user or
//! root and not writable by group or others.
//!
//! The anchor is `<data_home>/werk-worker` for a launcher that lies inside it (the hand install
//! of `docs/setup.md`); the canonical path must then stay inside it. For any other launcher
//! (`/usr/bin/bwrap`) the anchor is the file's own folder. Folders above the anchor are not
//! checked: a principal that can write there is outside the threat model (design D-H6).
use crate::core::*;
use crate::trusted_file::{self, Kind, ModeFault};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// What a launcher file needs after a fault. The file is never made trusted by a plain `chmod`:
/// it may already have been replaced.
const REINSTALL: &str = "Another account may have replaced it. Reinstall bubblewrap as \
                         docs/setup.md describes, then make sure the file is not writable by \
                         group or others.";

/// The canonical path of `configured` when it passes the check. The one function every
/// execution of the launcher goes through; the caller runs the returned path.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(super) fn trusted_launcher(configured: &Path) -> Result<PathBuf> {
    let anchor = crate::user_dirs::data_home().join("werk-worker");
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    check(configured, anchor.as_deref(), euid)
}

fn unavailable(message: impl Into<String>) -> WorkerError {
    WorkerError::new("sandbox_unavailable", message)
}

fn refuse(configured: &Path, detail: &str) -> WorkerError {
    unavailable(format!(
        "Bubblewrap launcher {} is not trusted: {detail}",
        configured.display()
    ))
}

/// [`trusted_launcher`] with the data anchor (`<data_home>/werk-worker`) and the effective user
/// given, so that tests can use temp folders and other owners.
fn check(configured: &Path, data_anchor: Option<&Path>, euid: u32) -> Result<PathBuf> {
    if !configured.is_absolute() {
        return Err(unavailable(
            "Bubblewrap must be a trusted absolute executable path",
        ));
    }
    let canonical = std::fs::canonicalize(configured).map_err(|_| {
        unavailable("Configured Bubblewrap launcher is unavailable; no host fallback")
    })?;
    let folder = canonical
        .parent()
        .ok_or_else(|| refuse(configured, "it has no folder"))?;
    let (anchor, inside) = match inside_anchor(configured, &canonical, data_anchor) {
        Some(anchor) => {
            if !canonical.starts_with(&anchor) {
                return Err(refuse(
                    configured,
                    &format!(
                        "it leads to {}, outside {}; a link out of that folder is refused. \
                         Install bubblewrap there as docs/setup.md describes",
                        canonical.display(),
                        anchor.display()
                    ),
                ));
            }
            (anchor, true)
        }
        None => (folder.to_owned(), false),
    };
    let metadata = std::fs::symlink_metadata(&canonical)
        .map_err(|error| refuse(configured, &trusted_file::inspect_text(&canonical, &error)))?;
    if !metadata.is_file() {
        return Err(refuse(
            configured,
            &format!("{} is not a regular file", canonical.display()),
        ));
    }
    if let Some(fault) = trusted_file::mode_fault(metadata.uid(), metadata.mode(), euid) {
        return Err(refuse(configured, &file_text(&canonical, fault)));
    }
    // The anchor first, then down to the file's folder.
    let mut folders: Vec<&Path> = Vec::new();
    for ancestor in folder.ancestors() {
        folders.push(ancestor);
        if ancestor == anchor {
            break;
        }
    }
    folders.reverse();
    for path in folders {
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|error| refuse(configured, &trusted_file::inspect_text(path, &error)))?;
        if !metadata.is_dir() {
            return Err(refuse(
                configured,
                &format!("{} is not a directory", path.display()),
            ));
        }
        if let Some(fault) = trusted_file::mode_fault(metadata.uid(), metadata.mode(), euid) {
            let text = folder_text(inside, fault, path, &anchor, metadata.uid(), euid);
            return Err(refuse(configured, &text));
        }
    }
    Ok(canonical)
}

/// The canonical data anchor when the launcher belongs to it: its configured path lies inside
/// the anchor (compared as given and in canonical form), or it resolves into it. `None` when it
/// does not, or when there is no anchor.
fn inside_anchor(
    configured: &Path,
    canonical: &Path,
    data_anchor: Option<&Path>,
) -> Option<PathBuf> {
    let data = data_anchor?;
    let resolved = std::fs::canonicalize(data).ok()?;
    let configured_inside = configured.starts_with(data) || configured.starts_with(&resolved);
    (configured_inside || canonical.starts_with(&resolved)).then_some(resolved)
}

/// The text of a fault of the launcher file. Never a plain `chmod`.
fn file_text(file: &Path, fault: ModeFault) -> String {
    let shown = file.display();
    match fault {
        ModeFault::ForeignOwner(uid) => format!(
            "{shown} is owned by uid {uid}; it must be owned by this user or root. {REINSTALL}"
        ),
        ModeFault::GroupOrOtherWrite => {
            format!("{shown} is writable by group or others. {REINSTALL}")
        }
    }
}

/// The text of a fault of a folder: the folder command of the whole data anchor inside it, the
/// owner of the folder for a system launcher.
fn folder_text(
    inside: bool,
    fault: ModeFault,
    folder: &Path,
    anchor: &Path,
    owner: u32,
    euid: u32,
) -> String {
    if inside {
        return trusted_file::fault_text(fault, Kind::Folder, folder, anchor, owner, euid);
    }
    let shown = folder.display();
    match fault {
        ModeFault::ForeignOwner(uid) => format!(
            "The directory {shown} is owned by uid {uid}; it must be owned by this user or \
             root. Use a launcher in a folder that this user or root owns"
        ),
        ModeFault::GroupOrOtherWrite => format!(
            "The directory {shown} is writable by group or others; ask the owner of {} to \
             remove group and other write",
            trusted_file::shell_quote(folder)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn euid() -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    /// `<base>/data/tools/bin/bwrap`, every folder 0755 and the file 0755; the base is
    /// canonical (macOS puts temp folders behind a link).
    struct Tree {
        _base: tempfile::TempDir,
        data: PathBuf,
        tools: PathBuf,
        bin: PathBuf,
        file: PathBuf,
    }

    fn tree() -> Tree {
        let base = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(base.path()).unwrap();
        let data = root.join("data");
        let tools = data.join("tools");
        let bin = tools.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        for folder in [&root, &data, &tools, &bin] {
            mode(folder, 0o755);
        }
        let file = bin.join("bwrap");
        std::fs::write(&file, b"#!/bin/sh\n").unwrap();
        mode(&file, 0o755);
        Tree {
            _base: base,
            data,
            tools,
            bin,
            file,
        }
    }

    fn refused(result: Result<PathBuf>) -> String {
        let error = result.unwrap_err();
        assert_eq!(error.code, "sandbox_unavailable");
        error.message
    }

    #[test]
    fn a_launcher_in_trusted_folders_passes_with_either_anchor() {
        let t = tree();
        assert_eq!(check(&t.file, Some(&t.data), euid()).unwrap(), t.file);
        assert_eq!(check(&t.file, None, euid()).unwrap(), t.file);
    }

    #[test]
    fn a_group_writable_launcher_is_refused_without_a_plain_chmod() {
        let t = tree();
        mode(&t.file, 0o775);
        for anchor in [Some(t.data.as_path()), None] {
            let text = refused(check(&t.file, anchor, euid()));
            assert!(text.contains("is writable by group or others"), "{text}");
            assert!(
                text.contains("Reinstall bubblewrap as docs/setup.md"),
                "{text}"
            );
            assert!(!text.contains("chmod"), "{text}");
        }
    }

    #[test]
    fn a_launcher_folder_writable_by_group_is_refused_with_the_folder_fix() {
        let t = tree();
        mode(&t.bin, 0o775);
        let text = refused(check(&t.file, Some(&t.data), euid()));
        assert!(
            text.contains(&format!(
                "find '{}' -type d -exec chmod go-w {{}} +",
                t.data.display()
            )),
            "{text}"
        );
    }

    #[test]
    fn a_system_launcher_folder_writable_by_group_asks_its_owner() {
        let t = tree();
        mode(&t.bin, 0o775);
        let text = refused(check(&t.file, None, euid()));
        assert!(
            text.contains(&format!(
                "ask the owner of '{}' to remove group and other write",
                t.bin.display()
            )),
            "{text}"
        );
    }

    #[test]
    fn a_folder_between_the_anchor_and_the_file_is_checked() {
        let t = tree();
        mode(&t.tools, 0o757);
        let text = refused(check(&t.file, Some(&t.data), euid()));
        assert!(text.contains(&t.tools.display().to_string()), "{text}");
        assert!(text.contains("writable by group or others"), "{text}");
    }

    #[test]
    fn a_folder_above_the_anchor_is_not_checked() {
        let t = tree();
        let above = t.data.parent().unwrap();
        mode(above, 0o775);
        let result = check(&t.file, Some(&t.data), euid());
        mode(above, 0o700);
        assert_eq!(result.unwrap(), t.file);
    }

    #[test]
    fn a_system_launcher_checks_only_its_own_folder() {
        let t = tree();
        mode(&t.tools, 0o775);
        assert_eq!(check(&t.file, None, euid()).unwrap(), t.file);
    }

    #[test]
    fn a_link_that_leaves_the_anchor_is_refused() {
        let t = tree();
        let outside = t.data.parent().unwrap().join("outside");
        std::fs::create_dir(&outside).unwrap();
        mode(&outside, 0o755);
        let real = outside.join("bwrap");
        std::fs::write(&real, b"#!/bin/sh\n").unwrap();
        mode(&real, 0o755);
        let link = t.bin.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let text = refused(check(&link, Some(&t.data), euid()));
        assert!(text.contains("outside"), "{text}");
        assert!(
            text.contains("link out of that folder is refused"),
            "{text}"
        );
        // Without an anchor the same file is judged by its own folder and passes.
        assert_eq!(check(&link, None, euid()).unwrap(), real);
    }

    #[test]
    fn a_link_into_the_anchor_is_checked_against_it() {
        let t = tree();
        mode(&t.tools, 0o775);
        let elsewhere = t.data.parent().unwrap().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        mode(&elsewhere, 0o755);
        let link = elsewhere.join("bwrap");
        std::os::unix::fs::symlink(&t.file, &link).unwrap();
        let text = refused(check(&link, Some(&t.data), euid()));
        assert!(text.contains("find '"), "{text}");
    }

    #[test]
    fn another_owner_is_refused_for_the_file_and_the_folders() {
        if euid() == 0 {
            return;
        }
        // Nothing here is owned by this user from the point of view of the injected `euid`
        // (the files belong to the real user, who is neither the injected user nor root).
        let t = tree();
        let text = refused(check(&t.file, Some(&t.data), euid() + 1));
        assert!(text.contains("is owned by uid"), "{text}");
        let text = refused(check(&t.file, None, euid() + 1));
        assert!(text.contains("is owned by uid"), "{text}");
        assert!(text.contains("Reinstall bubblewrap"), "{text}");
        assert!(!text.contains("chmod"), "{text}");
    }

    #[test]
    fn the_owner_rule_is_the_shared_predicate() {
        assert!(trusted_file::trusted_entry(1000, 0o755, 1000));
        assert!(trusted_file::trusted_entry(0, 0o755, 1000));
        assert!(!trusted_file::trusted_entry(1001, 0o755, 1000));
        assert!(!trusted_file::trusted_entry(1000, 0o775, 1000));
        assert!(!trusted_file::trusted_entry(1000, 0o757, 1000));
        let foreign = folder_text(
            true,
            ModeFault::ForeignOwner(1001),
            Path::new("/d/tools"),
            Path::new("/d"),
            1001,
            1000,
        );
        assert!(foreign.contains("owned by uid 1001"), "{foreign}");
        let system = folder_text(
            false,
            ModeFault::ForeignOwner(1001),
            Path::new("/usr/bin"),
            Path::new("/usr/bin"),
            1001,
            1000,
        );
        assert!(system.contains("owned by uid 1001"), "{system}");
    }

    #[test]
    fn a_path_with_a_quote_is_quoted_in_the_fix() {
        let base = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(base.path()).unwrap();
        let data = root.join("it's");
        let bin = data.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        mode(&data, 0o755);
        mode(&bin, 0o775);
        let file = bin.join("bwrap");
        std::fs::write(&file, b"x").unwrap();
        mode(&file, 0o755);
        let text = refused(check(&file, Some(&data), euid()));
        assert!(text.contains(r"it'\''s"), "{text}");
    }

    #[test]
    fn a_missing_relative_or_non_regular_launcher_is_refused() {
        let t = tree();
        let text = refused(check(&t.bin.join("missing"), None, euid()));
        assert!(text.contains("unavailable"), "{text}");
        let text = refused(check(Path::new("bwrap"), None, euid()));
        assert!(text.contains("absolute"), "{text}");
        let text = refused(check(&t.bin, None, euid()));
        assert!(text.contains("is not a regular file"), "{text}");
    }
}
