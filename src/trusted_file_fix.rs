//! The one folder fix of `ww sandbox setup` on Unix (design D-H8, brief hard-3c C1): the same rule
//! as the readers and writers of `trusted_file`, applied to the whole anchor tree (the anchor and
//! every folder and regular file below it).
//!
//! **Setup changes the mode of folders only. It never changes a file.** A folder's mode does not
//! vouch for the content of its files: a file that others could write may have been changed, and
//! only the user can judge that.
//!
//! - [`FolderFix::Fine`]: every folder passes the rule, no file needs a check, or the anchor does
//!   not exist yet (the first save creates it private).
//! - [`FolderFix::Tighten`]:
//!   - `folders`: folders that this user owns and whose only fault is a group or other write bit.
//!     [`apply_folder_fix`] removes those bits on descriptors: each folder is opened with
//!     `O_NOFOLLOW | O_DIRECTORY`, compared with the `(st_dev, st_ino)` of the plan, and changed
//!     with `fchmod`.
//!   - `files_to_check`: regular files (or links at a file) below the anchor that fail the rule
//!     (mode, owner, ACL, link). They are listed with the reason and the advice of design D-H14,
//!     and never changed.
//! - [`FolderFix::Refuse`]: anything else, with the rule's own reason: a link at the anchor or at
//!   a folder of the tree, a foreign owner, a folder that cannot be inspected, **the host file
//!   itself failing the rule**, and on macOS an extended ACL that lets someone else write.
use super::{Kind, ModeFault, acl_check, fault_text, inspect_text, invalid, link_text, mode_fault};
use crate::core::{Result, WorkerError};
use serde_json::{Value, json};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// One folder that setup will tighten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TightenEntry {
    pub path: PathBuf,
    pub mode_before: u32,
    pub mode_after: u32,
    /// `st_dev` and `st_ino` of the folder when it was planned: [`apply_folder_fix`] changes
    /// only the object it planned.
    pub dev: u64,
    pub ino: u64,
}

/// A file below the anchor that fails the rule and that setup does not change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileToCheck {
    pub path: PathBuf,
    /// The reason and the advice (design D-H14), as the rule words it.
    pub message: String,
}

/// What setup must do about the folder tree of the host file.
#[derive(Debug, PartialEq, Eq)]
pub enum FolderFix {
    Fine,
    /// Remove group and other write from `folders`, which this user owns, and show
    /// `files_to_check` (either list can be empty, not both).
    Tighten {
        folders: Vec<TightenEntry>,
        files_to_check: Vec<FileToCheck>,
    },
    /// Not ours and not safe: refuse with this explanation.
    Refuse(String),
}

impl FolderFix {
    /// Whether setup changes the mode of at least one folder. Only then can a host file that does
    /// not load yet be "not trusted only because of its folder".
    pub fn tightens_folders(&self) -> bool {
        matches!(self, FolderFix::Tighten { folders, .. } if !folders.is_empty())
    }
}

/// The judgement of one entry: it passes, it is a folder that setup can tighten, or it fails the
/// rule for this reason (and setup cannot fix it).
enum Judged {
    Fine,
    Tighten(TightenEntry),
    Problem(String),
}

fn open_entry(path: &Path, folder: bool) -> std::io::Result<std::fs::File> {
    let flags = if folder {
        libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
    } else {
        // O_NONBLOCK keeps a FIFO from blocking the open; the type check refuses it.
        libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC
    };
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
}

fn is_link_or_wrong_type(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(code) if code == libc::ELOOP || code == libc::ENOTDIR
    )
}

/// Judges one folder or regular file by descriptor against the rule. Only a folder that this user
/// owns and whose fault is group or other write can be `Tighten`.
fn judge(path: &Path, kind: Kind, anchor: &Path, euid: u32) -> Judged {
    let folder = kind == Kind::Folder;
    let handle = match open_entry(path, folder) {
        Ok(handle) => handle,
        Err(e) if is_link_or_wrong_type(&e) => {
            return Judged::Problem(format!(
                "{} is a link or changed its type while it was inspected; links are refused. \
                 Replace the link with a real {}",
                path.display(),
                kind.real()
            ));
        }
        Err(e) => return Judged::Problem(inspect_text(path, &e)),
    };
    let metadata = match handle.metadata() {
        Ok(metadata) => metadata,
        Err(e) => return Judged::Problem(inspect_text(path, &e)),
    };
    if folder != metadata.is_dir() || (!folder && !metadata.is_file()) {
        return Judged::Problem(format!(
            "{} changed its type while it was inspected",
            path.display()
        ));
    }
    let mode = metadata.mode() & 0o777;
    if let Some(fault) = mode_fault(metadata.uid(), metadata.mode(), euid) {
        let text = fault_text(fault, kind, path, anchor, metadata.uid(), euid);
        let tightenable = folder && fault == ModeFault::GroupOrOtherWrite && metadata.uid() == euid;
        if !tightenable {
            return Judged::Problem(text);
        }
        // The ACL of a folder that is tightened must pass as well: the mode is the only fix.
        if let Err(reason) = acl_check(&handle, path, kind, euid) {
            return Judged::Problem(reason);
        }
        return Judged::Tighten(TightenEntry {
            path: path.to_path_buf(),
            mode_before: mode,
            mode_after: mode & !0o022,
            dev: metadata.dev(),
            ino: metadata.ino(),
        });
    }
    match acl_check(&handle, path, kind, euid) {
        Ok(()) => Judged::Fine,
        Err(reason) => Judged::Problem(reason),
    }
}

/// Plans the fix of the tree below `anchor` (the folder `<config root>/werkworker`) for the host
/// file `host_file`; `euid` is the user that must own what is tightened (a parameter so tests can
/// pretend to be another user). Read-only.
///
/// A file below the anchor that fails the rule is listed in `files_to_check`, except the host
/// file: if that one fails, the plan is `Refuse` (setup would otherwise turn content that
/// another account could have written into trusted content).
pub fn plan_folder_fix(anchor: &Path, host_file: &Path, euid: u32) -> Result<FolderFix> {
    match std::fs::symlink_metadata(anchor) {
        // Created private (0700) by the save.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(FolderFix::Fine),
        Err(e) => return Err(invalid(inspect_text(anchor, &e))),
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Ok(FolderFix::Refuse(link_text(Kind::Folder, anchor)));
        }
        Ok(metadata) if !metadata.is_dir() => {
            return Ok(FolderFix::Refuse(format!(
                "{} is not a folder",
                anchor.display()
            )));
        }
        Ok(_) => {}
    }
    let mut folders = Vec::new();
    let mut files_to_check = Vec::new();
    let mut pending = vec![anchor.to_path_buf()];
    while let Some(folder) = pending.pop() {
        match judge(&folder, Kind::Folder, anchor, euid) {
            Judged::Fine => {}
            Judged::Tighten(entry) => folders.push(entry),
            Judged::Problem(reason) => return Ok(FolderFix::Refuse(reason)),
        }
        let listing = match std::fs::read_dir(&folder) {
            Ok(listing) => listing,
            Err(e) => {
                return Ok(FolderFix::Refuse(format!(
                    "{} cannot be listed: {e}",
                    folder.display()
                )));
            }
        };
        let mut children = Vec::new();
        for child in listing {
            match child {
                Ok(child) => children.push(child.path()),
                // An entry that cannot be read may be the very thing the rule is about.
                Err(e) => {
                    return Ok(FolderFix::Refuse(format!(
                        "{} cannot be listed completely: {e}",
                        folder.display()
                    )));
                }
            }
        }
        children.sort();
        for child in children {
            let metadata = match std::fs::symlink_metadata(&child) {
                Ok(metadata) => metadata,
                // Gone since the listing: nothing to fix.
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Ok(FolderFix::Refuse(inspect_text(&child, &e))),
            };
            let problem = if metadata.file_type().is_symlink() {
                // A link at a folder of the tree makes every file below it untrusted.
                if std::fs::metadata(&child).is_ok_and(|target| target.is_dir()) {
                    return Ok(FolderFix::Refuse(link_text(Kind::Folder, &child)));
                }
                Some(link_text(Kind::File, &child))
            } else if metadata.is_dir() {
                pending.push(child);
                continue;
            } else if metadata.is_file() {
                match judge(&child, Kind::File, anchor, euid) {
                    Judged::Fine => None,
                    Judged::Problem(reason) => Some(reason),
                    Judged::Tighten(_) => unreachable!("a file is never tightened"),
                }
            } else {
                // A pipe, a socket or a device is not content that setup trusts or lists.
                None
            };
            if let Some(message) = problem {
                if child == host_file {
                    return Ok(FolderFix::Refuse(message));
                }
                files_to_check.push(FileToCheck {
                    path: child,
                    message,
                });
            }
        }
    }
    if folders.is_empty() && files_to_check.is_empty() {
        return Ok(FolderFix::Fine);
    }
    folders.sort_by(|a, b| a.path.cmp(&b.path));
    files_to_check.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(FolderFix::Tighten {
        folders,
        files_to_check,
    })
}

/// Applies a plan. A [`FolderFix::Refuse`] is an error (`invalid_sandbox_config`). Every folder
/// of a [`FolderFix::Tighten`] is opened without following a link, compared with the folder that
/// was planned (same device and inode, same owner) and changed with `fchmod`; a folder that is
/// another object now is refused and **nothing is changed**: every folder is opened and compared
/// first, and the modes change only after all of them passed. Files are never changed.
pub fn apply_folder_fix(_anchor: &Path, fix: &FolderFix) -> Result<()> {
    match fix {
        FolderFix::Fine => Ok(()),
        FolderFix::Refuse(message) => {
            Err(WorkerError::new("invalid_sandbox_config", message.clone()))
        }
        FolderFix::Tighten { folders, .. } => {
            // SAFETY: geteuid has no preconditions.
            let euid = unsafe { libc::geteuid() };
            let mut opened = Vec::new();
            for entry in folders {
                if let Some(handle) = open_planned(entry, euid)? {
                    opened.push((entry, handle));
                }
            }
            for (entry, handle) in opened {
                tighten(entry, &handle)?;
            }
            Ok(())
        }
    }
}

/// Opens a planned folder without following a link and checks that it is the planned object: the
/// same device and inode, owned by this user, still a folder. `None` when it is gone.
fn open_planned(entry: &TightenEntry, euid: u32) -> Result<Option<std::fs::File>> {
    let refuse = |why: String| WorkerError::new("invalid_sandbox_config", why);
    let handle = match open_entry(&entry.path, true) {
        Ok(handle) => handle,
        // Removed since the plan: nothing left to tighten.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if is_link_or_wrong_type(&e) => {
            return Err(refuse(format!(
                "{} is a link or changed its type since it was inspected; it is not changed",
                entry.path.display()
            )));
        }
        Err(e) => {
            return Err(WorkerError::new(
                "io_error",
                format!("{} cannot be opened: {e}", entry.path.display()),
            ));
        }
    };
    let metadata = handle.metadata().map_err(|e| {
        WorkerError::new(
            "io_error",
            format!("{} cannot be inspected: {e}", entry.path.display()),
        )
    })?;
    if (metadata.dev(), metadata.ino()) != (entry.dev, entry.ino) {
        return Err(refuse(format!(
            "{} is not the folder that was inspected (it was replaced since); it is not changed",
            entry.path.display()
        )));
    }
    if metadata.uid() != euid || !metadata.is_dir() {
        return Err(refuse(format!(
            "{} is not owned by you or changed its type since it was inspected; it is not changed",
            entry.path.display()
        )));
    }
    Ok(Some(handle))
}

/// Removes group and other write from an opened, checked folder.
fn tighten(entry: &TightenEntry, handle: &std::fs::File) -> Result<()> {
    let metadata = handle.metadata().map_err(|e| {
        WorkerError::new(
            "io_error",
            format!("{} cannot be inspected: {e}", entry.path.display()),
        )
    })?;
    let mode = metadata.mode() & 0o7777;
    let tightened = mode & !0o022;
    if tightened != mode {
        handle
            .set_permissions(std::fs::Permissions::from_mode(tightened))
            .map_err(|e| {
                WorkerError::new(
                    "io_error",
                    format!("{} cannot be changed: {e}", entry.path.display()),
                )
            })?;
    }
    Ok(())
}

/// How many entries of a list the text of a plan names.
const SHOWN: usize = 5;

/// The setup lines about a plan; `None` when there is nothing to say.
pub fn fix_text(anchor: &Path, fix: &FolderFix) -> Option<String> {
    match fix {
        FolderFix::Fine => None,
        FolderFix::Refuse(message) => Some(message.clone()),
        FolderFix::Tighten {
            folders,
            files_to_check,
        } => {
            let mut lines = Vec::new();
            if !folders.is_empty() {
                let mut shown: Vec<String> = folders
                    .iter()
                    .take(SHOWN)
                    .map(|entry| {
                        format!(
                            "{} {:04o} -> {:04o}",
                            entry.path.display(),
                            entry.mode_before,
                            entry.mode_after
                        )
                    })
                    .collect();
                if folders.len() > SHOWN {
                    shown.push(format!("and {} more", folders.len() - SHOWN));
                }
                lines.push(format!(
                    "Folder permissions: {} folder{} under {} can be written by group or others, \
                     so the host file would not be trusted; setup removes that write access, on \
                     folders only ({})",
                    folders.len(),
                    if folders.len() == 1 { "" } else { "s" },
                    anchor.display(),
                    shown.join("; ")
                ));
            }
            if !files_to_check.is_empty() {
                let mut shown: Vec<String> = files_to_check
                    .iter()
                    .take(SHOWN)
                    .map(|file| file.message.clone())
                    .collect();
                if files_to_check.len() > SHOWN {
                    shown.push(format!("and {} more", files_to_check.len() - SHOWN));
                }
                lines.push(format!(
                    "Files to check: {} file{} under {} fail{} the rule. Setup never changes a \
                     file; it is not trusted until you fix it ({})",
                    files_to_check.len(),
                    if files_to_check.len() == 1 { "" } else { "s" },
                    anchor.display(),
                    if files_to_check.len() == 1 { "s" } else { "" },
                    shown.join("; ")
                ));
            }
            Some(lines.join("\n  "))
        }
    }
}

/// The plan as JSON (`ww sandbox setup --json`); `null` when there is nothing to do.
pub fn fix_json(anchor: &Path, fix: &FolderFix) -> Value {
    match fix {
        FolderFix::Tighten {
            folders,
            files_to_check,
        } => json!({
            "path": anchor,
            "folders": folders.iter().map(|entry| json!({
                "path": entry.path,
                "mode_before": format!("{:04o}", entry.mode_before),
                "mode_after": format!("{:04o}", entry.mode_after),
            })).collect::<Vec<_>>(),
            "files_to_check": files_to_check.iter().map(|file| json!({
                "path": file.path,
                "reason": file.message,
            })).collect::<Vec<_>>(),
        }),
        _ => Value::Null,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn euid() -> u32 {
        // SAFETY: geteuid has no preconditions.
        unsafe { libc::geteuid() }
    }

    fn mode(path: &Path, bits: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// A tree under a private temp folder: `werkworker/{native-sandbox.json,
    /// connections/a.json}`, all folders 0775 and the other file 0664. The host file is 0600, so
    /// that only the folders fail; tests that need a loose host file change it.
    fn loose_tree() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("werkworker");
        std::fs::create_dir_all(anchor.join("connections")).unwrap();
        std::fs::write(anchor.join("native-sandbox.json"), "{}").unwrap();
        std::fs::write(anchor.join("connections").join("a.json"), "{}").unwrap();
        mode(&anchor, 0o775);
        mode(&anchor.join("connections"), 0o775);
        mode(&anchor.join("native-sandbox.json"), 0o600);
        mode(&anchor.join("connections").join("a.json"), 0o664);
        (dir, anchor)
    }

    fn host(anchor: &Path) -> PathBuf {
        anchor.join("native-sandbox.json")
    }

    /// C1. Catches: a plan that tightens files (a 0664 file would become 0644 and be trusted
    /// without anyone having looked at it).
    #[test]
    fn a_loose_tree_gets_its_folders_tightened_and_its_files_listed_but_never_changed() {
        let (_dir, anchor) = loose_tree();
        let fix = plan_folder_fix(&anchor, &host(&anchor), euid()).unwrap();
        let FolderFix::Tighten {
            folders,
            files_to_check,
        } = &fix
        else {
            panic!("{fix:?}");
        };
        let names: Vec<_> = folders
            .iter()
            .map(|e| {
                (
                    e.path.strip_prefix(&anchor).unwrap().to_owned(),
                    e.mode_before,
                    e.mode_after,
                )
            })
            .collect();
        assert_eq!(
            names,
            [
                (PathBuf::new(), 0o775, 0o755),
                (PathBuf::from("connections"), 0o775, 0o755),
            ]
        );
        let listed = anchor.join("connections").join("a.json");
        assert_eq!(files_to_check.len(), 1, "{files_to_check:?}");
        assert_eq!(files_to_check[0].path, listed);
        assert!(
            files_to_check[0]
                .message
                .contains(&format!("chmod go-w '{}', or delete it", listed.display())),
            "{}",
            files_to_check[0].message
        );
        // The text and the JSON show both lists.
        let text = fix_text(&anchor, &fix).unwrap();
        assert!(
            text.contains("0775") && text.contains("2 folders"),
            "{text}"
        );
        assert!(
            text.contains("Files to check") && text.contains("a.json"),
            "{text}"
        );
        let json = fix_json(&anchor, &fix);
        assert_eq!(json["folders"].as_array().unwrap().len(), 2);
        assert_eq!(json["files_to_check"][0]["path"], json!(listed));
        assert!(
            json["files_to_check"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("Check its content")
        );
        apply_folder_fix(&anchor, &fix).unwrap();
        assert_eq!(mode_of(&anchor), 0o755);
        assert_eq!(mode_of(&anchor.join("connections")), 0o755);
        // The file is exactly as it was.
        assert_eq!(mode_of(&listed), 0o664, "setup must never change a file");
        // The folders pass now; the file still waits for the user.
        let again = plan_folder_fix(&anchor, &host(&anchor), euid()).unwrap();
        let FolderFix::Tighten {
            folders,
            files_to_check,
        } = &again
        else {
            panic!("{again:?}");
        };
        assert!(folders.is_empty() && files_to_check.len() == 1, "{again:?}");
        assert!(!again.tightens_folders());
        // After the user's own chmod everything passes.
        mode(&listed, 0o644);
        assert_eq!(
            plan_folder_fix(&anchor, &host(&anchor), euid()).unwrap(),
            FolderFix::Fine
        );
    }

    /// C1. Catches: a host file that others could have written becoming trusted by setup (HEAD
    /// refused it).
    #[test]
    fn a_loose_host_file_is_refused_and_neither_it_nor_its_mode_changes() {
        let (_dir, anchor) = loose_tree();
        let host = host(&anchor);
        mode(&host, 0o664);
        let fix = plan_folder_fix(&anchor, &host, euid()).unwrap();
        let FolderFix::Refuse(message) = &fix else {
            panic!("{fix:?}");
        };
        assert!(
            message.contains("Check its content")
                && message.contains(&format!("chmod go-w '{}'", host.display())),
            "{message}"
        );
        assert_eq!(
            apply_folder_fix(&anchor, &fix).unwrap_err().code,
            "invalid_sandbox_config"
        );
        assert_eq!(mode_of(&host), 0o664);
        assert_eq!(mode_of(&anchor), 0o775, "no folder changes either");
        // A link as the host file is refused the same way.
        let (dir, anchor) = loose_tree();
        let real = dir.path().join("real.json");
        std::fs::write(&real, "{}").unwrap();
        mode(&real, 0o600);
        let host = self::host(&anchor);
        std::fs::remove_file(&host).unwrap();
        std::os::unix::fs::symlink(&real, &host).unwrap();
        let fix = plan_folder_fix(&anchor, &host, euid()).unwrap();
        assert!(
            matches!(&fix, FolderFix::Refuse(m) if m.contains("Replace the link with a real file")),
            "{fix:?}"
        );
    }

    /// C1 (review n2). Catches: a link at a file dropped from the plan.
    #[test]
    fn a_link_at_a_file_is_listed_and_its_target_is_left_alone() {
        let (dir, anchor) = loose_tree();
        let outside = dir.path().join("outside.json");
        std::fs::write(&outside, "{}").unwrap();
        mode(&outside, 0o666);
        let link = anchor.join("link.json");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let dangling = anchor.join("dangling.json");
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &dangling).unwrap();
        let fix = plan_folder_fix(&anchor, &host(&anchor), euid()).unwrap();
        let FolderFix::Tighten { files_to_check, .. } = &fix else {
            panic!("{fix:?}");
        };
        let listed: Vec<_> = files_to_check.iter().map(|f| f.path.clone()).collect();
        assert!(
            listed.contains(&link) && listed.contains(&dangling),
            "{listed:?}"
        );
        assert!(
            files_to_check
                .iter()
                .all(|f| f.path.file_name().is_none_or(|n| n != "link.json")
                    || f.message.contains("Replace the link with a real file"))
        );
        assert!(fix_text(&anchor, &fix).unwrap().contains("link.json"));
        apply_folder_fix(&anchor, &fix).unwrap();
        assert_eq!(
            mode_of(&outside),
            0o666,
            "the target of a link must not change"
        );
        assert_eq!(mode_of(&anchor), 0o755);
    }

    /// Catches: `apply_folder_fix` that opens a folder by path and follows a link that replaced
    /// it after the plan (no `O_NOFOLLOW`).
    #[test]
    fn a_folder_replaced_by_a_link_after_the_plan_is_not_followed() {
        let (dir, anchor) = loose_tree();
        let fix = plan_folder_fix(&anchor, &host(&anchor), euid()).unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        mode(&outside, 0o777);
        let victim = anchor.join("connections");
        std::fs::remove_file(victim.join("a.json")).unwrap();
        std::fs::remove_dir(&victim).unwrap();
        std::os::unix::fs::symlink(&outside, &victim).unwrap();
        let error = apply_folder_fix(&anchor, &fix).unwrap_err();
        assert_eq!(error.code, "invalid_sandbox_config");
        assert!(error.message.contains("link"), "{}", error.message);
        assert_eq!(mode_of(&outside), 0o777);
    }

    /// C8. Catches: an apply that trusts the path and changes whatever folder is there now.
    #[test]
    fn a_folder_replaced_by_another_folder_after_the_plan_is_refused_and_not_changed() {
        let (dir, anchor) = loose_tree();
        let fix = plan_folder_fix(&anchor, &host(&anchor), euid()).unwrap();
        // The planned subfolder is swapped for another real folder of the same name. The old
        // one is moved aside, not removed, so that the new one cannot get its inode number.
        let victim = anchor.join("connections");
        let replacement = dir.path().join("replacement");
        std::fs::create_dir(&replacement).unwrap();
        mode(&replacement, 0o777);
        std::fs::rename(&victim, dir.path().join("moved-aside")).unwrap();
        std::fs::rename(&replacement, &victim).unwrap();
        let error = apply_folder_fix(&anchor, &fix).unwrap_err();
        assert_eq!(error.code, "invalid_sandbox_config");
        assert!(error.message.contains("was replaced"), "{}", error.message);
        assert_eq!(mode_of(&victim), 0o777, "the new folder must not change");
        // Nothing else changed either: every folder is checked before the first is changed.
        assert_eq!(mode_of(&anchor), 0o775);
    }

    /// Catches: a link at the anchor or at a folder of the tree that is called fine or
    /// tightened.
    #[test]
    fn a_link_at_the_anchor_or_at_a_folder_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        mode(&real, 0o700);
        let anchor = dir.path().join("werkworker");
        std::os::unix::fs::symlink(&real, &anchor).unwrap();
        let fix = plan_folder_fix(&anchor, &host(&anchor), euid()).unwrap();
        assert!(
            matches!(&fix, FolderFix::Refuse(m) if m.contains("Replace the link with a real folder")),
            "{fix:?}"
        );
        assert_eq!(
            apply_folder_fix(&anchor, &fix).unwrap_err().code,
            "invalid_sandbox_config"
        );
        // A link to a folder inside a real anchor.
        let (dir, anchor) = loose_tree();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, anchor.join("profiles")).unwrap();
        let fix = plan_folder_fix(&anchor, &host(&anchor), euid()).unwrap();
        assert!(
            matches!(&fix, FolderFix::Refuse(m) if m.contains("Replace the link with a real folder")),
            "{fix:?}"
        );
    }

    #[test]
    fn a_missing_anchor_is_fine_and_a_foreign_owner_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let absent = dir.path().join("absent");
        assert_eq!(
            plan_folder_fix(&absent, &absent.join("x.json"), euid()).unwrap(),
            FolderFix::Fine
        );
        let folder = dir.path().join("werkworker");
        std::fs::create_dir(&folder).unwrap();
        mode(&folder, 0o775);
        let host = folder.join("native-sandbox.json");
        // Pretend to be another user: the folder is not ours, so it is never changed.
        let fix = plan_folder_fix(&folder, &host, euid().wrapping_add(5)).unwrap();
        assert!(matches!(fix, FolderFix::Refuse(_)), "{fix:?}");
        let error = apply_folder_fix(&folder, &fix).unwrap_err();
        assert_eq!(error.code, "invalid_sandbox_config");
        assert_eq!(mode_of(&folder), 0o775);
        // Even a folder that is not writable fails the rule when someone else owns it.
        mode(&folder, 0o755);
        let fix = plan_folder_fix(&folder, &host, euid().wrapping_add(5)).unwrap();
        assert!(
            matches!(&fix, FolderFix::Refuse(m) if m.contains("owned by uid")
                && m.contains("Replace it with a folder you own")),
            "{fix:?}"
        );
    }

    /// C10. A folder that cannot be inspected is an error with the code the setup maps.
    #[test]
    fn an_anchor_that_cannot_be_inspected_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let anchor = blocker.join("werkworker");
        let error = plan_folder_fix(&anchor, &anchor.join("x.json"), euid()).unwrap_err();
        assert_eq!(error.code, super::super::UNTRUSTED);
        assert!(
            error
                .message
                .starts_with(&format!("cannot inspect {}", anchor.display())),
            "{}",
            error.message
        );
    }

    /// Catches: a plan that does not run the ACL check (a folder with an extended ACL that
    /// lets everyone write is `Fine` by its mode alone).
    #[cfg(target_os = "macos")]
    #[test]
    fn an_acl_failure_is_refused_with_the_chmod_hint() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = dir.path().join("werkworker");
        std::fs::create_dir(&anchor).unwrap();
        mode(&anchor, 0o700);
        let file = anchor.join("native-sandbox.json");
        std::fs::write(&file, "{}").unwrap();
        mode(&file, 0o600);
        assert_eq!(
            plan_folder_fix(&anchor, &file, euid()).unwrap(),
            FolderFix::Fine
        );
        /// Removes the ACL again when the test ends, also when an assertion failed, so the
        /// `TempDir` drop can delete the fixture.
        struct Cleared(PathBuf);
        impl Drop for Cleared {
            fn drop(&mut self) {
                let _ = std::process::Command::new("/bin/chmod")
                    .arg("-N")
                    .arg(&self.0)
                    .status();
            }
        }
        let _cleared = Cleared(file.clone());
        let status = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow write"])
            .arg(&file)
            .status()
            .unwrap();
        assert!(status.success());
        // The host file with the entry: refused, with the hint.
        let fix = plan_folder_fix(&anchor, &file, euid()).unwrap();
        let FolderFix::Refuse(message) = &fix else {
            panic!("{fix:?}");
        };
        assert!(
            message.contains(&format!("chmod -N '{}'", file.display())),
            "{message}"
        );
        // Another file with the entry is listed, with the same hint.
        let other_host = anchor.join("other.json");
        let fix = plan_folder_fix(&anchor, &other_host, euid()).unwrap();
        let FolderFix::Tighten { files_to_check, .. } = &fix else {
            panic!("{fix:?}");
        };
        assert!(
            files_to_check[0]
                .message
                .contains(&format!("chmod -N '{}'", file.display())),
            "{files_to_check:?}"
        );
    }
}
