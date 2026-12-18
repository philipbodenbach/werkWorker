//! The protection mounts of the Linux bubblewrap profiles (design P, 4.2 and 10.3), as a pure
//! function of the launch plan. Nothing here touches the file system, so it is tested on every
//! unix system; `linux_review` opens the descriptors and hands the result to bubblewrap through
//! one `--args` memfd.
//!
//! Mounts follow the workspace bind in (depth, path) order, so a mount point always exists when
//! something is mounted below it (a secret inside an auto-run folder stays masked):
//! - Repository and auto-run objects, writable workspace only: `--ro-bind-fd FD /workspace/REL`
//!   (the descriptor is opened beneath the pinned root and compared with the scan record);
//! - werkWorker state, always: a folder gets `--tmpfs DEST --remount-ro DEST`, anything else
//!   `--ro-bind /dev/null DEST`; the root `.werkworker` folder keeps the descriptor pin it has
//!   always had (`--ro-bind-fd` first, then the tmpfs on top);
//! - secret files, always: `--ro-bind /dev/null DEST`.
//!
//! There is no ancestor rule: a mount point cannot be renamed, and its mount moves with a
//! renamed parent.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use crate::core::{Result, WorkerError};
use crate::protected_paths::Class;
use crate::runtime::launch_scan::{LaunchPlan, ObjectKind, ScanObject};
use std::collections::{BTreeMap, BTreeSet};

/// At most this many protected objects per launch (bubblewrap's `MAX_ARGS` is 9000 and counts
/// the arguments read through `--args`; an object takes at most four, the one pinned
/// `.werkworker` seven).
pub(super) const MAX_OBJECTS: usize = 1_500;
/// At most this many descriptors are handed to bubblewrap for binds.
pub(super) const MAX_BIND_FDS: usize = 256;
/// Where the workspace is mounted inside the sandbox.
pub(super) const WORKSPACE: &str = "/workspace";
/// The pinned folder of werkWorker state at the root of the workspace.
const ROOT_STATE: &str = ".werkworker";

/// What one object gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    /// `--ro-bind-fd FD DEST`.
    RoBindFd,
    /// `--tmpfs DEST --remount-ro DEST`.
    TmpfsRo,
    /// `--ro-bind-fd FD DEST`, then `--tmpfs DEST --remount-ro DEST`.
    PinnedTmpfsRo,
    /// `--ro-bind /dev/null DEST`.
    NullBind,
}

impl Action {
    /// Whether bubblewrap gets a descriptor for it.
    pub(super) fn needs_fd(self) -> bool {
        matches!(self, Self::RoBindFd | Self::PinnedTmpfsRo)
    }
}

/// One protected object and what is mounted over it.
#[derive(Debug)]
pub(super) struct Entry<'a> {
    pub object: &'a ScanObject,
    pub action: Action,
}

fn limit(why: String) -> WorkerError {
    WorkerError::new("sandbox_scan_limit", why)
}

fn unsafe_object(path: &str, what: &str) -> WorkerError {
    WorkerError::new(
        "sandbox_scan_unsafe",
        format!(
            "The scan recorded {what} at {path:?}, which cannot be protected by a mount; the \
             workspace changed since the scan or the scan is wrong"
        ),
    )
}

/// Which class wins when one path was recorded twice.
fn rank(class: Class) -> u8 {
    match class {
        Class::WwState => 3,
        Class::Secret => 2,
        Class::Repository => 1,
        Class::AutoRun => 0,
    }
}

fn action_for(object: &ScanObject, writable: bool) -> Result<Option<Action>> {
    let path = object.path.as_str();
    if path.contains('\0') {
        return Err(unsafe_object(path, "a path with a NUL byte"));
    }
    Ok(match (object.class, object.kind) {
        (Class::WwState, ObjectKind::Dir) if path == ROOT_STATE => Some(Action::PinnedTmpfsRo),
        (Class::WwState, ObjectKind::Dir) => Some(Action::TmpfsRo),
        (Class::WwState | Class::Secret, ObjectKind::File | ObjectKind::Other) => {
            Some(Action::NullBind)
        }
        (Class::WwState, ObjectKind::Symlink) => {
            return Err(unsafe_object(path, "a link named like werkWorker state"));
        }
        (Class::Secret, ObjectKind::Dir | ObjectKind::Symlink) => {
            return Err(unsafe_object(path, "a secret that is not a file"));
        }
        (
            Class::Repository | Class::AutoRun,
            ObjectKind::Dir | ObjectKind::File | ObjectKind::Other,
        ) => writable.then_some(Action::RoBindFd),
        (Class::Repository | Class::AutoRun, ObjectKind::Symlink) => {
            if writable {
                return Err(unsafe_object(
                    path,
                    "a link named like repository or auto-run data",
                ));
            }
            None
        }
    })
}

/// Components below the workspace root (`.` is the root itself).
fn depth(path: &str) -> usize {
    if path == "." {
        0
    } else {
        path.matches('/').count() + 1
    }
}

/// Whether a proper ancestor of `path` (the root `.` included) is one of `bound`.
fn has_bound_ancestor(path: &str, bound: &BTreeSet<&str>) -> bool {
    if path == "." {
        return false;
    }
    if bound.contains(".") {
        return true;
    }
    path.match_indices('/')
        .any(|(index, _)| bound.contains(&path[..index]))
}

/// The mounts of a plan in the order bubblewrap must see them. `writable`: the workspace is
/// bound read-write (otherwise repository and auto-run objects are protected already).
pub(super) fn plan_entries(plan: &LaunchPlan, writable: bool) -> Result<Vec<Entry<'_>>> {
    let mut chosen: BTreeMap<&str, (&ScanObject, Action)> = BTreeMap::new();
    let all = plan
        .objects
        .iter()
        .chain(&plan.extra_repository)
        .chain(&plan.secret_link_targets);
    for object in all {
        let Some(action) = action_for(object, writable)? else {
            continue;
        };
        match chosen.get(object.path.as_str()) {
            Some((kept, _)) if rank(kept.class) >= rank(object.class) => {}
            _ => {
                chosen.insert(object.path.as_str(), (object, action));
            }
        }
    }
    // An entry inside a folder that is already bound read-only (recursively) adds nothing: skip
    // it, so it takes neither a descriptor nor a mount (design 15.5 M-7). Other actions are
    // never skipped: a secret or a state folder inside a read-only folder is still masked.
    let bound: BTreeSet<&str> = chosen
        .iter()
        .filter(|(_, (_, action))| *action == Action::RoBindFd)
        .map(|(path, _)| *path)
        .collect();
    chosen.retain(|path, (_, action)| {
        *action != Action::RoBindFd || !has_bound_ancestor(path, &bound)
    });
    if chosen.len() > MAX_OBJECTS {
        return Err(limit(format!(
            "The workspace holds {} protected objects; the Linux sandbox protects at most \
             {MAX_OBJECTS}. Remove or move secret files, `.git` folders and auto-run \
             configuration out of the workspace, or use a smaller folder",
            chosen.len()
        )));
    }
    let mut entries: Vec<Entry<'_>> = chosen
        .into_values()
        .map(|(object, action)| Entry { object, action })
        .collect();
    let fds = entries.iter().filter(|e| e.action.needs_fd()).count();
    if fds > MAX_BIND_FDS {
        return Err(limit(format!(
            "The workspace holds {fds} repository and auto-run objects that need a pinned \
             mount; the Linux sandbox allows at most {MAX_BIND_FDS}. Remove or move nested \
             `.git` folders and auto-run configuration out of the workspace"
        )));
    }
    entries.sort_by(|a, b| {
        (depth(&a.object.path), a.object.path.as_str())
            .cmp(&(depth(&b.object.path), b.object.path.as_str()))
    });
    Ok(entries)
}

/// The sandbox path of a workspace-relative path.
pub(super) fn dest(path: &str) -> String {
    if path == "." {
        WORKSPACE.to_owned()
    } else {
        format!("{WORKSPACE}/{path}")
    }
}

/// The NUL-terminated argument list bubblewrap reads from `--args FD`. `fds` holds the
/// descriptor numbers of the entries that need one, in entry order.
pub(super) fn arguments(entries: &[Entry<'_>], fds: &[i32]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut numbers = fds.iter();
    let mut push = |parts: &[&str]| {
        for part in parts {
            out.extend_from_slice(part.as_bytes());
            out.push(0);
        }
    };
    for entry in entries {
        let dest = dest(&entry.object.path);
        let fd = if entry.action.needs_fd() {
            Some(
                numbers
                    .next()
                    .ok_or_else(|| {
                        WorkerError::new(
                            "sandbox_scan_unsafe",
                            "The protection plan has fewer descriptors than mounts",
                        )
                    })?
                    .to_string(),
            )
        } else {
            None
        };
        match (entry.action, fd.as_deref()) {
            (Action::RoBindFd, Some(fd)) => push(&["--ro-bind-fd", fd, &dest]),
            (Action::TmpfsRo, _) => push(&["--tmpfs", &dest, "--remount-ro", &dest]),
            (Action::PinnedTmpfsRo, Some(fd)) => push(&[
                "--ro-bind-fd",
                fd,
                &dest,
                "--tmpfs",
                &dest,
                "--remount-ro",
                &dest,
            ]),
            (Action::NullBind, _) => push(&["--ro-bind", "/dev/null", &dest]),
            _ => unreachable!("every action that needs a descriptor got one above"),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(path: &str, class: Class, kind: ObjectKind) -> ScanObject {
        ScanObject {
            path: path.to_owned(),
            class,
            kind,
            dev: 1,
            ino: 2,
            nlink: 1,
            ctime_ns: 0,
            size: 0,
            in_dependency_tree: false,
        }
    }

    fn plan(objects: Vec<ScanObject>) -> LaunchPlan {
        LaunchPlan {
            objects,
            ..Default::default()
        }
    }

    fn summary(plan: &LaunchPlan, writable: bool) -> Vec<(String, Action)> {
        plan_entries(plan, writable)
            .unwrap()
            .iter()
            .map(|e| (e.object.path.clone(), e.action))
            .collect()
    }

    #[test]
    fn every_kind_gets_its_mount_in_a_writable_workspace() {
        let p = plan(vec![
            object(".git", Class::Repository, ObjectKind::Dir),
            object(".vscode", Class::AutoRun, ObjectKind::Dir),
            object(".npmrc", Class::AutoRun, ObjectKind::File),
            object(".werkworker", Class::WwState, ObjectKind::Dir),
            object("sub/.werkworker", Class::WwState, ObjectKind::Dir),
            object("sub/.werkworker.f", Class::WwState, ObjectKind::File),
            object(".env", Class::Secret, ObjectKind::File),
        ]);
        assert_eq!(
            summary(&p, true),
            [
                (".env".to_owned(), Action::NullBind),
                (".git".to_owned(), Action::RoBindFd),
                (".npmrc".to_owned(), Action::RoBindFd),
                (".vscode".to_owned(), Action::RoBindFd),
                (".werkworker".to_owned(), Action::PinnedTmpfsRo),
                ("sub/.werkworker".to_owned(), Action::TmpfsRo),
                ("sub/.werkworker.f".to_owned(), Action::NullBind),
            ]
        );
    }

    #[test]
    fn a_read_only_bind_inside_a_read_only_bind_is_skipped_and_other_actions_never_are() {
        let p = plan(vec![
            object(".git", Class::Repository, ObjectKind::Dir),
            object(
                ".git/modules/x/node_modules/y",
                Class::AutoRun,
                ObjectKind::Dir,
            ),
            object(".git/modules/x/.vscode", Class::AutoRun, ObjectKind::Dir),
            object(".git/hooks/.werkworker", Class::WwState, ObjectKind::Dir),
            object(".git/key.pem", Class::Secret, ObjectKind::File),
            object("pkg/.vscode", Class::AutoRun, ObjectKind::Dir),
            object("pkg/.vscode/a/.github", Class::AutoRun, ObjectKind::Dir),
            // A name that only starts like the folder is not inside it.
            object(".gitx", Class::Repository, ObjectKind::Dir),
        ]);
        assert_eq!(
            summary(&p, true),
            [
                (".git".to_owned(), Action::RoBindFd),
                (".gitx".to_owned(), Action::RoBindFd),
                (".git/key.pem".to_owned(), Action::NullBind),
                ("pkg/.vscode".to_owned(), Action::RoBindFd),
                (".git/hooks/.werkworker".to_owned(), Action::TmpfsRo),
            ]
        );
        // The skipped entries took no descriptor.
        let entries = plan_entries(&p, true).unwrap();
        assert_eq!(entries.iter().filter(|e| e.action.needs_fd()).count(), 3);
        // A bare-repository root binds everything below it already.
        let mut root = object(".", Class::Repository, ObjectKind::Dir);
        root.ino = 9;
        let p = LaunchPlan {
            extra_repository: vec![root],
            objects: vec![
                object(".vscode", Class::AutoRun, ObjectKind::Dir),
                object(".env", Class::Secret, ObjectKind::File),
            ],
            ..Default::default()
        };
        assert_eq!(
            summary(&p, true),
            [
                (".".to_owned(), Action::RoBindFd),
                (".env".to_owned(), Action::NullBind),
            ]
        );
    }

    #[test]
    fn many_nested_entries_inside_a_read_only_bind_cannot_exhaust_the_descriptors() {
        let mut objects = vec![object(".git", Class::Repository, ObjectKind::Dir)];
        for i in 0..400 {
            objects.push(object(
                &format!(".git/modules/m{i}/node_modules/p"),
                Class::AutoRun,
                ObjectKind::Dir,
            ));
        }
        let p = plan(objects);
        let entries = plan_entries(&p, true).unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn a_read_only_workspace_keeps_state_and_secrets_only() {
        let p = plan(vec![
            object(".git", Class::Repository, ObjectKind::Dir),
            object(".vscode", Class::AutoRun, ObjectKind::Dir),
            object(".werkworker", Class::WwState, ObjectKind::Dir),
            object("a/b.pem", Class::Secret, ObjectKind::File),
        ]);
        assert_eq!(
            summary(&p, false),
            [
                (".werkworker".to_owned(), Action::PinnedTmpfsRo),
                ("a/b.pem".to_owned(), Action::NullBind),
            ]
        );
    }

    #[test]
    fn parents_come_before_children_and_siblings_by_path() {
        let p = plan(vec![
            object(".vscode/deep/x.key", Class::Secret, ObjectKind::File),
            object("z/.git", Class::Repository, ObjectKind::Dir),
            object(".vscode", Class::AutoRun, ObjectKind::Dir),
            object("a/.git", Class::Repository, ObjectKind::Dir),
            object(".vscode/y.pem", Class::Secret, ObjectKind::File),
        ]);
        let order: Vec<String> = summary(&p, true).into_iter().map(|(p, _)| p).collect();
        assert_eq!(
            order,
            [
                ".vscode",
                ".vscode/y.pem",
                "a/.git",
                "z/.git",
                ".vscode/deep/x.key"
            ]
        );
    }

    #[test]
    fn extra_repository_and_secret_link_targets_are_mounted_and_duplicates_collapse() {
        let mut p = plan(vec![object(".git", Class::Repository, ObjectKind::Dir)]);
        p.extra_repository = vec![
            object(".git", Class::Repository, ObjectKind::Dir),
            object("modules/x.git", Class::Repository, ObjectKind::Dir),
        ];
        p.secret_link_targets = vec![object("real/secret.pem", Class::Secret, ObjectKind::File)];
        assert_eq!(
            summary(&p, true),
            [
                (".git".to_owned(), Action::RoBindFd),
                ("modules/x.git".to_owned(), Action::RoBindFd),
                ("real/secret.pem".to_owned(), Action::NullBind),
            ]
        );
    }

    #[test]
    fn the_stricter_class_wins_for_one_path() {
        let p = plan(vec![
            object("x", Class::AutoRun, ObjectKind::File),
            object("x", Class::Secret, ObjectKind::File),
        ]);
        assert_eq!(summary(&p, true), [("x".to_owned(), Action::NullBind)]);
    }

    #[test]
    fn a_bare_root_binds_the_workspace_itself() {
        let p = LaunchPlan {
            extra_repository: vec![object(".", Class::Repository, ObjectKind::Dir)],
            ..Default::default()
        };
        let entries = plan_entries(&p, true).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            arguments(&entries, &[600]).unwrap(),
            b"--ro-bind-fd\x00600\x00/workspace\x00"
        );
        assert!(plan_entries(&p, false).unwrap().is_empty());
    }

    #[test]
    fn arguments_are_nul_separated_and_keep_odd_bytes() {
        let p = plan(vec![
            object(".git", Class::Repository, ObjectKind::Dir),
            object(".werkworker", Class::WwState, ObjectKind::Dir),
            object("d d/.werkworker", Class::WwState, ObjectKind::Dir),
            object("it's \"q\"/.env", Class::Secret, ObjectKind::File),
        ]);
        let entries = plan_entries(&p, true).unwrap();
        let args = arguments(&entries, &[512, 513]).unwrap();
        let mut parts: Vec<&[u8]> = args.split(|b| *b == 0).collect();
        // The last element is the empty rest after the final NUL.
        assert_eq!(parts.pop(), Some(&b""[..]));
        let expected: [&[u8]; 16] = [
            b"--ro-bind-fd",
            b"512",
            b"/workspace/.git",
            b"--ro-bind-fd",
            b"513",
            b"/workspace/.werkworker",
            b"--tmpfs",
            b"/workspace/.werkworker",
            b"--remount-ro",
            b"/workspace/.werkworker",
            b"--tmpfs",
            b"/workspace/d d/.werkworker",
            b"--remount-ro",
            b"/workspace/d d/.werkworker",
            b"--ro-bind",
            b"/dev/null",
        ];
        assert_eq!(parts[..16], expected);
        assert_eq!(parts[16], b"/workspace/it's \"q\"/.env");
        assert_eq!(parts.len(), 17);
    }

    #[test]
    fn a_descriptor_count_that_does_not_match_is_an_error() {
        let p = plan(vec![object(".git", Class::Repository, ObjectKind::Dir)]);
        let entries = plan_entries(&p, true).unwrap();
        assert_eq!(
            arguments(&entries, &[]).unwrap_err().code,
            "sandbox_scan_unsafe"
        );
    }

    #[test]
    fn at_most_1500_objects() {
        let many = |n: usize| {
            plan(
                (0..n)
                    .map(|i| object(&format!("s/{i}.pem"), Class::Secret, ObjectKind::File))
                    .collect(),
            )
        };
        assert_eq!(
            plan_entries(&many(MAX_OBJECTS), true).unwrap().len(),
            MAX_OBJECTS
        );
        let error = plan_entries(&many(MAX_OBJECTS + 1), true).unwrap_err();
        assert_eq!(error.code, "sandbox_scan_limit");
        assert!(error.message.contains("1501"), "{}", error.message);
        // The count is of mounts: a read-only workspace does not mount repository objects.
        let repos = plan(
            (0..MAX_OBJECTS + 1)
                .map(|i| object(&format!("r{i}/.git"), Class::Repository, ObjectKind::Dir))
                .collect(),
        );
        assert_eq!(plan_entries(&repos, false).unwrap().len(), 0);
    }

    #[test]
    fn at_most_256_bound_descriptors() {
        let repos = |n: usize| {
            plan(
                (0..n)
                    .map(|i| object(&format!("r{i}/.git"), Class::Repository, ObjectKind::Dir))
                    .collect(),
            )
        };
        assert_eq!(
            plan_entries(&repos(MAX_BIND_FDS), true).unwrap().len(),
            MAX_BIND_FDS
        );
        let error = plan_entries(&repos(MAX_BIND_FDS + 1), true).unwrap_err();
        assert_eq!(error.code, "sandbox_scan_limit");
        assert!(error.message.contains("257"), "{}", error.message);
    }

    #[test]
    fn an_object_that_cannot_be_mounted_is_refused() {
        for (class, kind) in [
            (Class::WwState, ObjectKind::Symlink),
            (Class::Secret, ObjectKind::Dir),
            (Class::Secret, ObjectKind::Symlink),
            (Class::Repository, ObjectKind::Symlink),
        ] {
            let p = plan(vec![object("x", class, kind)]);
            assert_eq!(
                plan_entries(&p, true).unwrap_err().code,
                "sandbox_scan_unsafe",
                "{class:?} {kind:?}"
            );
        }
        // A link named like repository data does not matter when the workspace is read-only.
        let p = plan(vec![object("x", Class::AutoRun, ObjectKind::Symlink)]);
        assert!(plan_entries(&p, false).unwrap().is_empty());
        let p = plan(vec![object("a\0b", Class::Secret, ObjectKind::File)]);
        assert_eq!(
            plan_entries(&p, true).unwrap_err().code,
            "sandbox_scan_unsafe"
        );
    }

    #[test]
    fn dest_names_the_sandbox_path() {
        assert_eq!(dest("."), "/workspace");
        assert_eq!(dest("a/b"), "/workspace/a/b");
    }
}
