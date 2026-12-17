//! Pure tests of the comparison (synthetic plans and stats, no walk) and the cases of it that
//! the real-folder tests in `review_tests.rs` cannot tell apart (a file system whose ctime
//! always moves together with the size).
use super::*;
use crate::runtime::launch_scan::ScanOutcome;
use crate::runtime::review_guard::test_support::{Env, clean, run_with};
use std::os::fd::AsRawFd;

const DEV: u64 = 1;

fn object(path: &str, class: Class, kind: ObjectKind, ino: u64) -> ScanObject {
    ScanObject {
        path: path.to_owned(),
        class,
        kind,
        dev: DEV,
        ino,
        nlink: 1,
        ctime_ns: 100,
        size: 10,
        in_dependency_tree: path.starts_with("node_modules/"),
    }
}

// u16 on macOS, u32 on Linux
#[allow(clippy::unnecessary_cast)]
fn stat_of(o: &ScanObject) -> Stat {
    let kind = match o.kind {
        ObjectKind::Dir => libc::S_IFDIR,
        ObjectKind::File => libc::S_IFREG,
        ObjectKind::Symlink => libc::S_IFLNK,
        ObjectKind::Other => libc::S_IFIFO,
    };
    Stat {
        dev: o.dev,
        ino: o.ino,
        mode: kind as u32 | 0o644,
        nlink: o.nlink,
        ctime_ns: o.ctime_ns,
        size: o.size,
        uid: 0,
    }
}

fn kinds(verdict: &Verdict) -> Vec<(String, String)> {
    verdict
        .findings
        .iter()
        .map(|d| (d.path.clone(), d.kind.clone()))
        .collect()
}

fn check(object: &ScanObject, now: Option<Stat>) -> Vec<(String, String)> {
    let mut verdict = Verdict::default();
    check_object(&mut verdict, object, now);
    kinds(&verdict)
}

#[test]
fn a_size_only_change_is_a_finding_even_when_the_ctime_is_the_same() {
    // On APFS the ctime moves with every size change, so only a pure test can tell the two
    // conditions apart (mutation 4).
    let file = object(".npmrc", Class::AutoRun, ObjectKind::File, 7);
    let mut grown = stat_of(&file);
    grown.size += 1;
    assert_eq!(
        check(&file, Some(grown)),
        vec![(".npmrc".to_owned(), KIND_CHANGED.to_owned())]
    );
    let mut touched = stat_of(&file);
    touched.ctime_ns += 1;
    assert_eq!(
        check(&file, Some(touched)),
        vec![(".npmrc".to_owned(), KIND_CHANGED.to_owned())],
        "a ctime-only change counts too"
    );
    assert_eq!(check(&file, Some(stat_of(&file))), vec![]);
}

#[test]
fn a_replaced_object_is_found_by_identity_or_by_kind() {
    let file = object(".npmrc", Class::AutoRun, ObjectKind::File, 7);
    let mut other_inode = stat_of(&file);
    other_inode.ino = 8;
    let mut other_device = stat_of(&file);
    other_device.dev = 2;
    let as_dir = stat_of(&object(".npmrc", Class::AutoRun, ObjectKind::Dir, 7));
    for now in [other_inode, other_device, as_dir] {
        assert_eq!(
            check(&file, Some(now)),
            vec![(".npmrc".to_owned(), KIND_REPLACED.to_owned())]
        );
    }
    assert_eq!(
        check(&file, None),
        vec![(".npmrc".to_owned(), KIND_MISSING.to_owned())]
    );
}

#[test]
fn a_folder_changes_its_ctime_and_size_when_a_file_is_created_in_it() {
    // Mutation 6: a baseline folder is compared by identity only.
    let git = object(".git", Class::Repository, ObjectKind::Dir, 9);
    let mut busy = stat_of(&git);
    busy.ctime_ns += 5_000;
    busy.size += 4096;
    assert_eq!(check(&git, Some(busy)), vec![]);
    let mut replaced = busy;
    replaced.ino = 10;
    assert_eq!(
        check(&git, Some(replaced)),
        vec![(".git".to_owned(), KIND_REPLACED.to_owned())]
    );
}

#[test]
fn a_file_created_inside_an_existing_git_folder_gives_no_finding() {
    let env = Env::new();
    let report = run_with(&env, ".git/", |env| {
        env.file(".git/index", "x");
        env.file(".git/refs/heads/main", "0000");
    });
    assert_eq!(report, clean());
    assert!(env.list().workspaces.is_empty());
}

#[test]
fn a_secret_may_be_edited_but_must_stay_reachable() {
    // Mutation 8: the early return for secrets.
    let secret = object(".env", Class::Secret, ObjectKind::File, 3);
    let mut edited = stat_of(&secret);
    edited.ctime_ns += 1;
    edited.size += 100;
    edited.ino = 4;
    assert_eq!(check(&secret, Some(edited)), vec![]);
    assert_eq!(
        check(&secret, None),
        vec![(".env".to_owned(), KIND_MISSING.to_owned())]
    );
}

/// A comparison of `baseline` with a walk that found `now`, over an empty real folder (part (a)
/// then finds every baseline entry missing; the tests look only at what they ask about).
fn compare_with(baseline: LaunchPlan, base_owned: &[OwnedRecord], now: Vec<ScanObject>) -> Verdict {
    let env = Env::new();
    let handle = std::fs::File::open(&env.root).unwrap();
    let outcome = ScanOutcome {
        plan: LaunchPlan {
            objects: now,
            ..LaunchPlan::default()
        },
        ..ScanOutcome::default()
    };
    compare(
        handle.as_raw_fd(),
        &baseline,
        base_owned,
        Ok(&outcome),
        true,
    )
}

fn baseline_with(objects: Vec<ScanObject>) -> LaunchPlan {
    LaunchPlan {
        objects,
        ..LaunchPlan::default()
    }
}

fn owned_paths(verdict: &Verdict) -> Vec<&str> {
    verdict.new_owned.iter().map(|o| o.path.as_str()).collect()
}

#[test]
fn a_baseline_secret_that_the_host_replaces_does_not_become_owned() {
    // Mutation 2: the path condition alone. The replacement has a new inode, so the identity
    // condition does not exempt it; only its path being in the baseline does.
    let before = object("node_modules/p/.env", Class::Secret, ObjectKind::File, 1);
    let mut after = before.clone();
    after.ino = 2;
    let verdict = compare_with(baseline_with(vec![before]), &[], vec![after]);
    assert_eq!(owned_paths(&verdict), Vec::<&str>::new());
}

#[test]
fn a_new_secret_in_a_dependency_tree_becomes_owned_unless_its_identity_is_known() {
    let known = object("sub/.env", Class::Secret, ObjectKind::File, 5);
    let fresh = object("node_modules/p/.env", Class::Secret, ObjectKind::File, 6);
    // A moved folder keeps the identities of what is in it (mutation 1: the identity
    // condition alone).
    let mut moved = known.clone();
    moved.path = "node_modules/sub/.env".to_owned();
    moved.in_dependency_tree = true;
    let verdict = compare_with(
        baseline_with(vec![known.clone()]),
        &[],
        vec![moved.clone(), fresh.clone()],
    );
    assert_eq!(owned_paths(&verdict), vec!["node_modules/p/.env"]);
    // An owned record of the baseline counts as known as well.
    let record = OwnedRecord {
        path: "node_modules/q/.env".to_owned(),
        dev: DEV,
        ino: 6,
        ctime_ns: 100,
    };
    let verdict = compare_with(baseline_with(vec![]), &[record], vec![fresh.clone()]);
    assert_eq!(owned_paths(&verdict), Vec::<&str>::new());
}

#[test]
fn an_orphan_comparison_never_creates_owned_records() {
    let env = Env::new();
    let handle = std::fs::File::open(&env.root).unwrap();
    let outcome = ScanOutcome {
        plan: LaunchPlan {
            objects: vec![object(
                "node_modules/p/.env",
                Class::Secret,
                ObjectKind::File,
                6,
            )],
            ..LaunchPlan::default()
        },
        ..ScanOutcome::default()
    };
    let verdict = compare(
        handle.as_raw_fd(),
        &LaunchPlan::default(),
        &[],
        Ok(&outcome),
        false,
    );
    assert!(verdict.new_owned.is_empty());
    assert!(
        verdict.findings.is_empty() && verdict.notes.is_empty(),
        "{verdict:?}"
    );
}

#[test]
fn a_new_protected_object_is_a_finding_and_a_new_secret_outside_a_tree_is_a_note() {
    let env = Env::new();
    let handle = std::fs::File::open(&env.root).unwrap();
    let outcome = ScanOutcome {
        plan: LaunchPlan {
            objects: vec![
                object(".vscode", Class::AutoRun, ObjectKind::Dir, 3),
                object("sub/.env", Class::Secret, ObjectKind::File, 4),
            ],
            ..LaunchPlan::default()
        },
        ..ScanOutcome::default()
    };
    let verdict = compare(
        handle.as_raw_fd(),
        &LaunchPlan::default(),
        &[],
        Ok(&outcome),
        true,
    );
    assert_eq!(
        kinds(&verdict),
        vec![(".vscode".to_owned(), KIND_NEW.to_owned())]
    );
    assert_eq!(verdict.notes.len(), 1, "{:?}", verdict.notes);
    assert!(verdict.notes[0].contains("sub/.env"), "{:?}", verdict.notes);
}

#[test]
fn a_failed_second_walk_still_runs_part_a_and_says_why_it_is_incomplete() {
    let env = Env::new();
    let handle = std::fs::File::open(&env.root).unwrap();
    let baseline = baseline_with(vec![object(".npmrc", Class::AutoRun, ObjectKind::File, 7)]);
    let verdict = compare(
        handle.as_raw_fd(),
        &baseline,
        &[],
        Err("more than 1000000 entries"),
        true,
    );
    assert_eq!(
        verdict.incomplete.as_deref(),
        Some("more than 1000000 entries")
    );
    assert_eq!(
        kinds(&verdict),
        vec![(".npmrc".to_owned(), KIND_MISSING.to_owned())]
    );
    assert!(verdict.new_owned.is_empty() && verdict.notes.is_empty());
}
