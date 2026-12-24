//! Tests of the launch guard and the post-run check (single process; the multi-process ones
//! are in `review_proc_tests.rs`).
use super::*;
use crate::protected_paths::Class;
use crate::runtime::review_check::{compare, lstat_beneath};
use crate::runtime::review_guard::test_support::{
    Env, Restore, clean, code, has, message, run_with, skipped_as_root,
};
use crate::runtime::review_ops::{list_all, process_orphans_all};
use crate::runtime::review_store::{KIND_INCOMPLETE, KIND_MISSING, KIND_NEW};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;

#[test]
fn a_run_without_changes_leaves_no_files_behind() {
    let env = Env::new();
    env.file(".env", "k=v");
    env.dir(".git");
    let (plan, guard) = env.begin(true, false).unwrap();
    assert!(plan.objects.iter().any(|o| o.path == ".env"));
    let during = env.files();
    assert_eq!(during.len(), 1, "{during:?}");
    assert!(during[0].contains(".run-") && during[0].ends_with(".json"));
    let report = guard.finish_blocking();
    assert_eq!(report, clean());
    assert_eq!(env.files(), Vec::<String>::new());
}

#[test]
fn files_are_created_with_the_documented_modes() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(env.store_dir.clone()), 0o700);
    assert_eq!(mode(env.store_dir.parent().unwrap().to_owned()), 0o700);
    assert_eq!(mode(env.store_dir.join(".lock")), 0o600);
    assert_eq!(mode(env.store_dir.join(guard.run_file_name())), 0o600);
    // A record file has the same mode.
    env.dir(".vscode");
    guard.finish_blocking();
    let files = env.files();
    assert_eq!(files.len(), 1);
    assert_eq!(mode(env.store_dir.join(&files[0])), 0o600);
}

#[test]
fn a_new_protected_object_is_a_finding_and_the_next_launch_refuses() {
    let env = Env::new();
    let report = run_with(&env, "", |env| env.dir(".vscode"));
    assert_eq!(report.new_findings, 1);
    assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
    assert!(
        report.notes[0].starts_with("new: .vscode"),
        "{:?}",
        report.notes
    );
    assert!(has(&env, ".vscode", KIND_NEW));
    let refused = env.begin(true, false);
    let text = message(refused);
    assert!(text.contains("1 finding"), "{text}");
    assert!(text.contains("ww sandbox review"), "{text}");
    // The refusal has the documented code.
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
}

#[test]
fn a_replaced_object_is_a_finding() {
    let env = Env::new();
    let report = run_with(&env, ".git/", |env| {
        std::fs::rename(env.path(".git"), env.path("old-git")).unwrap();
        env.dir(".git");
    });
    assert_eq!(report.new_findings, 1, "{:?}", report.notes);
    assert!(has(&env, ".git", "replaced"));
}

#[test]
fn a_changed_file_is_a_finding_by_size_and_by_ctime() {
    let env = Env::new();
    let report = run_with(&env, ".npmrc .yarnrc", |env| {
        env.file(".npmrc", "much longer content than before");
        // Same size, newer ctime.
        let p = env.path(".yarnrc");
        let mut perms = std::fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o640);
        // Longer than the timestamp granularity of file systems with 10 ms ticks (Linux, HZ=100).
        std::thread::sleep(std::time::Duration::from_millis(30));
        std::fs::set_permissions(&p, perms).unwrap();
    });
    assert_eq!(report.new_findings, 2, "{:?}", report.notes);
    assert!(has(&env, ".npmrc", "changed"));
    assert!(has(&env, ".yarnrc", "changed"));
}

#[test]
fn a_missing_object_and_a_missing_ancestor_are_findings() {
    let env = Env::new();
    let report = run_with(&env, ".npmrc a/b/.env", |env| {
        std::fs::remove_file(env.path(".npmrc")).unwrap();
        std::fs::remove_dir_all(env.path("a")).unwrap();
    });
    assert!(report.new_findings >= 4, "{:?}", report.notes);
    assert!(has(&env, ".npmrc", KIND_MISSING));
    assert!(has(&env, "a/b/.env", KIND_MISSING), "a secret counts too");
    assert!(has(&env, "a", KIND_MISSING));
    assert!(has(&env, "a/b", KIND_MISSING));
}

#[test]
fn a_replaced_ancestor_is_a_finding() {
    let env = Env::new();
    let report = run_with(&env, "a/.env", |env| {
        std::fs::rename(env.path("a"), env.path("a-old")).unwrap();
        env.dir("a");
        env.file("a/.env", "new");
    });
    assert!(report.new_findings >= 1, "{:?}", report.notes);
    assert!(has(&env, "a", "replaced"));
    // The secret is reachable (a host edit is normal); only the ancestor is reported.
    assert!(!has(&env, "a/.env", KIND_MISSING));
}

#[test]
fn an_edited_secret_is_no_finding() {
    let env = Env::new();
    let report = run_with(&env, ".env", |env| env.file(".env", "changed by the host"));
    assert_eq!(report, clean());
}

#[test]
fn an_ancestor_made_unsearchable_during_the_run_is_a_finding_and_a_pending_check() {
    if skipped_as_root(
        "an_ancestor_made_unsearchable_during_the_run_is_a_finding_and_a_pending_check",
    ) {
        return;
    }
    let env = Env::new();
    env.file("sub/.env", "x");
    let (_, guard) = env.begin(true, false).unwrap();
    let _restore = Restore(env.path("sub"));
    std::fs::set_permissions(env.path("sub"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let report = guard.finish_blocking();
    // The second walk refuses a folder the user owns but cannot search; part (a) still names
    // the secret that cannot be reached, and no `.` finding is made.
    assert!(report.check_pending, "{report:?}");
    assert_eq!(report.new_findings, 1, "{:?}", report.notes);
    assert!(has(&env, "sub/.env", KIND_MISSING));
    assert!(!has(&env, ".", KIND_INCOMPLETE));
}

#[test]
fn the_comparison_itself_reports_what_a_permission_error_hides() {
    if skipped_as_root("the_comparison_itself_reports_what_a_permission_error_hides") {
        return;
    }
    let env = Env::new();
    env.file("sub/.env", "x");
    env.file(".npmrc", "x");
    let (plan, guard) = env.begin(true, false).unwrap();
    guard.abandon();
    let _restore = Restore(env.path("sub"));
    std::fs::set_permissions(env.path("sub"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let handle = std::fs::File::open(&env.root).unwrap();
    let outcome = ScanOutcome::default();
    let verdict = compare(handle.as_raw_fd(), &plan, &[], Ok(&outcome), true);
    let missing: Vec<&str> = verdict
        .findings
        .iter()
        .filter(|d| d.kind == KIND_MISSING)
        .map(|d| d.path.as_str())
        .collect();
    assert_eq!(missing, vec!["sub/.env"]);
    assert!(lstat_beneath(handle.as_raw_fd(), "sub").is_some());
    assert!(lstat_beneath(handle.as_raw_fd(), "sub/.env").is_none());
}

#[test]
fn a_moved_ancestor_makes_no_owned_record_and_reports_the_originals() {
    let env = Env::new();
    let report = run_with(&env, "sub/.env", |env| {
        env.dir("node_modules");
        std::fs::rename(env.path("sub"), env.path("node_modules/sub")).unwrap();
    });
    assert!(report.new_findings >= 2, "{:?}", report.notes);
    assert!(has(&env, "sub/.env", KIND_MISSING));
    assert!(has(&env, "sub", KIND_MISSING));
    let owned: usize = env.list().workspaces.iter().map(|w| w.owned).sum();
    assert_eq!(owned, 0, "the moved secret must not become owned");
}

#[test]
fn a_new_link_named_like_metadata_is_a_finding() {
    let env = Env::new();
    let report = run_with(&env, "", |env| env.link(".vscode", "elsewhere"));
    assert_eq!(report.new_findings, 1, "{:?}", report.notes);
    assert!(has(&env, ".vscode", "link_named_like_metadata"));
}

#[test]
fn a_new_bare_shape_is_a_finding() {
    let env = Env::new();
    let report = run_with(&env, "", |env| {
        env.file("HEAD", "ref: refs/heads/main\n");
        env.dir("objects");
        env.dir("refs");
    });
    assert_eq!(report.new_findings, 1, "{:?}", report.notes);
    assert!(has(&env, ".", KIND_NEW));
}

#[test]
fn a_check_that_cannot_complete_stays_pending_and_the_new_path_completes_it() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let moved = env.base().join("ws-moved");
    std::fs::rename(&env.root, &moved).unwrap();
    let report = guard.finish_blocking();
    assert!(report.check_pending, "{report:?}");
    assert_eq!(report.new_findings, 0);
    assert!(
        report.notes[0].contains("could not complete"),
        "{:?}",
        report.notes
    );
    assert!(!has(&env, ".", KIND_INCOMPLETE), "no `.` finding any more");
    assert_eq!(
        env.files().len(),
        1,
        "the run file stays: {:?}",
        env.files()
    );
    assert!(!env.list().runs[0].live);
    // The next begin at the new path completes it by identity.
    let (_, guard) = env.begin_at(&moved, true, false).unwrap();
    assert_eq!(guard.finish_blocking(), clean());
    assert_eq!(env.files(), Vec::<String>::new());
}

#[test]
fn owned_records_exist_only_in_dependency_trees() {
    let env = Env::new();
    let report = run_with(&env, "", |env| {
        env.file("node_modules/p/.env", "made by the sandbox");
        env.file("lib/site-packages/q/k.pem", "x");
        env.file(".env", "made by somebody, outside a dependency tree");
    });
    assert_eq!(report.new_findings, 0, "{:?}", report.notes);
    assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
    assert!(report.notes[0].contains("new secret file") && report.notes[0].contains(".env"));
    let listing = env.list();
    assert_eq!(listing.workspaces.len(), 1);
    assert_eq!(listing.workspaces[0].owned, 2);
    assert!(listing.workspaces[0].findings.is_empty());
    // The next launch is allowed; the owned files stay accessible, the outside one is protected.
    let (plan, guard) = env.begin(true, false).unwrap();
    let paths: Vec<&str> = plan.objects.iter().map(|o| o.path.as_str()).collect();
    assert_eq!(paths, vec![".env"], "{paths:?}");
    // The records still match, so nothing is stale.
    assert_eq!(guard.finish_blocking(), clean());
    assert_eq!(env.list().workspaces[0].owned, 2);
}

#[test]
fn a_stale_owned_record_is_removed_and_an_empty_record_deleted() {
    let env = Env::new();
    run_with(&env, "", |env| env.file("node_modules/p/.env", "x"));
    assert_eq!(env.list().workspaces[0].owned, 1);
    let (_, guard) = env.begin(true, false).unwrap();
    std::fs::remove_file(env.path("node_modules/p/.env")).unwrap();
    assert_eq!(guard.finish_blocking(), clean());
    assert!(env.list().workspaces.is_empty());
    assert_eq!(env.files(), Vec::<String>::new());
}

#[test]
fn an_orphan_never_creates_owned_records_but_its_findings_count() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.file("node_modules/p/.env", "x");
    env.dir(".vscode");
    guard.abandon();
    assert_eq!(env.files().len(), 1, "the orphan stays");
    let refused = env.begin(true, false);
    assert!(message(refused).contains("1 finding"));
    assert!(has(&env, ".vscode", KIND_NEW));
    let listing = env.list();
    assert_eq!(
        listing.workspaces[0].owned, 0,
        "no owned records from an orphan"
    );
    assert!(listing.runs.is_empty(), "{:?}", listing.runs);
}

#[test]
fn a_dropped_guard_leaves_an_orphan_that_the_next_begin_processes() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    guard.abandon();
    let listing = env.list();
    assert_eq!(listing.runs.len(), 1);
    assert!(!listing.runs[0].live);
    // Nothing changed: the next begin settles it without a finding and leaves one run file.
    let (_, guard) = env.begin(true, false).unwrap();
    assert_eq!(env.list().runs.len(), 1);
    guard.finish_blocking();
    assert_eq!(env.files(), Vec::<String>::new());
}

#[test]
fn a_run_file_locked_through_another_description_is_left_alone() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    guard.abandon();
    env.dir(".vscode");
    // Another open file description holds the lock: a live run.
    let held = std::fs::File::open(env.store_dir.join(&name)).unwrap();
    // SAFETY: flock on an open descriptor.
    assert_eq!(
        unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let (_, second) = env
        .begin(true, false)
        .expect("the live run does not block a launch");
    let listing = env.list();
    assert_eq!(
        listing.runs.iter().filter(|r| r.live).count(),
        2,
        "{:?}",
        listing.runs
    );
    assert!(listing.workspaces.is_empty(), "a live run is not compared");
    drop(second);
    drop(held);
}

#[test]
fn a_stale_temp_file_is_removed_and_a_locked_one_is_kept() {
    use crate::runtime::review_store::{Key, RootId};
    let env = Env::new();
    env.begin(true, false).unwrap().1.abandon();
    std::fs::File::open(&env.root).unwrap();
    let meta = std::fs::metadata(&env.root).unwrap();
    use std::os::unix::fs::MetadataExt;
    let key = Key::new(
        &env.root,
        RootId {
            dev: meta.dev(),
            ino: meta.ino(),
        },
    );
    let stale = env.store_dir.join(key.temp_name("stale"));
    let busy = env.store_dir.join(key.temp_name("busy"));
    std::fs::write(&stale, "x").unwrap();
    let held = std::fs::File::create(&busy).unwrap();
    // SAFETY: flock on an open descriptor.
    assert_eq!(
        unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    env.begin(true, false).unwrap().1.abandon();
    assert!(!stale.exists());
    assert!(busy.exists());
}

#[test]
fn a_moved_or_removed_workspace_keeps_its_run_file_as_a_pending_check() {
    for remove in [false, true] {
        let env = Env::new();
        let (_, guard) = env.begin(true, false).unwrap();
        env.dir(".vscode");
        guard.abandon();
        let moved = env.base().join("ws-moved");
        std::fs::rename(&env.root, &moved).unwrap();
        if remove {
            std::fs::remove_dir_all(&moved).unwrap();
        }
        let store = env.store();
        let reports = process_orphans_all(&store, &|root, path, owned| {
            env.settings().scan(root, path, owned)
        })
        .unwrap();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].incomplete.is_some(), "{:?}", reports[0]);
        assert_eq!(reports[0].new_findings, 0);
        let listing = list_all(&store).unwrap();
        assert_eq!(listing.runs.len(), 1, "the run file stays");
        assert!(!listing.runs[0].live);
        assert!(listing.workspaces.is_empty(), "no `.` finding is stored");
        if !remove {
            // The folder under another path is found by its identity: the pending check is
            // completed there and reports what the run planted.
            assert_eq!(
                code(env.begin_at(&moved, true, false)),
                "sandbox_review_required"
            );
            assert!(has(&env, ".vscode", KIND_NEW));
            assert!(env.list().runs.is_empty());
        }
    }
}

#[test]
fn process_orphans_all_settles_an_orphan_whose_workspace_is_still_there() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".idea");
    guard.abandon();
    let store = env.store();
    let reports = process_orphans_all(&store, &|root, path, owned| {
        env.settings().scan(root, path, owned)
    })
    .unwrap();
    assert_eq!(reports.len(), 1);
    assert!(reports[0].incomplete.is_none());
    assert_eq!(reports[0].new_findings, 1);
    assert!(has(&env, ".idea", KIND_NEW));
    assert!(env.list().runs.is_empty());
}

#[test]
fn a_renamed_workspace_keeps_its_findings_and_owned_records() {
    let env = Env::new();
    run_with(&env, "", |env| env.file("node_modules/p/.env", "x"));
    run_with(&env, "", |env| env.dir(".vscode"));
    let before = env.list();
    assert_eq!(before.workspaces[0].owned, 1);
    let new_root = env.base().join("renamed");
    std::fs::rename(&env.root, &new_root).unwrap();
    let refused = env.begin_at(&new_root, true, false);
    assert_eq!(code(refused), "sandbox_review_required");
    let after = env.list();
    assert_eq!(after.workspaces.len(), 1, "moved to the current key");
    assert_ne!(after.workspaces[0].key, before.workspaces[0].key);
    assert_eq!(after.workspaces[0].workspace, new_root.to_string_lossy());
    assert_eq!(after.workspaces[0].owned, 1);
    assert_eq!(after.workspaces[0].findings.len(), 1);
    assert_eq!(
        env.files().len(),
        1,
        "the old record file is gone: {:?}",
        env.files()
    );
}

#[test]
fn an_exclusive_launch_is_refused_while_any_run_is_live() {
    let env = Env::new();
    let (_, writer) = env.begin(true, false).unwrap();
    for writable in [false, true] {
        let refused = env.begin(writable, true);
        let text = message(refused);
        assert!(text.contains("possibly from this process"), "{text}");
    }
    assert_eq!(code(env.begin(false, true)), "sandbox_busy");
    drop(writer);
    // An exclusive read-only run excludes every other run (design 11.4).
    let (_, reader) = env.begin(false, true).unwrap();
    assert_eq!(code(env.begin(true, true)), "sandbox_busy");
    assert_eq!(code(env.begin(false, true)), "sandbox_busy");
    drop(reader);
}

#[test]
fn concurrent_runs_are_allowed_without_exclusive() {
    let env = Env::new();
    let (_, a) = env.begin(true, false).unwrap();
    let (_, b) = env.begin(true, false).unwrap();
    assert_eq!(env.list().runs.iter().filter(|r| r.live).count(), 2);
    assert_eq!(a.finish_blocking(), clean());
    assert_eq!(b.finish_blocking(), clean());
    assert_eq!(env.files(), Vec::<String>::new());
}

#[test]
fn an_unparsable_record_is_a_finding_and_is_kept() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.finish_blocking();
    let name = env.files().remove(0);
    let path = env.store_dir.join(&name);
    std::fs::write(&path, "{ not json").unwrap();
    let text = message(env.begin(true, false));
    assert!(text.contains("1 finding"), "{text}");
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        "{ not json",
        "never overwritten"
    );
    let listing = env.list();
    assert_eq!(listing.workspaces[0].findings[0].path, ".");
    assert!(
        listing.workspaces[0].findings[0]
            .reason
            .contains("unreadable")
    );
}

#[test]
fn the_findings_are_capped_with_a_summary_and_the_record_stays_below_one_mib() {
    use crate::runtime::review_store::{Draft, Key, MAX_FINDINGS, MAX_RECORD_BYTES, RootId};
    let env = Env::new();
    let store = env.store();
    let locked = store.lock().unwrap();
    let key = Key::new(&env.root, RootId { dev: 1, ino: 2 });
    let mut ws = locked.gather(&key, "w").unwrap();
    let drafts: Vec<Draft> = (0..MAX_FINDINGS + 500)
        .map(|i| Draft::new(&format!("{}{i}", "d/".repeat(1500)), None, KIND_NEW, "x"))
        .collect();
    ws.add_findings(&drafts);
    assert_eq!(ws.record.findings.len(), MAX_FINDINGS + 1);
    let last = ws.record.findings.last().unwrap();
    assert_eq!(
        last.reason,
        "500 more changes are not listed; accepting this finding accepts them unseen. Check the whole folder first, for example with `git status --ignored`"
    );
    ws.commit(&locked).unwrap();
    let size = std::fs::metadata(env.store_dir.join(key.record_name()))
        .unwrap()
        .len();
    assert!(size <= MAX_RECORD_BYTES, "{size}");
    // The record can be read back.
    let again = locked.gather(&key, "w").unwrap();
    assert!(again.unreadable.is_empty());
    assert!(!again.record.findings.is_empty());
}

#[test]
fn the_review_hint_is_built_from_the_report_and_joins_sentences_with_dots() {
    let error = WorkerError::new("sandbox_busy", "The run failed.");
    let report = |new_findings, open_findings, check_pending| FinishReport {
        notes: Vec::new(),
        new_findings,
        open_findings,
        check_pending,
        pending_why: None,
    };
    let hinted = with_review_hint(error.clone(), &report(3, Some(5), true));
    assert_eq!(hinted.code, "sandbox_busy");
    assert_eq!(
        hinted.message,
        "The run failed. The post-run check of this run found 3 new findings. 5 findings of \
         this workspace are waiting for review. The post-run check of this run could not \
         complete and stays pending. Run `ww sandbox review` to look at them."
    );
    // Nothing found, nothing pending, or a store that failed without a finding: no hint
    // that claims a finding.
    assert_eq!(
        with_review_hint(error.clone(), &report(0, Some(0), false)).message,
        error.message
    );
    let failed = with_review_hint(error.clone(), &report(0, None, true));
    assert!(!failed.message.contains("finding"), "{}", failed.message);
    assert!(
        failed.message.contains("stays pending"),
        "{}",
        failed.message
    );
    // The new findings are not repeated as open ones.
    let one = with_review_hint(error, &report(1, Some(1), false));
    assert_eq!(
        one.message,
        "The run failed. The post-run check of this run found 1 new finding. Run `ww sandbox \
         review` to look at them."
    );
}

#[tokio::test]
async fn begin_and_finish_work_on_the_async_path() {
    let env = Env::new();
    env.file(".env", "x");
    let handle = std::fs::File::open(&env.root).unwrap();
    let (plan, guard) = begin(
        env.settings(),
        handle.as_fd(),
        env.root.clone(),
        true,
        false,
    )
    .await
    .unwrap();
    assert!(plan.objects.iter().any(|o| o.class == Class::Secret));
    env.dir(".vscode");
    let report = guard.finish().await;
    assert_eq!(report.new_findings, 1);
}
