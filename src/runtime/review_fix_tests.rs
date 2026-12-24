//! Tests of the P2b-fix-A round: commit-first ordering, identity-only matching, claiming before
//! the walk, staleness judged against the starting owned set, exclusive runs, trimming.
use super::*;
use crate::runtime::review_check::compare;
use crate::runtime::review_guard::test_support::{
    Env, Restore, clean, code, has, message, run_with, skipped_as_root,
};
use crate::runtime::review_ops::{
    DropReason, ProjectBlock, accept_id, drop_pending, finding_id_of, list_all,
    process_orphans_all, process_orphans_unless_busy, project_block,
};
use crate::runtime::review_store::{
    Draft, Hook, KIND_EARLIER, KIND_INCOMPLETE, KIND_MISSING, KIND_NEW, MAX_FINDINGS, Record,
    RootId, RunState, Store, StoredFinding,
};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Accepts, through the id API, every finding at `rel` of the workspaces `workspace_or_key`
/// names (a key or a workspace path; `None`: any).
fn accept_rel(env: &Env, workspace_or_key: Option<&str>, rel: &str) -> Result<()> {
    let store = env.store();
    let scan = scan_of(env);
    let listing = list_all(&store)?;
    for w in &listing.workspaces {
        if workspace_or_key.is_some_and(|k| k != w.key && k != w.workspace) {
            continue;
        }
        for f in w.findings.iter().filter(|f| f.path == rel) {
            accept_id(&store, &finding_id_of(&w.key, f), &scan)?;
        }
    }
    Ok(())
}

fn scan_of(
    env: &Env,
) -> impl Fn(BorrowedFd<'_>, &Path, &[OwnedRecord]) -> Result<ScanOutcome> + '_ {
    move |root, path, owned| env.settings().scan(root, path, owned)
}

/// The folder at the workspace path becomes `ws-old`; a new folder takes its place.
fn move_and_recreate(env: &Env) -> PathBuf {
    let moved = env.base().join("ws-old");
    std::fs::rename(&env.root, &moved).unwrap();
    std::fs::create_dir(&env.root).unwrap();
    moved
}

fn run_files(env: &Env) -> Vec<String> {
    env.files()
        .into_iter()
        .filter(|n| n.contains(".run-"))
        .collect()
}

fn record_files(env: &Env) -> Vec<String> {
    env.files()
        .into_iter()
        .filter(|n| n.ends_with(".json") && !n.contains(".run-"))
        .collect()
}

// ---- C-1: commit first, remove run files only afterwards ------------------------------------

#[test]
fn an_unreadable_own_record_keeps_the_run_file_of_an_orphan_and_its_findings() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.abandon();
    let key = env.key();
    std::fs::write(env.store_dir.join(key.record_name()), "{ garbage").unwrap();
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert_eq!(
        run_files(&env).len(),
        1,
        "the orphan run file stays: {:?}",
        env.files()
    );
    // The bad record is reviewed (removed); the orphan is processed now and reports `.vscode`.
    accept_rel(&env, None, ".").unwrap();
    let text = message(env.begin(true, false));
    assert!(text.contains("1 finding"), "{text}");
    assert!(has(&env, ".vscode", KIND_NEW));
    assert!(run_files(&env).is_empty());
}

// ---- I-4: Blocked keeps the run file of a finish -----------------------------------------------

#[test]
fn a_finish_with_an_unreadable_record_keeps_the_run_and_the_next_begin_reports_it() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    std::fs::write(env.store_dir.join(env.key().record_name()), "{ garbage").unwrap();
    let report = guard.finish_blocking();
    assert!(
        report.notes.iter().any(|n| n.contains("cannot be used")),
        "{:?}",
        report.notes
    );
    assert_eq!(run_files(&env).len(), 1, "{:?}", env.files());
    accept_rel(&env, None, ".").unwrap();
    let text = message(env.begin(true, false));
    assert!(text.contains("1 finding"), "{text}");
    assert!(has(&env, ".vscode", KIND_NEW));
}

// ---- I-1: identity only ---------------------------------------------------------------------------

#[test]
fn a_new_folder_at_an_old_path_leaves_the_data_of_the_moved_folder_alone() {
    let env = Env::new();
    run_with(&env, "", |env| env.dir(".vscode"));
    let a_record = record_files(&env);
    assert_eq!(a_record.len(), 1);
    let a_bytes = std::fs::read(env.store_dir.join(&a_record[0])).unwrap();
    let moved = move_and_recreate(&env);
    // The new folder B is blocked by a pointer, not by A's finding.
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert_eq!(
        std::fs::read(env.store_dir.join(&a_record[0])).unwrap_or_default(),
        a_bytes,
        "A's record is untouched: {:?}",
        env.files()
    );
    let listing = env.list();
    let a = listing
        .workspaces
        .iter()
        .find(|w| w.findings.iter().any(|f| f.path == ".vscode"))
        .expect("A keeps its finding");
    assert_eq!(a.workspace, env.root.to_string_lossy(), "still A's record");
    // Accepting the pointer lets B run; A's data survives.
    accept_rel(&env, Some(&env.root.to_string_lossy()), ".").unwrap();
    let (_, guard) = env.begin(true, false).unwrap();
    guard.finish_blocking();
    assert!(
        has(&env, ".vscode", KIND_NEW),
        "A's finding is still listed"
    );
    // A's next begin, at its new path, finds its own finding.
    assert_eq!(
        code(env.begin_at(&moved, true, false)),
        "sandbox_review_required"
    );
    assert!(has(&env, ".vscode", KIND_NEW));
}

#[test]
fn a_new_folder_at_an_old_path_leaves_the_orphan_of_the_moved_folder_alone() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.abandon();
    let moved = move_and_recreate(&env);
    // The CLI settlement: the folder at the recorded path is another one.
    let reports = process_orphans_all(&env.store(), &scan_of(&env)).unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(
        run_files(&env).len(),
        1,
        "the run file stays: {:?}",
        env.files()
    );
    assert!(env.list().workspaces.is_empty(), "nothing is stored for B");
    // B's begin does not process A's run file either.
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert_eq!(run_files(&env).len(), 1, "{:?}", env.files());
    // A's next begin, at its new path, completes it by identity.
    assert_eq!(
        code(env.begin_at(&moved, true, false)),
        "sandbox_review_required"
    );
    assert!(has(&env, ".vscode", KIND_NEW));
    assert!(run_files(&env).is_empty());
}

// ---- I-2: claim before the walk --------------------------------------------------------------------

#[test]
fn an_orphan_made_after_the_walk_is_not_compared_with_the_earlier_walk() {
    let env = Env::new();
    let fired = Arc::new(AtomicBool::new(false));
    let hook_env = (env.root.clone(), env.store_dir.clone());
    let mut settings = env.settings();
    settings.hook = Some(Hook(Arc::new(move |point| {
        if point == "after_walk" && !fired.swap(true, Ordering::SeqCst) {
            // Another run starts, plants `.vscode` and dies, after our walk.
            let mut other = Settings::at(&hook_env.1);
            other.hard_dirs = Some(Vec::new());
            let handle = std::fs::File::open(&hook_env.0).unwrap();
            let (_, guard) =
                begin_blocking(&other, handle.as_fd(), &hook_env.0, true, false).unwrap();
            std::fs::create_dir(hook_env.0.join(".vscode")).unwrap();
            guard.abandon();
        }
        None
    })));
    let handle = std::fs::File::open(&env.root).unwrap();
    let refused = begin_blocking(&settings, handle.as_fd(), &env.root, true, false);
    assert_eq!(
        refused.err().expect("refused").code,
        "sandbox_review_required"
    );
    assert!(has(&env, ".vscode", KIND_NEW));
}

// ---- weak test: the matched_owned retry -------------------------------------------------------------

#[test]
fn owned_records_that_change_during_the_walk_make_begin_walk_again() {
    let env = Env::new();
    run_with(&env, "", |env| env.file("node_modules/p/.env", "x"));
    assert_eq!(env.list().workspaces[0].owned, 1);
    let fired = Arc::new(AtomicBool::new(false));
    let store_dir = env.store_dir.clone();
    let mut settings = env.settings();
    settings.hook = Some(Hook(Arc::new(move |point| {
        if point == "after_walk" && !fired.swap(true, Ordering::SeqCst) {
            // The owned record goes while the walk had already used it.
            for entry in std::fs::read_dir(&store_dir).unwrap() {
                let name = entry.unwrap().file_name().to_string_lossy().into_owned();
                if name.ends_with(".json") && !name.contains(".run-") {
                    std::fs::remove_file(store_dir.join(name)).unwrap();
                }
            }
        }
        None
    })));
    let handle = std::fs::File::open(&env.root).unwrap();
    let (plan, guard) = begin_blocking(&settings, handle.as_fd(), &env.root, true, false).unwrap();
    assert!(
        plan.objects.iter().any(|o| o.path == "node_modules/p/.env"),
        "the walk was repeated without the record: {:?}",
        plan.objects
    );
    guard.abandon();
}

// ---- I-5: staleness against the starting set --------------------------------------------------------

#[test]
fn a_concurrent_finish_keeps_the_owned_records_it_never_knew() {
    let env = Env::new();
    let (_, a) = env.begin(true, false).unwrap();
    env.file("node_modules/p/.env", "made by A");
    let (b_plan, b) = env.begin(true, false).unwrap();
    assert!(
        b_plan
            .objects
            .iter()
            .any(|o| o.path == "node_modules/p/.env")
    );
    a.finish_blocking();
    assert_eq!(env.list().workspaces[0].owned, 1, "A recorded it");
    b.finish_blocking();
    assert_eq!(
        env.list().workspaces.first().map_or(0, |w| w.owned),
        1,
        "B must not delete a record that was not in its starting set"
    );
}

// ---- I-7: gather merges the own record --------------------------------------------------------------

#[test]
fn gather_merges_the_own_record_with_a_record_whose_key_sorts_first() {
    let env = Env::new();
    let store = env.store();
    let id = RootId { dev: 5, ino: 6 };
    let own = Key::new(Path::new("/own"), id);
    let mut other = Key::new(Path::new("/o0"), id);
    for i in 1..2000 {
        if other.hash < own.hash {
            break;
        }
        other = Key::new(Path::new(&format!("/o{i}")), id);
    }
    assert!(other.hash < own.hash);
    let locked = store.lock().unwrap();
    // Two record files of one folder (the same identity under two paths).
    let mut record_a = crate::runtime::review_store::Record::new("/own", id);
    record_a
        .findings
        .push(crate::runtime::review_store::StoredFinding {
            path: "own-finding".into(),
            class: None,
            kind: KIND_NEW.into(),
            reason: "x".into(),
            found_at: 1,
            earlier: None,
        });
    let mut record_b = record_a.clone();
    record_b.findings[0].path = "other-finding".into();
    locked.write_record(&own, &record_a).unwrap();
    locked.write_record(&other, &record_b).unwrap();
    let ws = locked.gather(&own, "/own").unwrap();
    let mut paths: Vec<&str> = ws.record.findings.iter().map(|f| f.path.as_str()).collect();
    paths.sort();
    assert_eq!(paths, vec!["other-finding", "own-finding"]);
}

// ---- minors 8 and 9: trimming ------------------------------------------------------------------------

#[test]
fn the_summary_count_stays_stable_when_the_same_findings_come_back() {
    let env = Env::new();
    let store = env.store();
    let locked = store.lock().unwrap();
    let key = Key::new(&env.root, RootId { dev: 1, ino: 2 });
    let drafts: Vec<Draft> = (0..MAX_FINDINGS + 500)
        .map(|i| Draft::new(&format!("p{i}"), None, KIND_NEW, "x"))
        .collect();
    let mut ws = locked.gather(&key, "w").unwrap();
    ws.add_findings(&drafts);
    ws.commit(&locked).unwrap();
    let summary = |ws: &crate::runtime::review_store::Workspace| {
        ws.record.findings.last().unwrap().reason.clone()
    };
    assert_eq!(
        summary(&ws),
        "500 more changes are not listed; accepting this finding accepts them unseen. Check the whole folder first, for example with `git status --ignored`"
    );
    for _ in 0..3 {
        let mut again = locked.gather(&key, "w").unwrap();
        again.add_findings(&drafts);
        again.commit(&locked).unwrap();
        assert_eq!(
            summary(&again),
            "500 more changes are not listed; accepting this finding accepts them unseen. Check the whole folder first, for example with `git status --ignored`"
        );
    }
}

#[test]
fn trimming_drops_owned_records_before_findings_and_keeps_the_count_exact() {
    let env = Env::new();
    let store = env.store();
    let locked = store.lock().unwrap();
    let key = Key::new(&env.root, RootId { dev: 1, ino: 2 });
    let mut ws = locked.gather(&key, "w").unwrap();
    // 900 findings with long paths and owned records with long paths: over 1 MiB together.
    let drafts: Vec<Draft> = (0..900)
        .map(|i| Draft::new(&format!("{}{i}", "d/".repeat(300)), None, KIND_NEW, "x"))
        .collect();
    ws.add_findings(&drafts);
    let owned: Vec<OwnedRecord> = (0..3000)
        .map(|i| OwnedRecord {
            path: format!("{}{i}", "node_modules/".repeat(40)),
            dev: 1,
            ino: i,
            ctime_ns: 0,
        })
        .collect();
    ws.update_owned(&|_| false, &owned);
    ws.commit(&locked).unwrap();
    let again = locked.gather(&key, "w").unwrap();
    let real = again
        .record
        .findings
        .iter()
        .filter(|f| f.kind != crate::runtime::review_store::KIND_SUMMARY)
        .count();
    assert_eq!(
        real, 900,
        "no finding was dropped while owned records could go"
    );
    assert!(
        again.record.owned.len() < 3000,
        "owned records were trimmed"
    );
}

// ---- exclusive, both directions and nested roots ---------------------------------------------------

#[test]
fn a_live_exclusive_run_refuses_a_plain_launch_and_a_plain_run_refuses_an_exclusive_one() {
    let env = Env::new();
    let (_, exclusive) = env.begin(true, true).unwrap();
    assert_eq!(
        code(env.begin(true, false)),
        "sandbox_busy",
        "plain after exclusive"
    );
    assert_eq!(code(env.begin(false, false)), "sandbox_busy");
    exclusive.abandon();
    let (_, plain) = env.begin(false, false).unwrap();
    assert_eq!(
        code(env.begin(false, true)),
        "sandbox_busy",
        "exclusive after plain"
    );
    plain.abandon();
}

#[test]
fn exclusive_runs_also_exclude_nested_workspaces() {
    let env = Env::new();
    env.dir("inner");
    let inner = env.path("inner");
    let (_, outer) = env.begin(true, true).unwrap();
    assert_eq!(code(env.begin_at(&inner, true, false)), "sandbox_busy");
    outer.finish_blocking();
    let (_, inner_run) = env.begin_at(&inner, true, true).unwrap();
    assert_eq!(code(env.begin(true, false)), "sandbox_busy");
    inner_run.abandon();
}

// ---- M1: no double space in a message --------------------------------------------------------------

#[test]
fn the_store_errors_hold_no_run_of_spaces() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    std::fs::write(env.store_dir.join(env.key().record_name()), "{ garbage").unwrap();
    let report = guard.finish_blocking();
    for note in &report.notes {
        assert!(!note.contains("  "), "double space in {note:?}");
    }
    assert!(!report.notes.is_empty());
    let _ = compare;
}

// ---- the three tests whose names promised more ------------------------------------------------------

#[test]
fn the_owned_cap_keeps_the_file_protected() {
    let env = Env::new();
    // Two runs fill the cap with real files; a third file beyond it is not recorded.
    for batch in 0..2 {
        let (_, guard) = env.begin(true, false).unwrap();
        for i in 0..2000 {
            env.file(&format!("node_modules/b{batch}n{i}/.env"), "x");
        }
        guard.finish_blocking();
    }
    assert_eq!(env.list().workspaces[0].owned, 4000);
    let (_, guard) = env.begin(true, false).unwrap();
    env.file("node_modules/late/.env", "x");
    guard.finish_blocking();
    assert_eq!(env.list().workspaces[0].owned, 4000, "the cap holds");
    let (plan, guard) = env.begin(true, false).unwrap();
    assert!(
        plan.objects
            .iter()
            .any(|o| o.path == "node_modules/late/.env"),
        "the file beyond the cap stays protected"
    );
    guard.finish_blocking();
}

#[test]
fn an_owned_record_whose_identity_changed_does_not_exempt_the_file() {
    let env = Env::new();
    run_with(&env, "", |env| env.file("node_modules/p/.env", "x"));
    std::fs::remove_file(env.path("node_modules/p/.env")).unwrap();
    env.file("node_modules/p/.env", "other");
    let (plan, guard) = env.begin(true, false).unwrap();
    assert!(plan.objects.iter().any(|o| o.path == "node_modules/p/.env"));
    let report = guard.finish_blocking();
    assert_eq!(report.new_findings, 0, "{:?}", report.notes);
    assert!(
        env.list().workspaces.is_empty(),
        "the stale record is gone after the finish: {:?}",
        env.list().workspaces
    );
    // And the file is not owned again: it stays protected.
    let (plan, guard) = env.begin(true, false).unwrap();
    assert!(plan.objects.iter().any(|o| o.path == "node_modules/p/.env"));
    guard.finish_blocking();
}

#[test]
fn a_pre_run_finding_refuses_the_launch_again_until_its_cause_is_gone() {
    let env = Env::new();
    env.link(".vscode", "elsewhere");
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert_eq!(env.list().workspaces[0].findings.len(), 1, "deduplicated");
    assert!(env.list().runs.is_empty(), "a refusal leaves no run file");
    // The finding cannot be accepted while its cause is in the way.
    assert_eq!(code(accept_rel(&env, None, ".vscode")), "review_unresolved");
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    // Cause gone: accepted, and the launch is allowed.
    std::fs::remove_file(env.path(".vscode")).unwrap();
    accept_rel(&env, None, ".vscode").unwrap();
    let (_, guard) = env.begin(true, false).unwrap();
    guard.finish_blocking();
}

// ---- C-2: a check that cannot complete is a pending check --------------------------------------

fn unsearchable(env: &Env, rel: &str) -> Restore {
    env.dir(rel);
    let restore = Restore(env.path(rel));
    std::fs::set_permissions(env.path(rel), std::fs::Permissions::from_mode(0o000)).unwrap();
    restore
}

#[test]
fn a_failed_walk_keeps_the_run_file_and_a_later_walk_reports_what_the_run_planted() {
    if skipped_as_root(
        "a_failed_walk_keeps_the_run_file_and_a_later_walk_reports_what_the_run_planted",
    ) {
        return;
    }
    let env = Env::new();
    env.file(".npmrc", "x");
    let (_, guard) = env.begin(true, false).unwrap();
    // The run removes a protected file (part (a) sees that), plants `sub/.git` (only a walk
    // sees that) and makes a folder unsearchable so that the second walk fails.
    std::fs::remove_file(env.path(".npmrc")).unwrap();
    env.dir("sub/.git");
    let restore = unsearchable(&env, "locked");
    let report = guard.finish_blocking();
    assert!(report.check_pending, "{report:?}");
    assert!(
        report
            .notes
            .iter()
            .any(|n| n.contains("could not complete")),
        "{:?}",
        report.notes
    );
    assert_eq!(report.new_findings, 1, "{:?}", report.notes);
    assert_eq!(report.open_findings, Some(1));
    assert!(has(&env, ".npmrc", KIND_MISSING), "part (a) is stored");
    assert!(!has(&env, ".", KIND_INCOMPLETE), "no `.` finding any more");
    assert_eq!(run_files(&env).len(), 1, "{:?}", env.files());
    let listing = env.list();
    assert!(
        !listing.runs[0].live,
        "the lock is released: a pending check"
    );
    // The retry fails the same way: the retry's own error plus the pending sentence, and the
    // run file stays.
    let error = env.begin(true, false).err().expect("refused");
    assert_eq!(error.code, "sandbox_scan_unsafe");
    assert!(
        error.message.contains(
            "The check of an earlier run in this workspace stays pending until it can complete."
        ),
        "{}",
        error.message
    );
    assert_eq!(run_files(&env).len(), 1);
    // The cause goes: the next launch completes the check against a successful walk and
    // reports the plant.
    std::fs::set_permissions(&restore.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert!(
        has(&env, "sub/.git", KIND_NEW),
        "{:?}",
        env.list().workspaces
    );
    assert!(has(&env, ".npmrc", KIND_MISSING));
    assert!(
        run_files(&env).is_empty(),
        "completed, so the run file goes"
    );
}

#[test]
fn the_retry_error_is_the_error_of_the_retry() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    guard.abandon();
    let mut small = env.settings();
    small.limits.entries = 1;
    env.file("a", "x");
    env.file("b", "x");
    let handle = std::fs::File::open(&env.root).unwrap();
    let error = begin_blocking(&small, handle.as_fd(), &env.root, true, false)
        .err()
        .expect("too many entries");
    assert_eq!(error.code, "sandbox_scan_limit");
    assert!(error.message.contains("stays pending"), "{}", error.message);
    assert_eq!(run_files(&env).len(), 1, "the orphan stays");
    // Without a pending check the sentence is not there.
    let other = Env::new();
    other.file("a", "x");
    other.file("b", "x");
    let handle = std::fs::File::open(&other.root).unwrap();
    let mut small = other.settings();
    small.limits.entries = 1;
    let error = begin_blocking(&small, handle.as_fd(), &other.root, true, false)
        .err()
        .expect("too many entries");
    assert!(!error.message.contains("pending"), "{}", error.message);
}

#[test]
fn the_pending_check_of_a_workspace_that_is_gone_can_be_dropped_only_then() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    guard.abandon();
    let store = env.store();
    // The folder is at its path with its identity: refused, the check can run now.
    let error = drop_pending(&store, &name).unwrap_err();
    assert_eq!(error.code, "review_unresolved");
    assert!(
        error.message.contains("the check can run"),
        "{}",
        error.message
    );
    assert!(
        error
            .message
            .contains("run a sandboxed command in its new place"),
        "{}",
        error.message
    );
    assert_eq!(run_files(&env).len(), 1);
    // Names that are not pending checks.
    assert_eq!(
        drop_pending(&store, "nonsense").unwrap_err().code,
        "review_not_found"
    );
    let missing = env.key().run_name("0123");
    assert_eq!(
        drop_pending(&store, &missing).unwrap_err().code,
        "review_not_found"
    );
    // Moved away: nothing with that identity is at the path any more, so it may go.
    std::fs::rename(&env.root, env.base().join("ws-moved")).unwrap();
    let dropped = drop_pending(&store, &name).unwrap();
    assert_eq!(dropped.reason, DropReason::FolderGone);
    assert!(
        dropped
            .note
            .contains("what that run left in the folder was not checked"),
        "{}",
        dropped.note
    );
    assert!(run_files(&env).is_empty());
}

#[test]
fn a_live_run_is_not_a_pending_check_and_cannot_be_dropped() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let store = env.store();
    let error = drop_pending(&store, guard.run_file_name()).unwrap_err();
    assert_eq!(error.code, "sandbox_busy");
    guard.finish_blocking();
}

#[test]
fn a_run_file_that_cannot_be_read_is_a_pending_check_that_blocks_until_dropped() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    guard.abandon();
    std::fs::write(env.store_dir.join(&name), "{ garbage").unwrap();
    let text = message(env.begin(true, false));
    assert!(text.contains("cannot complete"), "{text}");
    assert!(text.contains("cannot be read"), "{text}");
    assert!(!text.contains("0 finding"), "{text}");
    assert_eq!(run_files(&env).len(), 1, "kept: {:?}", env.files());
    assert!(env.list().workspaces.is_empty(), "no `.` finding is stored");
    let listing = env.list();
    assert!(listing.runs[0].broken && !listing.runs[0].live);
    assert_eq!(
        project_block(&env.settings(), &env.root).unwrap(),
        Some(ProjectBlock::OrphanRun)
    );
    // Dropping it is allowed, and the workspace runs again.
    let dropped = drop_pending(&env.store(), &name).unwrap();
    assert_eq!(dropped.reason, DropReason::Broken);
    assert!(env.begin(true, false).is_ok());
}

#[test]
fn a_run_file_that_cannot_even_be_opened_is_broken_too() {
    let env = Env::new();
    let store = env.store();
    let key = env.key();
    let name = key.run_name("linked");
    let target = env.base().join("not-a-run-file");
    std::fs::write(&target, "keep me").unwrap();
    std::os::unix::fs::symlink(&target, env.store_dir.join(&name)).unwrap();
    let locked = store.lock().unwrap();
    assert!(matches!(
        store.open_run(&locked, &name).unwrap(),
        RunState::Broken(_)
    ));
    drop(locked);
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert!(list_all(&store).unwrap().runs[0].broken);
    drop_pending(&store, &name).unwrap();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "keep me");
    assert!(env.begin(true, false).is_ok());
}

// ---- C-1 and I-4 with an injected failure ----------------------------------------------------------

fn failing_commits(env: &Env) -> (Settings, Arc<AtomicBool>) {
    let armed = Arc::new(AtomicBool::new(false));
    let flag = armed.clone();
    let mut settings = env.settings();
    settings.hook = Some(Hook(Arc::new(move |point| {
        (point == "commit" && flag.load(Ordering::SeqCst)).then(|| "disk full".to_owned())
    })));
    (settings, armed)
}

fn begin_with(settings: &Settings, env: &Env) -> Result<(LaunchPlan, RunGuard)> {
    let handle = std::fs::File::open(&env.root).unwrap();
    begin_blocking(settings, handle.as_fd(), &env.root, true, false)
}

#[test]
fn a_record_that_cannot_be_stored_keeps_the_run_file_of_a_finish() {
    let env = Env::new();
    let (settings, armed) = failing_commits(&env);
    let (_, guard) = begin_with(&settings, &env).unwrap();
    env.dir(".vscode");
    armed.store(true, Ordering::SeqCst);
    let report = guard.finish_blocking();
    assert!(report.check_pending, "{report:?}");
    assert_eq!(report.open_findings, None);
    assert_eq!(
        report.new_findings, 1,
        "the finding is the run's, stored or not"
    );
    assert!(
        matches!(&report.pending_why, Some(PendingWhy::NotStored(why)) if why.contains("disk full")),
        "the check completed but its findings were not stored: {:?}",
        report.pending_why
    );
    assert!(
        report.notes.iter().any(|n| n.contains("disk full")),
        "{:?}",
        report.notes
    );
    assert_eq!(run_files(&env).len(), 1, "removed before it was stored");
    armed.store(false, Ordering::SeqCst);
    let text = message(env.begin(true, false));
    assert!(text.contains("1 finding"), "{text}");
    assert!(has(&env, ".vscode", KIND_NEW));
    assert!(run_files(&env).is_empty());
}

#[test]
fn a_record_that_cannot_be_stored_keeps_the_orphan_run_file_of_a_begin() {
    let env = Env::new();
    let (settings, armed) = failing_commits(&env);
    let (_, guard) = begin_with(&settings, &env).unwrap();
    env.dir(".vscode");
    guard.abandon();
    armed.store(true, Ordering::SeqCst);
    let error = begin_with(&settings, &env).err().expect("the store failed");
    assert_eq!(error.code, "sandbox_review_store_unusable");
    assert!(error.message.contains("disk full"), "{}", error.message);
    assert_eq!(run_files(&env).len(), 1, "removed before it was stored");
    armed.store(false, Ordering::SeqCst);
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert!(has(&env, ".vscode", KIND_NEW));
}

#[test]
fn a_record_that_cannot_be_stored_keeps_the_run_file_of_the_settlement() {
    let env = Env::new();
    let (settings, armed) = failing_commits(&env);
    let (_, guard) = begin_with(&settings, &env).unwrap();
    env.dir(".vscode");
    guard.abandon();
    armed.store(true, Ordering::SeqCst);
    let store = settings.open_store().unwrap();
    let scan = |root: BorrowedFd<'_>, path: &Path, owned: &[OwnedRecord]| {
        env.settings().scan(root, path, owned)
    };
    assert!(process_orphans_all(&store, &scan).is_err());
    assert_eq!(run_files(&env).len(), 1);
    armed.store(false, Ordering::SeqCst);
    let reports = process_orphans_all(&store, &scan).unwrap();
    assert_eq!(reports[0].new_findings, 1);
    assert!(run_files(&env).is_empty());
}

// ---- I-1: the pointer finding ------------------------------------------------------------------------

/// Another folder's record at the path of the workspace (a made-up identity), with findings.
fn plant_other_folder(env: &Env, ino: u64, paths: &[&str]) -> crate::runtime::review_store::Key {
    let store = env.store();
    let locked = store.lock().unwrap();
    let key = crate::runtime::review_store::Key::new(&env.root, RootId { dev: 7, ino });
    let mut record = Record::new(&env.root.to_string_lossy(), key.root);
    for path in paths {
        record.findings.push(StoredFinding {
            path: (*path).to_owned(),
            class: None,
            kind: KIND_NEW.to_owned(),
            reason: "planted".to_owned(),
            found_at: 1,
            earlier: None,
        });
    }
    locked.write_record(&key, &record).unwrap();
    key
}

#[test]
fn the_pointer_finding_blocks_the_new_folder_and_is_accepted_once() {
    let env = Env::new();
    let other = plant_other_folder(&env, 9, &["a", "b"]);
    let before = std::fs::read(env.store_dir.join(other.record_name())).unwrap();
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let listing = env.list();
    let mine = listing
        .workspaces
        .iter()
        .find(|w| w.root == env.key().root)
        .expect("the new folder has a record");
    assert_eq!(mine.findings.len(), 1);
    let pointer = &mine.findings[0];
    assert_eq!(
        (pointer.path.as_str(), pointer.kind.as_str()),
        (".", KIND_EARLIER)
    );
    assert_eq!(pointer.earlier, Some(other.text()));
    assert!(
        pointer.reason.contains("(7:9) with 2 open findings"),
        "{}",
        pointer.reason
    );
    assert!(pointer.reason.contains("a, b"), "{}", pointer.reason);
    // The other folder's data is untouched.
    assert_eq!(
        std::fs::read(env.store_dir.join(other.record_name())).unwrap(),
        before
    );
    // The gate sees it before and after the acceptance.
    assert_eq!(
        project_block(&env.settings(), &env.root).unwrap(),
        Some(ProjectBlock::OpenFindings(1))
    );
    accept_rel(&env, Some(&env.key().text()), ".").unwrap();
    let store = env.store();
    let locked = store.lock().unwrap();
    let ws = locked.gather(&env.key(), "w").unwrap();
    assert_eq!(ws.record.acknowledged, vec![other.text()]);
    assert!(ws.record.findings.is_empty());
    drop(locked);
    assert_eq!(project_block(&env.settings(), &env.root).unwrap(), None);
    for _ in 0..2 {
        let (_, guard) = env.begin(true, false).unwrap();
        assert_eq!(guard.finish_blocking(), clean());
    }
    assert_eq!(
        std::fs::read(env.store_dir.join(other.record_name())).unwrap(),
        before,
        "still the other folder's"
    );
}

#[test]
fn the_pointer_goes_when_the_other_folders_data_is_resolved() {
    let env = Env::new();
    let other = plant_other_folder(&env, 9, &["a"]);
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert!(has(&env, ".", KIND_EARLIER));
    // The other folder's finding is accepted (by its key); nothing points at it any more.
    accept_rel(&env, Some(&other.text()), "a").unwrap();
    let (_, guard) = env.begin(true, false).unwrap();
    guard.finish_blocking();
    assert!(!has(&env, ".", KIND_EARLIER));
}

#[test]
fn another_folders_run_file_at_the_path_blocks_through_the_gate() {
    let env = Env::new();
    // A pending check of another folder (a made-up identity) with the path hash of this one.
    let store = env.store();
    let other = crate::runtime::review_store::Key::new(&env.root, RootId { dev: 7, ino: 11 });
    let locked = store.lock().unwrap();
    let run = crate::runtime::review_store::RunFile {
        schema: crate::runtime::review_store::SCHEMA,
        workspace: env.root.to_string_lossy().into_owned(),
        root: other.root,
        pid: 1,
        writable: true,
        exclusive: false,
        started_at: 0,
        owned: Vec::new(),
        plan: LaunchPlan::default(),
        processes: Vec::new(),
    };
    let (_, fd) = store.create_run_file(&locked, &other, &run).unwrap();
    drop(fd);
    drop(locked);
    assert_eq!(
        project_block(&env.settings(), &env.root).unwrap(),
        Some(ProjectBlock::EarlierFolder(1))
    );
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert_eq!(run_files(&env).len(), 1, "its run file is not touched");
    accept_rel(&env, Some(&env.key().text()), ".").unwrap();
    assert_eq!(project_block(&env.settings(), &env.root).unwrap(), None);
    assert!(env.begin(true, false).is_ok());
}

// ---- I-3: the liveness check runs after the claim ----------------------------------------------------

#[test]
fn the_liveness_check_runs_after_the_orphan_is_claimed_and_a_busy_one_is_released() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    env.dir(".vscode");
    guard.abandon();
    let store = env.store();
    let scan = |root: BorrowedFd<'_>, path: &Path, owned: &[OwnedRecord]| {
        env.settings().scan(root, path, owned)
    };
    let seen = Arc::new(Mutex::new(None));
    let (dir, probe_name, seen_in) = (env.store_dir.clone(), name.clone(), seen.clone());
    let busy = move |_: &RunFile| {
        let other = Store::open(&dir).unwrap();
        let locked = other.lock().unwrap();
        let state = other.open_run(&locked, &probe_name).unwrap();
        *seen_in.lock().unwrap() = Some(matches!(state, RunState::Claimed(_)));
        true
    };
    let settled = process_orphans_unless_busy(&store, &scan, &busy).unwrap();
    assert_eq!(
        *seen.lock().unwrap(),
        Some(true),
        "the orphan was claimed when `busy` ran"
    );
    assert_eq!(settled.kept.len(), 1);
    // Released again, and kept.
    let reopened = Store::open(&env.store_dir).unwrap();
    let locked = reopened.lock().unwrap();
    assert!(matches!(
        reopened.open_run(&locked, &name).unwrap(),
        RunState::Orphan(..)
    ));
    drop(locked);
    assert!(env.list().workspaces.is_empty());
}
