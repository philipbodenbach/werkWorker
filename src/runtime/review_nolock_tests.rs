//! Tests of design 12.4: a store folder without `.lock`, and the uninstall that renames the store
//! folder away before it deletes it.
use super::*;
use crate::runtime::review_guard::test_support::{Env, code};
use crate::runtime::review_ops::{project_block, remove_store, removing_leftovers};
use crate::runtime::review_store::{DirState, Hook, Store};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// A store with one finding whose `.lock` was deleted (an interrupted uninstall, a cleanup
/// tool).
fn damaged(env: &Env) -> Vec<String> {
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.finish_blocking();
    let names = env.files();
    assert_eq!(names.len(), 1, "{names:?}");
    std::fs::remove_file(env.store_dir.join(".lock")).unwrap();
    names
}

#[test]
fn a_store_folder_that_holds_data_but_no_lock_file_blocks_the_gate() {
    let env = Env::new();
    let names = damaged(&env);
    let error = project_block(&env.settings(), &env.root).unwrap_err();
    assert_eq!(error.code, "sandbox_review_store_unusable");
    assert!(
        error.message.contains("holds data but no lock file"),
        "{}",
        error.message
    );
    assert!(
        error.message.contains("ww sandbox review"),
        "{}",
        error.message
    );
    assert_eq!(
        env.settings().dir_state().unwrap(),
        DirState::Damaged(names)
    );
    // Nothing was repaired by looking.
    assert!(!env.store_dir.join(".lock").exists());
}

#[test]
fn a_missing_or_empty_store_folder_is_no_store() {
    let env = Env::new();
    assert_eq!(env.settings().dir_state().unwrap(), DirState::Missing);
    assert!(env.settings().open_existing_store().unwrap().is_none());
    std::fs::create_dir_all(&env.store_dir).unwrap();
    assert_eq!(env.settings().dir_state().unwrap(), DirState::Empty);
    assert!(env.settings().open_existing_store().unwrap().is_none());
    assert_eq!(project_block(&env.settings(), &env.root).unwrap(), None);
    assert!(!env.store_dir.join(".lock").exists(), "nothing was created");
}

#[test]
fn opening_with_create_repairs_the_store_and_the_findings_are_there_again() {
    let env = Env::new();
    damaged(&env);
    // The launch (and `ww sandbox review`) open with create: `.lock` is made, and the finding
    // that the records still hold blocks the launch.
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert!(env.store_dir.join(".lock").exists());
    assert_eq!(env.settings().dir_state().unwrap(), DirState::Store);
    assert_eq!(env.list().workspaces[0].findings.len(), 1);
}

#[test]
fn the_uninstall_dry_run_lists_the_files_of_a_damaged_store_and_the_real_run_removes_them() {
    let env = Env::new();
    let names = damaged(&env);
    let dry = remove_store(&env.settings(), true).unwrap();
    assert!(dry.existed && !dry.removed, "{dry:?}");
    assert_eq!(dry.damaged, names);
    assert!(env.store_dir.exists(), "a dry run changes nothing");
    let done = remove_store(&env.settings(), false).unwrap();
    assert!(done.removed, "{done:?}");
    assert!(!env.store_dir.exists());
    assert!(removing_leftovers(&env.store_dir).is_empty());
}

#[test]
fn the_uninstall_dry_run_lists_run_files_and_claim_files_too() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let orphan = guard.run_file_name().to_owned();
    guard.abandon();
    std::fs::write(
        env.store_dir
            .join(orphan.replace(".run-", ".claim-").trim_end_matches(".json")),
        "",
    )
    .unwrap();
    let dry = remove_store(&env.settings(), true).unwrap();
    assert_eq!(dry.runs.len(), 1, "{dry:?}");
    assert_eq!(dry.runs[0].name, orphan);
    assert_eq!(dry.runs[0].state, "orphan run");
    assert_eq!(dry.claims.len(), 1, "{dry:?}");
    assert!(env.store_dir.exists());
    remove_store(&env.settings(), false).unwrap();
    assert!(!env.store_dir.exists());
}

#[test]
fn leftover_renamed_folders_are_listed_and_removed() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    guard.finish_blocking();
    let leftover = env.store_dir.with_file_name(".sandbox-review.removing-abc");
    std::fs::create_dir_all(&leftover).unwrap();
    std::fs::write(leftover.join("junk"), "x").unwrap();
    assert_eq!(removing_leftovers(&env.store_dir), vec![leftover.clone()]);
    let dry = remove_store(&env.settings(), true).unwrap();
    assert_eq!(dry.leftovers, vec![leftover.clone()]);
    assert!(leftover.exists());
    remove_store(&env.settings(), false).unwrap();
    assert!(!leftover.exists());
    assert!(!env.store_dir.exists());
    // Leftovers alone (the store folder is gone) are removed too.
    std::fs::create_dir_all(&leftover).unwrap();
    let again = remove_store(&env.settings(), false).unwrap();
    assert!(!again.existed && again.removed, "{again:?}");
    assert!(!leftover.exists());
}

#[test]
fn a_launch_that_waits_during_the_uninstall_ends_up_in_a_new_store() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.finish_blocking();
    let second = env.base().join("ws2");
    std::fs::create_dir(&second).unwrap();
    let launched: Arc<Mutex<Option<std::sync::mpsc::Receiver<Result<RunGuard>>>>> =
        Arc::new(Mutex::new(None));
    let inspected: Arc<Mutex<Option<Vec<String>>>> = Arc::new(Mutex::new(None));
    let (plain, store_dir, slot, seen) = (
        env.settings(),
        env.store_dir.clone(),
        launched.clone(),
        inspected.clone(),
    );
    let mut settings = env.settings();
    settings.hook = Some(Hook(Arc::new(move |point| {
        match point {
            // The uninstall holds the store lock: a launch that starts now has to wait for it.
            "removal_locked" => {
                let (plain, second) = (plain.clone(), second.clone());
                let (tx, rx) = std::sync::mpsc::channel();
                *slot.lock().unwrap() = Some(rx);
                std::thread::spawn(move || {
                    let handle = std::fs::File::open(&second).unwrap();
                    let _ = tx.send(
                        begin_blocking(&plain, handle.as_fd(), &second, true, false)
                            .map(|(_, g)| g),
                    );
                });
                std::thread::sleep(Duration::from_millis(300));
            }
            // The folder is renamed and the lock released: the waiting launch goes on, in a new
            // store, and nothing of it lands in the folder that is being removed.
            "removing" => {
                let guard = slot
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(20))
                    .expect("the waiting launch ends in bounded time")
                    .unwrap();
                let renamed: Vec<_> = removing_leftovers(&store_dir);
                assert_eq!(renamed.len(), 1, "the store folder was renamed first");
                let held: Vec<String> = std::fs::read_dir(&renamed[0])
                    .unwrap()
                    .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .collect();
                *seen.lock().unwrap() = Some(held);
                guard.abandon();
            }
            _ => {}
        }
        None
    })));
    remove_store(&settings, false).unwrap();
    let held = inspected.lock().unwrap().take().expect("the hook ran");
    assert!(
        held.iter().all(|n| !n.contains(".run-")),
        "the removed folder holds the launch's files: {held:?}"
    );
    assert!(removing_leftovers(&env.store_dir).is_empty());
    // The launch lives in a new, separate store folder at the old path.
    let names = env.files();
    assert_eq!(
        names.iter().filter(|n| n.contains(".run-")).count(),
        1,
        "{names:?}"
    );
    assert!(
        names
            .iter()
            .all(|n| !n.ends_with(".json") || n.contains(".run-")),
        "{names:?}"
    );
}

#[test]
fn a_store_that_is_only_read_fails_at_once_when_its_lock_file_disappears() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    guard.finish_blocking();
    let store = Store::open_existing_as(
        &env.store_dir,
        launch_scan::effective_uid(),
        Duration::from_secs(20),
    )
    .unwrap()
    .unwrap();
    std::fs::remove_file(env.store_dir.join(".lock")).unwrap();
    let started = Instant::now();
    let error = store.lock().err().expect("the lock file is gone");
    assert_eq!(error.code, "sandbox_review_store_unusable");
    assert!(
        error.message.contains("lock file disappeared"),
        "{}",
        error.message
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    // A store that creates its lock file makes it again instead.
    let creating = env.settings().open_store().unwrap();
    std::fs::remove_file(env.store_dir.join(".lock")).unwrap();
    assert!(creating.lock().is_ok());
}
