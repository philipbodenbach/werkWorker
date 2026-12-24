//! Tests of design 12.7 and of the store rules the mutation checks need: part (a) after a failed
//! walk, the settlement's commit before removal, the pointer text, the finish hint, the lock
//! rules and the errno seam.
use super::*;
use crate::runtime::review_guard::test_support::{Env, code, message};
use crate::runtime::review_ops::{drop_pending, list_all, process_orphans_all};
use crate::runtime::review_store::{
    Hook, KIND_EARLIER, KIND_MISSING, MAX_ACKNOWLEDGED, Record, Store,
};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

fn run_files(env: &Env) -> Vec<String> {
    env.files()
        .into_iter()
        .filter(|n| n.contains(".run-"))
        .collect()
}

#[test]
fn a_begin_whose_own_walk_fails_still_commits_part_a_of_its_claimed_orphans() {
    let env = Env::new();
    env.file(".npmrc", "x");
    let (_, guard) = env.begin(true, false).unwrap();
    guard.abandon();
    std::fs::remove_file(env.path(".npmrc")).unwrap();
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
    let listing = env.list();
    assert!(
        listing.workspaces[0]
            .findings
            .iter()
            .any(|f| f.path == ".npmrc" && f.kind == KIND_MISSING),
        "{listing:?}"
    );
    assert_eq!(run_files(&env).len(), 1, "the run file stays");
    assert!(
        env.files().iter().all(|n| !n.contains(".claim-")),
        "{:?}",
        env.files()
    );
}

#[test]
fn the_settlement_keeps_a_clean_orphan_while_the_record_cannot_be_read() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    guard.abandon();
    std::fs::write(env.store_dir.join(env.key().record_name()), "garbage").unwrap();
    let store = env.store();
    let reports = process_orphans_all(&store, &|root, path, owned| {
        env.settings().scan(root, path, owned)
    })
    .unwrap();
    assert!(reports[0].incomplete.is_some(), "{reports:?}");
    assert_eq!(run_files(&env).len(), 1, "the run file stays on Blocked");
}

#[test]
fn an_existing_pointer_says_what_is_true_now() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.finish_blocking();
    std::fs::rename(&env.root, env.base().join("ws-old")).unwrap();
    std::fs::create_dir(&env.root).unwrap();
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let first = pointer_reason(&env);
    assert!(first.contains("with 1 open finding"), "{first}");
    // The other folder gains a finding; the next launch updates the same pointer.
    let old = env.base().join("ws-old");
    let key = {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(&old).unwrap();
        Key::new(
            &env.root,
            RootId {
                dev: m.dev(),
                ino: m.ino(),
            },
        )
    };
    let store = env.store();
    let locked = store.lock().unwrap();
    let mut ws = locked.gather(&key, &env.root.to_string_lossy()).unwrap();
    ws.add_findings(&[Draft::new("b", None, "new", "x")]);
    ws.commit(&locked).unwrap();
    drop(locked);
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let second = pointer_reason(&env);
    assert!(second.contains("with 2 open findings"), "{second}");
    assert_eq!(
        env.list()
            .workspaces
            .iter()
            .flat_map(|w| &w.findings)
            .filter(|f| f.kind == KIND_EARLIER)
            .count(),
        1
    );
}

fn pointer_reason(env: &Env) -> String {
    env.list()
        .workspaces
        .iter()
        .flat_map(|w| w.findings.iter())
        .find(|f| f.kind == KIND_EARLIER)
        .map(|f| f.reason.clone())
        .expect("a pointer")
}

#[test]
fn the_hint_tells_apart_an_incomplete_check_and_findings_that_could_not_be_stored() {
    let error = WorkerError::new("sandbox_busy", "The run failed.");
    let mut report = FinishReport {
        check_pending: true,
        pending_why: Some(PendingWhy::Incomplete("the walk failed".into())),
        ..FinishReport::default()
    };
    let text = with_review_hint(error.clone(), &report).message;
    assert!(
        text.contains("could not complete (the walk failed) and stays pending"),
        "{text}"
    );
    report.pending_why = Some(PendingWhy::NotStored("disk full".into()));
    let text = with_review_hint(error, &report).message;
    assert!(
        text.contains("completed, but its findings could not be stored (disk full); it stays pending until they can be"),
        "{text}"
    );
}

#[test]
fn a_pending_check_is_filtered_by_its_run_file_not_by_the_workspace_text() {
    use crate::runtime::review_ops::Kept;
    use crate::runtime::review_render::render_review;
    let env = Env::new();
    let (_, g) = env.begin(true, false).unwrap();
    g.abandon();
    let listing = list_all(&env.store()).unwrap();
    let ws = listing.runs[0].workspace.clone().unwrap();
    // Another run file with the same workspace text is kept; this one is not hidden.
    let kept = [Kept {
        run_file: "other.run-x.json".into(),
        workspace: ws,
    }];
    assert!(render_review(&listing, &[], &kept).contains("Pending checks"));
}

#[test]
fn a_busy_message_does_not_claim_another_process() {
    let env = Env::new();
    let (_, g) = env.begin(true, true).unwrap();
    let text = message(env.begin(true, false));
    assert!(text.contains("possibly from this process"), "{text}");
    assert!(!text.contains("Another werkWorker process"), "{text}");
    g.finish_blocking();
}

#[test]
fn merging_records_caps_the_acknowledged_keys() {
    let env = Env::new();
    let key = env.key();
    let mut record = Record::new(&env.root.to_string_lossy(), key.root);
    record.acknowledged = (0..MAX_ACKNOWLEDGED + 10)
        .map(|i| format!("k{i}"))
        .collect();
    let other = Key::new(Path::new("/elsewhere"), key.root);
    let store = env.store();
    let locked = store.lock().unwrap();
    locked.write_record(&other, &record).unwrap();
    let ws = locked.gather(&key, &env.root.to_string_lossy()).unwrap();
    assert_eq!(ws.record.acknowledged.len(), MAX_ACKNOWLEDGED);
    assert_eq!(
        ws.record.acknowledged.last().unwrap(),
        &format!("k{}", MAX_ACKNOWLEDGED + 9)
    );
}

#[test]
fn a_live_run_whose_baseline_cannot_be_read_counts_as_exclusive() {
    let env = Env::new();
    let (_, g) = env.begin(true, false).unwrap();
    let name = g.run_file_name().to_owned();
    // Same name, new content nobody can parse, lock kept by a second description.
    g.abandon();
    std::fs::write(env.store_dir.join(&name), "garbage").unwrap();
    let held = std::fs::File::open(env.store_dir.join(&name)).unwrap();
    // SAFETY: flock on an open descriptor.
    assert_eq!(
        unsafe { libc::flock(held.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(code(env.begin(true, false)), "sandbox_busy");
}

fn errno_hook(file_part: &'static str, errno: i32) -> Option<Hook> {
    Some(Hook(Arc::new(move |point| {
        (point.starts_with("flock:") && point.contains(file_part)).then(|| errno.to_string())
    })))
}

#[test]
fn a_fatal_flock_error_on_the_lock_file_is_an_error_at_once() {
    let env = Env::new();
    let mut settings = env.settings();
    settings.lock_wait = Duration::from_secs(20);
    settings.hook = errno_hook(".lock", libc::ENOLCK);
    let started = Instant::now();
    let error = settings
        .open_store()
        .unwrap()
        .lock()
        .err()
        .expect("ENOLCK is fatal");
    assert!(
        error.message.contains("cannot be locked"),
        "{}",
        error.message
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn a_fatal_flock_error_on_a_run_file_is_an_error_not_a_live_run() {
    let env = Env::new();
    let (_, g) = env.begin(true, false).unwrap();
    g.abandon();
    let mut settings = env.settings();
    settings.hook = errno_hook(".run-", libc::ENOLCK);
    let store = settings.open_store().unwrap();
    let locked = store.lock().unwrap();
    let name = run_files(&env).remove(0);
    let error = store.probe_run(&locked, &name).err().expect("fatal");
    assert!(
        error.message.contains("cannot be locked"),
        "{}",
        error.message
    );
}

#[test]
fn a_lock_on_a_replaced_folder_is_dropped_even_when_the_old_file_still_has_links() {
    let env = Env::new();
    let first = env.settings().open_store().unwrap();
    drop(first.lock().unwrap());
    let fired = Arc::new(AtomicBool::new(false));
    let dir = env.store_dir.clone();
    let mut settings = env.settings();
    settings.hook = Some(Hook(Arc::new(move |point| {
        if point == "lock_opened" && !fired.swap(true, Ordering::SeqCst) {
            // Between the open of `.lock` and its flock the folder is renamed away and a new
            // one is made: the old `.lock` keeps its link, but the path names another inode.
            std::fs::rename(&dir, dir.with_file_name("moved-store")).unwrap();
            drop(Store::open(&dir).unwrap());
        }
        None
    })));
    let store = settings.open_store().unwrap();
    let locked = store.lock().unwrap();
    locked
        .write_record(&env.key(), &Record::new("w", env.key().root))
        .unwrap();
    assert!(env.store_dir.join(env.key().record_name()).exists());
    assert!(
        !env.base()
            .join("moved-store")
            .join(env.key().record_name())
            .exists()
    );
}

#[test]
fn threads_of_one_store_exclude_each_other_even_without_the_lock_file() {
    let env = Env::new();
    let store = Arc::new(
        Store::open_as(
            &env.store_dir,
            launch_scan::effective_uid(),
            Duration::from_millis(400),
        )
        .unwrap(),
    );
    let held = store.lock().unwrap();
    // The lock file is unlinked while the lock is held: flock alone would let a second thread in.
    std::fs::remove_file(env.store_dir.join(".lock")).unwrap();
    let other = store.clone();
    let started = Instant::now();
    // The second thread reports through a channel, so a wait without a bound fails the test
    // after 5 s instead of hanging it.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(other.lock().map(|_| ()));
    });
    let result = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the wait for the store lock is bounded");
    assert!(
        result.is_err(),
        "a second thread got the lock while it was held"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    drop(held);
}

#[test]
fn dropping_a_pending_check_of_a_live_run_is_busy() {
    let env = Env::new();
    let (_, g) = env.begin(true, false).unwrap();
    assert_eq!(
        code(drop_pending(&env.store(), g.run_file_name())),
        "sandbox_busy"
    );
    g.finish_blocking();
}

// ---- 14.2 (I-1): the one private route to another store ----------------------------------------

#[tokio::test]
async fn the_private_store_route_reaches_the_launch_settings_and_only_inside_its_scope() {
    use crate::runtime::review_guard::{private_store, with_private_store};
    assert_eq!(private_store(), None, "no route outside a scope");
    let dir = std::path::PathBuf::from("/private-store-of-the-probe");
    let seen = with_private_store(dir.clone(), async {
        // The route survives awaits of the same task.
        tokio::task::yield_now().await;
        private_store()
    })
    .await;
    assert_eq!(seen, Some(dir));
    assert_eq!(private_store(), None, "the scope ended");
}

#[tokio::test]
async fn a_sandbox_launch_inside_the_private_route_uses_that_store_and_otherwise_the_standard_one()
{
    use crate::runtime::Sandbox;
    #[cfg(target_os = "linux")]
    use crate::runtime::linux_review::settings;
    #[cfg(target_os = "macos")]
    use crate::runtime::macos::review::settings;
    use crate::runtime::review_guard::with_private_store;
    let sandbox = Sandbox::default();
    let dir = std::path::PathBuf::from("/private-store-of-the-probe");
    let inside =
        with_private_store(dir.clone(), async { settings(&sandbox).unwrap().store_dir }).await;
    assert_eq!(inside, dir);
    // Without the route the launch uses the store of the user, the one the gate reads.
    assert_eq!(
        settings(&sandbox).unwrap().store_dir,
        crate::runtime::review_store::default_store_dir().unwrap()
    );
}
