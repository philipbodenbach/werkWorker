//! Tests of design 12.1: a claim of a run file is visible (a claim file), so nobody launches
//! while an earlier run of the workspace is being checked.
use super::*;
use crate::runtime::review_guard::test_support::Env;
use crate::runtime::review_ops::{
    ProjectBlock, drop_pending, list_all, process_orphans_all, process_orphans_unless_busy,
    project_block, remove_store,
};
use crate::runtime::review_render::render_review;
use crate::runtime::review_store::{Hook, Probe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

type Seen = Arc<Mutex<Option<std::result::Result<(), (String, String)>>>>;

/// Settings whose `after_walk` point runs `during` once.
fn after_walk(env: &Env, during: impl Fn() + Send + Sync + 'static) -> Settings {
    let fired = Arc::new(AtomicBool::new(false));
    let mut settings = env.settings();
    settings.hook = Some(Hook(Arc::new(move |point| {
        if point == "after_walk" && !fired.swap(true, Ordering::SeqCst) {
            during();
        }
        None
    })));
    settings
}

fn orphan(env: &Env, root: &Path) -> String {
    let (_, guard) = env.begin_at(root, true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    guard.abandon();
    name
}

fn claim_files(env: &Env) -> Vec<String> {
    env.files()
        .into_iter()
        .filter(|n| n.contains(".claim-"))
        .collect()
}

#[test]
fn a_begin_that_holds_a_claim_refuses_a_plain_begin_with_sandbox_busy() {
    let env = Env::new();
    orphan(&env, &env.root);
    let seen: Seen = Arc::new(Mutex::new(None));
    let (other, slot, root) = (env.settings(), seen.clone(), env.root.clone());
    let settings = after_walk(&env, move || {
        let handle = std::fs::File::open(&root).unwrap();
        let result = begin_blocking(&other, handle.as_fd(), &root, true, false)
            .map(|_| ())
            .map_err(|e| (e.code, e.message));
        *slot.lock().unwrap() = Some(result);
    });
    let handle = std::fs::File::open(&env.root).unwrap();
    let (_, guard) = begin_blocking(&settings, handle.as_fd(), &env.root, true, false).unwrap();
    let (code, text) = seen
        .lock()
        .unwrap()
        .take()
        .expect("the hook ran")
        .expect_err("a plain begin while a claim is held must be refused");
    assert_eq!(code, "sandbox_busy", "{text}");
    assert!(text.contains("checking an earlier run"), "{text}");
    assert!(text.contains("(possibly this one)"), "{text}");
    assert!(
        text.contains(&env.root.to_string_lossy().into_owned()),
        "{text}"
    );
    guard.finish_blocking();
    assert!(claim_files(&env).is_empty(), "{:?}", env.files());
}

#[test]
fn the_settlement_that_holds_a_claim_refuses_a_plain_begin() {
    let env = Env::new();
    orphan(&env, &env.root);
    let seen: Seen = Arc::new(Mutex::new(None));
    let store = env.store();
    let scan = |root: BorrowedFd<'_>, path: &Path, owned: &[OwnedRecord]| {
        let result = env
            .begin(true, false)
            .map(|_| ())
            .map_err(|e| (e.code, e.message));
        seen.lock().unwrap().get_or_insert(result);
        env.settings().scan(root, path, owned)
    };
    process_orphans_all(&store, &scan).unwrap();
    let (code, text) = seen
        .lock()
        .unwrap()
        .take()
        .expect("the walk ran")
        .expect_err("a plain begin while the settlement holds a claim must be refused");
    assert_eq!(code, "sandbox_busy", "{text}");
    drop(store);
    assert!(claim_files(&env).is_empty(), "{:?}", env.files());
}

#[test]
fn the_gate_the_listing_and_the_drop_see_a_claim() {
    let env = Env::new();
    let name = orphan(&env, &env.root);
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let (settings, root, slot) = (env.settings(), env.root.clone(), seen.clone());
    let during = after_walk(&env, move || {
        let mut out = Vec::new();
        let block = project_block(&settings, &root).unwrap();
        out.push(format!("gate {block:?}"));
        let store = settings.open_store().unwrap();
        let listing = list_all(&store).unwrap();
        let text = render_review(&listing, &[], &[]);
        out.push(format!("listing {text}"));
        out.push(format!(
            "drop {}",
            drop_pending(&store, &name).unwrap_err().code
        ));
        out.push(format!(
            "uninstall {}",
            remove_store(&settings, false).unwrap_err().code
        ));
        *slot.lock().unwrap() = out;
    });
    let handle = std::fs::File::open(&env.root).unwrap();
    let (_, guard) = begin_blocking(&during, handle.as_fd(), &env.root, true, false).unwrap();
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen[0], format!("gate {:?}", Some(ProjectBlock::OrphanRun)));
    assert!(
        seen[1].contains("being checked by a werkWorker process (possibly this one)"),
        "{}",
        seen[1]
    );
    assert!(!seen[1].contains("Live runs"), "{}", seen[1]);
    assert_eq!(seen[2], "drop sandbox_busy");
    assert_eq!(seen[3], "uninstall sandbox_busy");
    guard.finish_blocking();
}

#[test]
fn a_stale_claim_file_is_not_a_claim_and_is_cleaned() {
    let env = Env::new();
    let (_, live) = env.begin(true, false).unwrap();
    let run = live.run_file_name().to_owned();
    // A claimer died: its claim file stays, nobody holds it.
    let stale = run
        .replace(".run-", ".claim-")
        .trim_end_matches(".json")
        .to_owned();
    std::fs::write(env.store_dir.join(&stale), "").unwrap();
    // The live run is live (a plain begin is not refused), and the stale file goes.
    let (_, second) = env
        .begin(true, false)
        .expect("a stale claim file claims nothing");
    assert!(claim_files(&env).is_empty(), "{:?}", env.files());
    second.finish_blocking();
    live.finish_blocking();
}

#[test]
fn the_settlement_claims_one_identity_at_a_time() {
    let env = Env::new();
    let second = env.base().join("ws2");
    std::fs::create_dir(&second).unwrap();
    orphan(&env, &env.root);
    orphan(&env, &second);
    let first_walk = Mutex::new(true);
    let result: Mutex<Option<std::result::Result<(), String>>> = Mutex::new(None);
    let store = env.store();
    let scan = |root: BorrowedFd<'_>, path: &Path, owned: &[OwnedRecord]| {
        let mut first = first_walk.lock().unwrap();
        if std::mem::take(&mut *first) {
            // While one identity is walked, the other one is not claimed: a launch there goes
            // through (it claims and settles its own orphan).
            let other = if path == env.root { &second } else { &env.root };
            let outcome = env.begin_at(other, true, false);
            *result.lock().unwrap() = Some(outcome.map(|_| ()).map_err(|e| e.code));
        }
        env.settings().scan(root, path, owned)
    };
    process_orphans_all(&store, &scan).unwrap();
    assert_eq!(result.lock().unwrap().take(), Some(Ok(())));
}

#[test]
fn the_busy_check_runs_outside_the_store_lock() {
    let env = Env::new();
    orphan(&env, &env.root);
    // A second description of the same store folder with a short wait: a `busy` that takes
    // the store lock must get it.
    let store = env.settings().open_store().unwrap();
    let probe = crate::runtime::review_store::Store::open_as(
        &env.store_dir,
        launch_scan::effective_uid(),
        Duration::from_millis(300),
    )
    .unwrap();
    let got_it = AtomicBool::new(false);
    let busy = |_: &RunFile| {
        got_it.store(probe.lock().is_ok(), Ordering::SeqCst);
        false
    };
    let scan = |root: BorrowedFd<'_>, path: &Path, owned: &[OwnedRecord]| {
        env.settings().scan(root, path, owned)
    };
    process_orphans_unless_busy(&store, &scan, &busy).unwrap();
    assert!(
        got_it.load(Ordering::SeqCst),
        "`busy` ran under the store lock"
    );
}

#[test]
fn a_claim_by_another_process_is_seen_through_the_probe() {
    // The same through the store API: a held run lock with a held claim file is `Claimed`.
    let env = Env::new();
    let name = orphan(&env, &env.root);
    let store = env.store();
    let locked = store.lock().unwrap();
    let claimed = locked.claim(&|_| true).unwrap();
    assert_eq!(claimed.len(), 1);
    assert!(matches!(
        store.probe_run(&locked, &name).unwrap(),
        Probe::Claimed(_)
    ));
    for c in claimed {
        locked.release(c, false).unwrap();
    }
    assert!(claim_files(&env).is_empty());
    assert!(matches!(
        store.probe_run(&locked, &name).unwrap(),
        Probe::Orphan(_)
    ));
}

#[test]
fn a_stale_claim_file_next_to_a_live_run_is_seen_as_live_by_the_probe() {
    // Nobody holds the claim file, so the run is merely live, not claimed.
    let env = Env::new();
    let (_, live) = env.begin(true, false).unwrap();
    let run = live.run_file_name().to_owned();
    let stale = run
        .replace(".run-", ".claim-")
        .trim_end_matches(".json")
        .to_owned();
    std::fs::write(env.store_dir.join(&stale), "").unwrap();
    let store = env.store();
    let locked = store.lock().unwrap();
    assert!(matches!(
        store.probe_run(&locked, &run).unwrap(),
        Probe::Live(_)
    ));
    drop(locked);
    live.finish_blocking();
}
