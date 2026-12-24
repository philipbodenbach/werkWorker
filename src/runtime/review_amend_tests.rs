//! Tests of design 14.3 (the re-review amendments): claimed foreign runs, pointer ids, the
//! ambiguous accept, the uninstall of a damaged store, everything stored is listed, roots that
//! are not UTF-8, the cost of one lock hold, and the cases the re-review found untested.
use super::*;
use crate::runtime::review_guard::test_support::{Env, code, message};
use crate::runtime::review_ops::{
    Reviewed, accept_id, accept_path, finding_id_of, list_all, project_block, remove_store,
};
use crate::runtime::review_store::seam;
use crate::runtime::review_store::{
    Draft, Foreign, KIND_EARLIER, KIND_NEW, NameKind, Record, RootId, StoredFinding,
};
use std::os::unix::ffi::OsStrExt;

fn scan_of(
    env: &Env,
) -> impl Fn(BorrowedFd<'_>, &Path, &[OwnedRecord]) -> Result<ScanOutcome> + '_ {
    move |root, path, owned| env.settings().scan(root, path, owned)
}

/// Makes the folder of the test an earlier folder: it is moved away and another folder is at
/// its path. Returns the key the folder had.
fn replace_root(env: &Env) -> Key {
    let before = env.key();
    std::fs::rename(&env.root, env.base().join("ws-old")).unwrap();
    std::fs::create_dir(&env.root).unwrap();
    before
}

fn orphan(env: &Env, root: &Path) -> String {
    let (_, guard) = env.begin_at(root, true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    guard.abandon();
    name
}

// ---- item 1: a claimed run file of an earlier folder is pending --------------------------------------

#[test]
fn a_claimed_run_file_of_an_earlier_folder_still_counts_as_pending() {
    let env = Env::new();
    let name = orphan(&env, &env.root);
    let earlier = replace_root(&env);
    let store = env.store();
    let locked = store.lock().unwrap();
    // This process claims the run (lock and claim file), as `ww sandbox review` would.
    let claimed = locked.claim(&|p| p.name == name).unwrap();
    assert_eq!(claimed.len(), 1);
    let found = locked.foreign(&env.key(), &[]).unwrap();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].key, earlier);
    assert_eq!(found[0].pending, 1);
    drop(claimed);
}

#[test]
fn a_pointer_is_not_dropped_while_its_earlier_folder_is_being_checked() {
    let env = Env::new();
    let name = orphan(&env, &env.root);
    replace_root(&env);
    // The launch in the new folder gets its pointer finding.
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let claimed = {
        let store = env.store();
        let locked = store.lock().unwrap();
        locked.claim(&|p| p.name == name).unwrap()
    };
    // While the earlier folder's run is claimed, the pointer stays.
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert!(
        env.list()
            .workspaces
            .iter()
            .any(|w| w.findings.iter().any(|f| f.kind == KIND_EARLIER)),
        "the pointer is still stored"
    );
    drop(claimed);
}

// ---- item 2: every finding has its own id ---------------------------------------------------------

#[test]
fn two_pointer_findings_have_two_ids_and_each_is_accepted_alone() {
    let env = Env::new();
    let store = env.store();
    let key = env.key();
    let foreign = |ino: u64| Foreign {
        key: Key::new(&env.root, RootId { dev: 7, ino }),
        paths: vec!["a".to_owned()],
        pending: 0,
    };
    {
        let locked = store.lock().unwrap();
        let mut ws = locked.gather(&key, &env.root.to_string_lossy()).unwrap();
        ws.sync_pointers(&[foreign(1), foreign(2)]);
        ws.commit(&locked).unwrap();
    }
    let listing = list_all(&store).unwrap();
    let pointers: Vec<&StoredFinding> = listing.workspaces[0]
        .findings
        .iter()
        .filter(|f| f.kind == KIND_EARLIER)
        .collect();
    assert_eq!(pointers.len(), 2);
    let ids: Vec<String> = pointers
        .iter()
        .map(|f| finding_id_of(&listing.workspaces[0].key, f))
        .collect();
    assert_ne!(ids[0], ids[1], "the pointers share one id");
    match accept_id(&store, &ids[0], &scan_of(&env)).unwrap() {
        Reviewed::Findings(done) => assert_eq!(done.cleared.len(), 1, "{done:?}"),
        other => panic!("{other:?}"),
    }
    let left = list_all(&store).unwrap();
    let remaining: Vec<&StoredFinding> = left.workspaces[0]
        .findings
        .iter()
        .filter(|f| f.kind == KIND_EARLIER)
        .collect();
    assert_eq!(remaining.len(), 1, "only the named pointer went");
    assert_eq!(finding_id_of(&left.workspaces[0].key, remaining[0]), ids[1]);
}

#[test]
fn the_id_of_an_ordinary_finding_is_the_documented_hash() {
    let finding = StoredFinding {
        path: "a/b".to_owned(),
        class: None,
        kind: "new".to_owned(),
        reason: "x".to_owned(),
        found_at: 1,
        earlier: None,
    };
    assert_eq!(finding_id_of("k-1-2", &finding), "682383d00d89");
}

// ---- item 3: a raw match and a displayed match of different findings are ambiguous ------------------

#[test]
fn a_raw_match_and_a_displayed_match_of_two_findings_are_ambiguous() {
    let env = Env::new();
    let store = env.store();
    let key = env.key();
    let ws = env.root.to_string_lossy().into_owned();
    // P1 is the literal name `x\u{202e}y` (a backslash and text); P2 holds the real U+202E,
    // which is displayed as exactly that text.
    let literal = r"x\u{202e}y";
    let real = "x\u{202e}y";
    {
        let locked = store.lock().unwrap();
        let mut found = locked.gather(&key, &ws).unwrap();
        found.add_findings(&[
            Draft::new(literal, None, KIND_NEW, "p1"),
            Draft::new(real, None, KIND_NEW, "p2"),
        ]);
        found.commit(&locked).unwrap();
    }
    let given = format!("{ws}/{literal}");
    let error = accept_path(&store, &given, &scan_of(&env)).unwrap_err();
    assert_eq!(error.code, "review_ambiguous");
    for finding in ["p1", "p2"] {
        let _ = finding;
    }
    let id1 = finding_id_of(
        &key.text(),
        &StoredFinding {
            path: literal.to_owned(),
            class: None,
            kind: KIND_NEW.to_owned(),
            reason: String::new(),
            found_at: 0,
            earlier: None,
        },
    );
    let id2 = finding_id_of(
        &key.text(),
        &StoredFinding {
            path: real.to_owned(),
            class: None,
            kind: KIND_NEW.to_owned(),
            reason: String::new(),
            found_at: 0,
            earlier: None,
        },
    );
    assert!(error.message.contains(&id1), "{}", error.message);
    assert!(error.message.contains(&id2), "{}", error.message);
    assert_eq!(list_all(&store).unwrap().workspaces[0].findings.len(), 2);
}

// ---- item 5: uninstalling a damaged store takes the normal locked path --------------------------------

#[test]
fn a_damaged_store_with_a_live_run_is_not_removed() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    std::fs::remove_file(env.store_dir.join(".lock")).unwrap();
    let dry = remove_store(&env.settings(), true).unwrap();
    assert!(!dry.damaged.is_empty(), "the dry run lists the files");
    assert!(
        !env.store_dir.join(".lock").exists(),
        "the dry run changes nothing"
    );
    let error = remove_store(&env.settings(), false).unwrap_err();
    assert_eq!(error.code, "sandbox_busy", "{}", error.message);
    assert!(
        env.store_dir.join(guard.run_file_name()).exists(),
        "the live run's file stays"
    );
    guard.finish_blocking();
}

#[test]
fn a_damaged_store_without_runs_is_removed_after_its_lock_file_was_made() {
    let env = Env::new();
    let with_finding = {
        env.dir("x");
        let (_, guard) = env.begin(true, false).unwrap();
        env.dir(".vscode");
        guard.finish_blocking();
        env.key().record_name()
    };
    std::fs::remove_file(env.store_dir.join(".lock")).unwrap();
    let removal = remove_store(&env.settings(), false).unwrap();
    assert!(removal.removed);
    assert!(removal.damaged.contains(&with_finding), "{removal:?}");
    assert!(!env.store_dir.exists());
}

// ---- item 6: everything stored is listed ------------------------------------------------------------

fn put(env: &Env, name: &str) {
    std::fs::write(env.store_dir.join(name), "x").unwrap();
}

#[test]
fn temp_files_and_unknown_names_are_listed_and_removed() {
    let env = Env::new();
    drop(env.store());
    let temp = format!("{}.tmp-abc123", env.key().text());
    put(&env, &temp);
    put(&env, "notes.txt");
    let listing = list_all(&env.store()).unwrap();
    assert_eq!(listing.temps, vec![temp.clone()]);
    assert_eq!(listing.unknown, vec!["notes.txt".to_owned()]);
    let dry = remove_store(&env.settings(), true).unwrap();
    assert_eq!(dry.temps, vec![temp]);
    assert_eq!(dry.unknown, vec!["notes.txt".to_owned()]);
    assert!(
        env.store_dir.join("notes.txt").exists(),
        "a dry run removes nothing"
    );
    remove_store(&env.settings(), false).unwrap();
    assert!(!env.store_dir.exists());
}

#[test]
fn records_with_only_acknowledged_keys_or_only_owned_entries_are_listed() {
    let env = Env::new();
    let ws = env.root.to_string_lossy().into_owned();
    let store = env.store();
    let acknowledged = env.key();
    let kept = Key::new(Path::new("/kept"), RootId { dev: 5, ino: 6 });
    {
        let locked = store.lock().unwrap();
        let mut a = locked.gather(&acknowledged, &ws).unwrap();
        a.record.acknowledge("aaaa-1-2");
        a.record.acknowledge("bbbb-3-4");
        a.dirty = true;
        a.commit(&locked).unwrap();
        let mut k = locked.gather(&kept, "/kept").unwrap();
        k.update_owned(
            &|_| false,
            &[OwnedRecord {
                path: "node_modules/x/.env".to_owned(),
                dev: 5,
                ino: 9,
                ctime_ns: 1,
            }],
        );
        k.commit(&locked).unwrap();
    }
    let listing = list_all(&store).unwrap();
    let entry = |w: &str| {
        listing
            .workspaces
            .iter()
            .find(|e| e.workspace == w)
            .unwrap_or_else(|| panic!("{w} is not listed: {listing:?}"))
    };
    assert_eq!(entry(&ws).acknowledged, 2);
    assert!(entry(&ws).findings.is_empty());
    assert_eq!(entry("/kept").owned, 1);
    let dry = remove_store(&env.settings(), true).unwrap();
    assert_eq!(dry.acknowledged, vec![(ws, 2)]);
    assert_eq!(dry.kept, vec![("/kept".to_owned(), 1)]);
}

// ---- item 7: a root that is not UTF-8 is refused ----------------------------------------------------

#[test]
fn a_workspace_root_that_is_not_utf8_is_refused_with_the_reason() {
    let env = Env::new();
    let bad = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/ws-\xff-name"));
    let handle = std::fs::File::open(&env.root).unwrap();
    let error = begin_blocking(&env.settings(), handle.as_fd(), bad, true, false)
        .err()
        .expect("refused");
    assert_eq!(error.code, "sandbox_scan_unsafe");
    assert!(error.message.contains("UTF-8"), "{}", error.message);
    assert!(
        env.files().is_empty(),
        "nothing was stored: {:?}",
        env.files()
    );
}

// ---- item 10: a lock hold parses no file twice ------------------------------------------------------

#[test]
fn the_gate_parses_no_record_or_run_file_twice_in_one_lock_hold() {
    let env = Env::new();
    env.dir("pkg");
    let inner = env.path("pkg");
    // An earlier folder at the inner path with an orphan run, and a record of its own.
    orphan(&env, &inner);
    std::fs::rename(&inner, env.base().join("pkg-old")).unwrap();
    std::fs::create_dir(&inner).unwrap();
    // An enclosing workspace with a finding below the inner root.
    let mut plain = env.settings();
    plain.hard_dirs = Some(Vec::new());
    let store = env.store();
    let locked = store.lock().unwrap();
    let outer = env.key();
    let mut ws = locked.gather(&outer, &env.root.to_string_lossy()).unwrap();
    ws.add_findings(&[Draft::new("pkg/.vscode", None, KIND_NEW, "planted")]);
    ws.commit(&locked).unwrap();
    // An unrelated workspace with a record.
    let other = Key::new(Path::new("/other"), RootId { dev: 5, ino: 6 });
    let mut o = locked.gather(&other, "/other").unwrap();
    o.add_findings(&[Draft::new(".vscode", None, KIND_NEW, "planted")]);
    o.commit(&locked).unwrap();
    // What the gate does in one lock hold, for the folder now at the inner path.
    let meta = std::fs::metadata(&inner).unwrap();
    let key = {
        use std::os::unix::fs::MetadataExt;
        Key::new(
            &inner,
            RootId {
                dev: meta.dev(),
                ino: meta.ino(),
            },
        )
    };
    seam::take_parsed();
    let found = locked.gather(&key, &inner.to_string_lossy()).unwrap();
    for run in locked.files_of(&key, NameKind::Run).unwrap() {
        let _ = store.probe_run(&locked, &run.name).unwrap();
    }
    let foreign = locked.foreign(&key, &found.record.acknowledged).unwrap();
    assert_eq!(foreign.len(), 1, "the earlier folder is found: {foreign:?}");
    let overlap = locked.overlapping(&key, &inner).unwrap();
    assert_eq!(overlap.findings.len(), 1, "{overlap:?}");
    let mut parsed = seam::take_parsed();
    assert!(!parsed.is_empty(), "the gate reads the store");
    parsed.sort();
    let twice: Vec<&String> = parsed
        .windows(2)
        .filter(|w| w[0] == w[1])
        .map(|w| &w[0])
        .collect();
    assert!(
        twice.is_empty(),
        "parsed more than once: {twice:?} of {parsed:?}"
    );
}

// ---- tests the re-review found missing --------------------------------------------------------------

#[test]
fn an_overlapping_orphan_that_is_an_earlier_folder_does_not_block() {
    let env = Env::new();
    env.dir("pkg");
    let inner = env.path("pkg");
    orphan(&env, &inner);
    std::fs::rename(&inner, env.base().join("pkg-old")).unwrap();
    // The enclosing workspace: the inner run's folder is not at its path with its identity.
    let outer = project_block(&env.settings(), &env.root).unwrap();
    assert_eq!(outer, None, "{outer:?}");
    assert!(env.begin(true, false).is_ok());
}

#[test]
fn a_run_file_of_an_overlapping_workspace_with_damaged_content_still_blocks() {
    // Its content names the workspace but holds a path that cannot be right: a pending check
    // that can never complete, whose path is known (design 12.6).
    let env = Env::new();
    env.dir("pkg");
    let inner = env.path("pkg");
    let name = orphan(&env, &inner);
    let file = env.store_dir.join(&name);
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    value["owned"] = serde_json::json!([{"path": "../x", "dev": 1, "ino": 2, "ctime_ns": 1}]);
    std::fs::write(&file, serde_json::to_vec(&value).unwrap()).unwrap();
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let blocked = project_block(&env.settings(), &env.root).unwrap();
    assert!(
        matches!(
            blocked,
            Some(crate::runtime::review_ops::ProjectBlock::OverlappingWorkspace(_))
        ),
        "{blocked:?}"
    );
}

#[test]
fn a_run_file_that_is_not_an_ordinary_file_is_broken() {
    use crate::runtime::review_store::RunState;
    let env = Env::new();
    let store = env.store();
    let key = env.key();
    let name = key.run_name("folder");
    std::fs::create_dir(env.store_dir.join(&name)).unwrap();
    let locked = store.lock().unwrap();
    match store.open_run(&locked, &name).unwrap() {
        RunState::Broken(why) => assert!(why.contains("not an ordinary file"), "{why}"),
        _ => panic!("a folder is not a run file"),
    }
    drop(locked);
    assert!(list_all(&store).unwrap().runs[0].broken);
}

#[test]
fn an_unreadable_record_of_an_enclosing_workspace_does_not_block_a_nested_one() {
    // A documented limit (design 14.3 item 12): the name of a record is a hash, so a record
    // that cannot be parsed cannot be matched to a workspace. It is listed, and it blocks its own.
    let env = Env::new();
    env.dir("pkg");
    let inner = env.path("pkg");
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir("pkg/.vscode");
    guard.finish_blocking();
    std::fs::write(env.store_dir.join(env.key().record_name()), "{ garbage").unwrap();
    assert_eq!(project_block(&env.settings(), &inner).unwrap(), None);
    assert!(list_all(&env.store()).unwrap().workspaces[0].unreadable);
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
}

#[test]
fn a_record_of_another_workspace_that_cannot_be_read_for_a_system_reason_refuses_the_gate() {
    let env = Env::new();
    env.dir("pkg");
    let inner = env.path("pkg");
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir("pkg/.vscode");
    guard.finish_blocking();
    let record = env.key().record_name();
    let _error = seam::inject(format!("read:{record}"), libc::EIO);
    assert_eq!(
        code(project_block(&env.settings(), &inner)),
        "sandbox_review_store_unusable"
    );
    let _ = (
        message::<()>,
        NameKind::Record,
        Record::new("", RootId { dev: 0, ino: 0 }),
    );
}

// ---- item 8 (design 13.1): only a writable run refreshes an owned record --------------------------------

fn owned_ctime(env: &Env) -> i64 {
    let record = env.store_dir.join(env.key().record_name());
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(record).unwrap()).unwrap();
    value["owned"][0]["ctime_ns"].as_i64().unwrap()
}

#[test]
fn a_read_only_run_never_refreshes_an_owned_record_but_a_writable_one_does() {
    let env = Env::new();
    let (_, first) = env.begin(true, false).unwrap();
    env.file("node_modules/p/.env", "made by the sandbox");
    first.finish_blocking();
    let made = owned_ctime(&env);
    // The control: a writable run that rewrites the file in place keeps it owned, with the new
    // change time.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let (_, writer) = env.begin(true, false).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    env.file("node_modules/p/.env", "rewritten by the run");
    writer.finish_blocking();
    assert_ne!(
        owned_ctime(&env),
        made,
        "the writable run's rewrite is refreshed"
    );
    // A read-only run cannot rewrite a file: an in-place edit during it is the host's, and the
    // record must not follow it; the stale rule drops the record, so the file is protected again.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let (_, reader) = env.begin(false, false).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    env.file("node_modules/p/.env", "edited by the host");
    reader.finish_blocking();
    assert!(
        env.list().workspaces.iter().all(|w| w.owned == 0),
        "the host's edit became owned: {:?}",
        env.list()
    );
}

// ---- item 11: wording and labels --------------------------------------------------------------------

#[test]
fn a_pending_check_of_an_earlier_folder_is_labelled_and_the_claim_text_says_possibly_this_one() {
    use crate::runtime::review_render::render_review;
    let env = Env::new();
    let name = orphan(&env, &env.root);
    let earlier = replace_root(&env);
    let listing = list_all(&env.store()).unwrap();
    let text = render_review(&listing, &[], &[]);
    assert!(
        text.contains("earlier folder at")
            && text.contains(&format!("({}:{})", earlier.root.dev, earlier.root.ino))
            && text.contains("not at that path with its identity"),
        "{text}"
    );
    // The claim wording: a claimer can be this very process.
    let store = env.store();
    let locked = store.lock().unwrap();
    let claimed = locked.claim(&|p| p.name == name).unwrap();
    drop(locked);
    let listing = list_all(&store).unwrap();
    let text = render_review(&listing, &[], &[]);
    assert!(
        text.contains("being checked by a werkWorker process (possibly this one)"),
        "{text}"
    );
    drop(claimed);
}
