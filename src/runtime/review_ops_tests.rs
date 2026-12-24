use super::*;
use crate::runtime::review_guard::test_support::Env;
use crate::runtime::review_store::{Draft, KIND_NEW, KIND_REPLACED};
use std::path::PathBuf;

fn code<T>(result: Result<T>) -> String {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.code,
    }
}

fn message<T>(result: Result<T>) -> String {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.message,
    }
}

/// A workspace with one stored finding (`.vscode`).
fn with_finding(env: &Env) {
    env.dir("x");
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.finish_blocking();
}

/// Stores findings for a workspace that does not exist (the key is made up from `n`).
fn plant(env: &Env, n: u64, workspace: &str, paths: &[&str]) -> Key {
    let store = env.store();
    let locked = store.lock().unwrap();
    let key = Key::new(Path::new(workspace), RootId { dev: 7, ino: n });
    let mut ws = locked.gather(&key, workspace).unwrap();
    let drafts: Vec<Draft> = paths
        .iter()
        .map(|p| Draft::new(p, None, KIND_NEW, "planted"))
        .collect();
    ws.add_findings(&drafts);
    ws.commit(&locked).unwrap();
    key
}

/// Stores findings for a real folder `name` below the test folder (it is at its path with its
/// identity, so `--accept <full path>` finds them); returns its path and key.
fn plant_here(env: &Env, name: &str, paths: &[&str]) -> (String, Key) {
    use std::os::unix::fs::MetadataExt;
    let dir = env.base().join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let meta = std::fs::metadata(&dir).unwrap();
    let workspace = dir.to_string_lossy().into_owned();
    let key = Key::new(
        &dir,
        RootId {
            dev: meta.dev(),
            ino: meta.ino(),
        },
    );
    let store = env.store();
    let locked = store.lock().unwrap();
    let mut ws = locked.gather(&key, &workspace).unwrap();
    let drafts: Vec<Draft> = paths
        .iter()
        .map(|p| Draft::new(p, None, KIND_NEW, "planted"))
        .collect();
    ws.add_findings(&drafts);
    ws.commit(&locked).unwrap();
    (workspace, key)
}

#[test]
fn list_all_shows_records_owned_counts_and_runs() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.file("node_modules/p/.env", "x");
    env.dir(".vscode");
    guard.finish_blocking();
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let listing = env.list();
    assert_eq!(listing.workspaces.len(), 1);
    let w = &listing.workspaces[0];
    assert_eq!(w.workspace, env.root.to_string_lossy());
    assert_eq!(w.owned, 1);
    assert_eq!(w.findings.len(), 1);
    assert_eq!(w.findings[0].path, ".vscode");
    assert!(listing.runs.is_empty());
}

fn scan(env: &Env) -> impl Fn(BorrowedFd<'_>, &Path, &[OwnedRecord]) -> Result<ScanOutcome> + '_ {
    move |root, path, owned| env.settings().scan(root, path, owned)
}

/// `--accept <given>` against the store of `env`.
fn accept_in(env: &Env, given: &str) -> Result<Accepted> {
    accept_path(&env.store(), given, &scan(env))
}

/// `--accept-id <id>` against the store of `env`.
fn accept_id_in(env: &Env, id: &str) -> Result<Reviewed> {
    accept_id(&env.store(), id, &scan(env))
}

/// The full path of `rel` in the workspace of `env`.
fn full(env: &Env, rel: &str) -> String {
    full_path(&env.root.to_string_lossy(), rel)
}

fn cleared(accepted: &Accepted) -> Vec<(String, String)> {
    accepted
        .cleared
        .iter()
        .map(|c| (c.kind.clone(), c.path.clone()))
        .collect()
}

/// The id of the one finding of `path` in the store.
fn id_of(env: &Env, path: &str) -> String {
    let listing = env.list();
    let entry = listing
        .workspaces
        .iter()
        .find(|w| w.findings.iter().any(|f| f.path == path))
        .unwrap();
    let finding = entry.findings.iter().find(|f| f.path == path).unwrap();
    finding_id(&entry.key, &finding.kind, &finding.path)
}

#[test]
fn accept_removes_the_finding_and_deletes_an_empty_record() {
    let env = Env::new();
    with_finding(&env);
    let accepted = accept_in(&env, &full(&env, ".vscode")).unwrap();
    assert_eq!(
        cleared(&accepted),
        vec![("new".to_owned(), ".vscode".to_owned())]
    );
    assert_eq!(accepted.workspace, env.root.to_string_lossy());
    assert!(env.list().workspaces.is_empty());
    assert_eq!(env.files(), Vec::<String>::new());
    // The accepted object is part of the next baseline.
    let (plan, guard) = env.begin(true, false).unwrap();
    assert!(plan.objects.iter().any(|o| o.path == ".vscode"));
    guard.finish_blocking();
}

#[test]
fn accept_reports_nothing_found() {
    let env = Env::new();
    plant(&env, 1, "/w1", &["a"]);
    assert_eq!(code(accept_in(&env, "/w1/b")), "review_not_found");
    assert_eq!(code(accept_in(&env, "/elsewhere/a")), "review_not_found");
    // A relative path is no full path; the CLI makes it absolute before.
    assert_eq!(code(accept_in(&env, "a")), "review_not_found");
    assert_eq!(code(accept_id_in(&env, "000000000000")), "review_not_found");
    assert_eq!(code(accept_id_in(&env, "not an id")), "review_not_found");
}

#[test]
fn a_trailing_slash_and_the_workspace_itself_are_accepted() {
    let env = Env::new();
    let (w1, _) = plant_here(&env, "w1", &["d/x", "."]);
    accept_in(&env, &format!("{w1}/d/x/")).unwrap();
    // `.` is the workspace itself.
    let accepted = accept_in(&env, &w1).unwrap();
    assert_eq!(cleared(&accepted), vec![("new".to_owned(), ".".to_owned())]);
    assert!(env.list().workspaces.is_empty());
}

#[test]
fn names_that_only_differ_in_bidi_characters_are_accepted_one_by_one() {
    // Mutation 27: the old comparison went through the sanitized form, where both are `a?b`.
    let env = Env::new();
    let (w1, _) = plant_here(&env, "w1", &["a\u{202e}b/.vscode", "a\u{202d}b/.vscode"]);
    // The exact raw path wins.
    let first = accept_in(&env, &format!("{w1}/a\u{202e}b/.vscode")).unwrap();
    assert_eq!(first.cleared[0].path, "a\u{202e}b/.vscode");
    // The displayed form (a reversible escape) finds the other one.
    let shown = escape_display(&format!("{w1}/a\u{202d}b/.vscode"));
    assert_eq!(shown, format!("{w1}/a\\u{{202d}}b/.vscode"));
    let second = accept_in(&env, &shown).unwrap();
    assert_eq!(second.cleared[0].path, "a\u{202d}b/.vscode");
    assert!(env.list().workspaces.is_empty());
}

#[test]
fn control_characters_and_backslashes_are_accepted_by_their_displayed_form() {
    let env = Env::new();
    let (w1, _) = plant_here(&env, "w1", &["x\u{1}y", "back\\slash", "esc\\u{41}"]);
    for (raw, shown) in [
        ("x\u{1}y", format!("{w1}/x\\u{{1}}y")),
        ("back\\slash", format!("{w1}/back\\\\slash")),
        ("esc\\u{41}", format!("{w1}/esc\\\\u{{41}}")),
    ] {
        assert_eq!(escape_display(&format!("{w1}/{raw}")), shown);
        let accepted = accept_in(&env, &shown).unwrap();
        assert_eq!(accepted.cleared[0].path, raw);
    }
    assert!(env.list().workspaces.is_empty());
}

#[test]
fn a_full_path_names_the_folder_that_is_there_and_the_ids_decide_for_the_rest() {
    let env = Env::new();
    // Two folders that were at one path: the one that is there now, and an earlier one (another
    // identity), the same finding in both (design 12.5).
    let (w2, here) = plant_here(&env, "w2", &["same"]);
    let earlier = plant(&env, 3, &w2, &["same"]);
    let done = accept_in(&env, &format!("{w2}/same")).unwrap();
    assert_eq!(done.key, here.text());
    assert!(!done.earlier);
    // The earlier folder's finding is untouched, and only its id accepts it.
    assert_eq!(env.list().workspaces.len(), 1);
    assert_eq!(
        code(accept_in(&env, &format!("{w2}/same"))),
        "review_not_found"
    );
    let id = finding_id(&earlier.text(), "new", "same");
    match accept_id_in(&env, &id).unwrap() {
        Reviewed::Findings(a) => assert!(a.earlier && a.key == earlier.text()),
        other => panic!("{other:?}"),
    }
    assert!(env.list().workspaces.is_empty());
}

#[test]
fn a_path_inside_a_nested_workspace_names_both_when_the_full_paths_are_equal() {
    let env = Env::new();
    let (outer, _) = plant_here(&env, "w", &["inner/x"]);
    let (inner, _) = plant_here(&env, "w/inner", &["x"]);
    assert_eq!(inner, format!("{outer}/inner"));
    assert_eq!(
        code(accept_in(&env, &format!("{outer}/inner/x"))),
        "review_ambiguous"
    );
    assert_eq!(env.list().workspaces.len(), 2);
}

#[test]
fn an_accept_id_clears_only_that_finding_and_a_path_clears_every_kind() {
    let env = Env::new();
    let key = plant(&env, 1, "/w1", &["p"]);
    {
        let store = env.store();
        let locked = store.lock().unwrap();
        let mut ws = locked.gather(&key, "/w1").unwrap();
        ws.add_findings(&[Draft::new("p", None, KIND_REPLACED, "planted again")]);
        ws.commit(&locked).unwrap();
    }
    assert_eq!(env.list().workspaces[0].findings.len(), 2);
    let id = finding_id(&key.text(), KIND_REPLACED, "p");
    match accept_id_in(&env, &id).unwrap() {
        Reviewed::Findings(a) => {
            assert_eq!(
                cleared(&a),
                vec![(KIND_REPLACED.to_owned(), "p".to_owned())]
            )
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(env.list().workspaces[0].findings.len(), 1);
    assert_eq!(env.list().workspaces[0].findings[0].kind, KIND_NEW);
}

#[test]
fn a_path_with_several_kinds_lists_every_cleared_kind() {
    // Minor 16: `.` carries several kinds; accepting it names each one that went.
    let env = Env::new();
    let (w1, key) = plant_here(&env, "w1", &["."]);
    {
        let store = env.store();
        let locked = store.lock().unwrap();
        let mut ws = locked.gather(&key, &w1).unwrap();
        ws.add_findings(&[
            Draft::new(".", None, KIND_REPLACED, "root replaced"),
            Draft::new(".", None, KIND_INCOMPLETE, "check incomplete"),
        ]);
        ws.commit(&locked).unwrap();
    }
    let accepted = accept_in(&env, &w1).unwrap();
    let mut kinds: Vec<String> = accepted.cleared.iter().map(|c| c.kind.clone()).collect();
    kinds.sort();
    assert_eq!(kinds, vec!["check incomplete", "new", "replaced"]);
    assert!(env.list().workspaces.is_empty());
}

#[test]
fn accept_refuses_a_link_that_is_still_in_place() {
    let env = Env::new();
    env.link(".vscode", "elsewhere");
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let given = full(&env, ".vscode");
    let message = message(accept_in(&env, &given));
    assert!(message.contains("it is a link: delete it"), "{message}");
    assert_eq!(env.list().workspaces[0].findings.len(), 1, "kept");
    std::fs::remove_file(env.path(".vscode")).unwrap();
    accept_in(&env, &given).unwrap();
    assert!(env.begin(true, false).is_ok());
}

#[test]
fn accept_refuses_a_multi_link_file_that_is_still_in_place() {
    let env = Env::new();
    env.file("plain", "x");
    std::fs::hard_link(env.path("plain"), env.path(".npmrc")).unwrap();
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let given = full(&env, ".npmrc");
    assert_eq!(code(accept_in(&env, &given)), "review_unresolved");
    std::fs::remove_file(env.path("plain")).unwrap();
    accept_in(&env, &given).unwrap();
}

#[test]
fn accept_refuses_an_unresolvable_gitfile_until_it_is_fixed() {
    let env = Env::new();
    env.file("sub/.git", "gitdir: ../nowhere\n");
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let given = full(&env, "sub/.git");
    let text = message(accept_in(&env, &given));
    assert!(text.contains("gitdir"), "{text}");
    assert!(text.contains("fix the `gitdir:` line"), "{text}");
    assert_eq!(env.list().workspaces[0].findings.len(), 1, "kept");
    // The same through the id.
    let id = id_of(&env, "sub/.git");
    assert_eq!(code(accept_id_in(&env, &id)), "review_unresolved");
    // Fixed: the gitfile names a folder inside the workspace.
    env.dir("sub-git");
    env.file("sub/.git", "gitdir: ../sub-git\n");
    accept_in(&env, &given).unwrap();
}

#[test]
fn accept_refuses_an_unresolvable_commondir_until_it_is_fixed() {
    let env = Env::new();
    env.file("repo/HEAD", "ref: refs/heads/main\n");
    env.file("repo/commondir", "../nothere");
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let given = full(&env, "repo/commondir");
    let text = message(accept_in(&env, &given));
    assert!(text.contains("commondir"), "{text}");
    env.file("repo/commondir", "");
    assert_eq!(
        code(accept_in(&env, &given)),
        "review_unresolved",
        "still bad"
    );
    std::fs::remove_file(env.path("repo/commondir")).unwrap();
    accept_in(&env, &given).unwrap();
}

#[test]
fn an_unreadable_record_is_listed_and_accepted_by_removing_it() {
    let env = Env::new();
    let key = plant(&env, 1, "/w1", &["a"]);
    std::fs::write(env.store_dir.join(key.record_name()), "garbage").unwrap();
    let listing = env.list();
    assert_eq!(listing.workspaces[0].findings[0].path, ".");
    assert!(listing.workspaces[0].unreadable);
    let accepted = accept_in(&env, "(unreadable record)").unwrap();
    assert_eq!(accepted.cleared[0].kind, KIND_INCOMPLETE);
    assert_eq!(env.files(), Vec::<String>::new());
}

#[test]
fn an_unreadable_record_is_accepted_by_its_id() {
    let env = Env::new();
    let key = plant(&env, 1, "/w1", &["a"]);
    std::fs::write(env.store_dir.join(key.record_name()), "garbage").unwrap();
    let id = finding_id(&key.text(), KIND_INCOMPLETE, ".");
    accept_id_in(&env, &id).unwrap();
    assert_eq!(env.files(), Vec::<String>::new());
}

#[test]
fn ids_are_twelve_hex_characters_of_the_documented_hash() {
    use sha2::{Digest, Sha256};
    let sha = |parts: &[&str]| -> String {
        let digest = Sha256::digest(parts.join("\0").as_bytes());
        digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
    };
    let id = finding_id("k-1-2", "new", "a/b");
    assert_eq!(id, sha(&["k-1-2", "new", "a/b"]));
    assert_eq!(id.len(), 12);
    assert!(
        id.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    assert_eq!(pending_id("k-1-2.run-x.json"), sha(&["k-1-2.run-x.json"]));
    // A pinned value: the id of a finding must not change between versions.
    assert_eq!(finding_id("k-1-2", "new", "a/b"), "682383d00d89".to_owned());
    // Every part counts, and the NUL separators keep the parts apart.
    assert_ne!(id, finding_id("k-1-2", "new", "a/c"));
    assert_ne!(id, finding_id("k-1-2", "changed", "a/b"));
    assert_ne!(id, finding_id("k-1-3", "new", "a/b"));
    assert_ne!(finding_id("a", "bc", "d"), finding_id("ab", "c", "d"));
}

#[test]
fn an_id_is_accepted_in_capitals_and_with_spaces_around_it() {
    let env = Env::new();
    with_finding(&env);
    let id = id_of(&env, ".vscode");
    accept_id_in(&env, &format!("  {}\n", id.to_uppercase())).unwrap();
    assert!(env.list().workspaces.is_empty());
}

/// An orphan run file of a workspace that was moved away.
fn pending_check_of_a_moved_folder(env: &Env) -> (String, PathBuf) {
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.abandon();
    let moved = env.root.with_file_name("ws-moved");
    std::fs::rename(&env.root, &moved).unwrap();
    let run = env.list().runs[0].name.clone();
    (run, moved)
}

#[test]
fn a_pending_check_of_a_moved_folder_is_dropped_by_its_id() {
    let env = Env::new();
    let (run, _moved) = pending_check_of_a_moved_folder(&env);
    match accept_id_in(&env, &pending_id(&run)).unwrap() {
        Reviewed::Dropped(d) => {
            assert_eq!(d.reason, DropReason::FolderGone);
            assert_eq!(d.run_file, run);
        }
        other => panic!("{other:?}"),
    }
    assert!(env.list().runs.is_empty());
}

#[test]
fn a_pending_check_whose_folder_is_there_is_not_dropped_by_its_id() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.abandon();
    let run = env.list().runs[0].name.clone();
    let text = message(accept_id_in(&env, &pending_id(&run)));
    assert!(
        text.contains("the check can run: `ww sandbox review`"),
        "{text}"
    );
    assert_eq!(env.list().runs.len(), 1, "the run file stays");
}

#[test]
fn a_broken_run_file_is_dropped_by_its_id() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    guard.abandon();
    let run = env.list().runs[0].name.clone();
    std::fs::write(env.store_dir.join(&run), "garbage").unwrap();
    match accept_id_in(&env, &pending_id(&run)).unwrap() {
        Reviewed::Dropped(d) => assert_eq!(d.reason, DropReason::Broken),
        other => panic!("{other:?}"),
    }
    assert!(env.list().runs.is_empty());
}

#[test]
fn a_live_run_is_not_dropped_by_its_id() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    let run = env.list().runs[0].name.clone();
    assert_eq!(code(accept_id_in(&env, &pending_id(&run))), "sandbox_busy");
    guard.finish_blocking();
}

#[test]
fn a_live_run_is_not_touched_by_process_orphans_all() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    let store = env.store();
    let reports = process_orphans_all(&store, &|root, path, owned| {
        env.settings().scan(root, path, owned)
    })
    .unwrap();
    assert!(reports.is_empty());
    assert_eq!(env.list().runs.len(), 1);
    guard.finish_blocking();
}
