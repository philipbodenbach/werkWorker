//! Tests of design 12.2, 12.3 and 12.5: where a run's folder is, broken run files, the drop
//! that never walks, and earlier folders in listings and accept.
use super::*;
use crate::runtime::review_guard::test_support::{Env, code, message};
use crate::runtime::review_ops::{
    DropReason, Reviewed, accept_id, accept_path, drop_pending, finding_id, list_all,
    process_orphans_all, remove_store,
};
use crate::runtime::review_render::{render_accepted, render_review};
use crate::runtime::review_store::{Place, RootId, locate};

fn orphan(env: &Env, root: &Path) -> String {
    let (_, guard) = env.begin_at(root, true, false).unwrap();
    let name = guard.run_file_name().to_owned();
    guard.abandon();
    name
}

fn scan_of(
    env: &Env,
) -> impl Fn(BorrowedFd<'_>, &Path, &[OwnedRecord]) -> Result<ScanOutcome> + '_ {
    move |root, path, owned| env.settings().scan(root, path, owned)
}

fn run_files(env: &Env) -> Vec<String> {
    env.files()
        .into_iter()
        .filter(|n| n.contains(".run-"))
        .collect()
}

// ---- 12.2: where the folder is ---------------------------------------------------------------

#[test]
fn only_a_folder_that_is_gone_is_classified_as_gone() {
    let env = Env::new();
    let root = RootId { dev: 1, ino: 2 };
    assert_eq!(locate("/definitely/not/here", root), Place::Gone);
    // Not a folder (a file at the path, and a path below a file).
    env.file("plain", "x");
    assert_eq!(
        locate(&env.path("plain").to_string_lossy(), root),
        Place::Gone
    );
    assert_eq!(
        locate(&env.path("plain/below").to_string_lossy(), root),
        Place::Gone
    );
    // Another identity at the path.
    assert_eq!(locate(&env.root.to_string_lossy(), root), Place::Gone);
    // The same identity.
    let key = env.key();
    assert_eq!(locate(&env.root.to_string_lossy(), key.root), Place::Here);
    // A link is not followed.
    env.link("alias", "../ws");
    assert_eq!(
        locate(&env.path("alias").to_string_lossy(), key.root),
        Place::Gone
    );
}

#[test]
fn a_run_file_that_names_another_folder_in_its_content_is_broken_and_can_be_dropped() {
    let env = Env::new();
    let name = orphan(&env, &env.root);
    let file = env.store_dir.join(&name);
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let ino = value["root"]["ino"].as_u64().unwrap();
    value["root"]["ino"] = serde_json::json!(ino + 1);
    std::fs::write(&file, serde_json::to_vec(&value).unwrap()).unwrap();
    // It is a pending check that can never complete, whatever the folder at the path is.
    let text = message(env.begin(true, false));
    assert!(text.contains("cannot be read"), "{text}");
    let listing = list_all(&env.store()).unwrap();
    assert!(listing.runs[0].broken, "{listing:?}");
    let dropped = drop_pending(&env.store(), &name).unwrap();
    assert_eq!(dropped.reason, DropReason::Broken);
    assert!(env.begin(true, false).is_ok());
}

#[test]
fn a_run_file_with_several_names_is_broken() {
    let env = Env::new();
    let name = orphan(&env, &env.root);
    std::fs::hard_link(env.store_dir.join(&name), env.base().join("second-name")).unwrap();
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let listing = list_all(&env.store()).unwrap();
    assert!(listing.runs[0].broken, "{listing:?}");
    assert_eq!(
        drop_pending(&env.store(), &name).unwrap().reason,
        DropReason::Broken
    );
}

// ---- 12.3: the drop ----------------------------------------------------------------------------

#[test]
fn the_advice_comes_before_the_drop_and_the_drop_says_what_is_not_checked() {
    let env = Env::new();
    let name = orphan(&env, &env.root);
    let store = env.store();
    // Present: refused, and the refusal carries the advice.
    let refusal = message(drop_pending(&store, &name));
    assert!(
        refusal.contains("the check can run: `ww sandbox review` runs it or says what stops it"),
        "{refusal}"
    );
    assert!(
        refusal.contains("run a sandboxed command in its new place"),
        "{refusal}"
    );
    assert!(
        refusal.contains("Mount a drive that is not mounted"),
        "{refusal}"
    );
    // Moved: the listing shows the advice next to the pending check, before any drop.
    std::fs::rename(&env.root, env.base().join("ws-moved")).unwrap();
    let text = render_review(&list_all(&store).unwrap(), &[], &[]);
    assert!(
        text.contains("run a sandboxed command in its new place: that completes the check"),
        "{text}"
    );
    assert!(
        text.contains("Drop the check only if the folder is deleted"),
        "{text}"
    );
    let dropped = drop_pending(&store, &name).unwrap();
    assert_eq!(dropped.reason, DropReason::FolderGone);
    assert!(
        dropped
            .note
            .contains("what that run left in the folder was not checked"),
        "{}",
        dropped.note
    );
    assert!(
        !dropped.note.contains("repeats its check"),
        "{}",
        dropped.note
    );
}

#[test]
fn a_pending_check_whose_folder_is_there_has_no_drop_advice_in_the_listing() {
    let env = Env::new();
    orphan(&env, &env.root);
    let text = render_review(&list_all(&env.store()).unwrap(), &[], &[]);
    assert!(text.contains("Pending checks"), "{text}");
    assert!(!text.contains("in its new place"), "{text}");
}

#[test]
fn the_drop_does_not_walk_the_workspace() {
    // A walk that would find a planted repository is not needed to decide: the folder is there,
    // so the drop is refused without any scan (the function takes no scan at all).
    let env = Env::new();
    let name = orphan(&env, &env.root);
    env.dir("sub/.git");
    crate::runtime::review_store::seam::take_walks();
    let error = drop_pending(&env.store(), &name).unwrap_err();
    assert_eq!(error.code, "review_unresolved");
    assert_eq!(run_files(&env).len(), 1);
    assert_eq!(
        crate::runtime::review_store::seam::take_walks(),
        0,
        "the refusal walked the workspace"
    );
    // The counter does count the walk of a settlement.
    process_orphans_all(&env.store(), &scan_of(&env)).unwrap();
    assert!(crate::runtime::review_store::seam::take_walks() >= 1);
    // A folder that is gone is dropped without a walk, too.
    let env = Env::new();
    let name = orphan(&env, &env.root);
    std::fs::rename(&env.root, env.base().join("ws-old")).unwrap();
    crate::runtime::review_store::seam::take_walks();
    let dropped = drop_pending(&env.store(), &name).unwrap();
    assert_eq!(dropped.reason, DropReason::FolderGone);
    assert_eq!(crate::runtime::review_store::seam::take_walks(), 0);
}

// ---- 12.5: earlier folders ---------------------------------------------------------------------

/// Folder A has a finding and is moved away; a new folder B is at the same path. Returns the
/// path of A now.
fn earlier_folder(env: &Env) -> PathBuf {
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.finish_blocking();
    let moved = env.base().join("ws-old");
    std::fs::rename(&env.root, &moved).unwrap();
    std::fs::create_dir(&env.root).unwrap();
    moved
}

#[test]
fn an_earlier_folders_findings_are_listed_with_relative_paths_and_cannot_be_accepted_by_a_full_path()
 {
    let env = Env::new();
    earlier_folder(&env);
    let store = env.store();
    let root = env.root.to_string_lossy().into_owned();
    // B is blocked by the pointer finding.
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    let listing = list_all(&store).unwrap();
    let a = listing
        .workspaces
        .iter()
        .find(|w| w.earlier)
        .expect("A is an earlier folder");
    let text = render_review(&listing, &[], &[]);
    assert!(
        text.contains(&format!(
            "earlier folder at {root} ({}:{}); not at that path with its identity",
            a.root.dev, a.root.ino
        )),
        "{text}"
    );
    assert!(text.contains("  .vscode (new"), "{text}");
    assert!(
        !text.contains(&format!("{root}/.vscode")),
        "an earlier folder's finding must not look like a path inside the folder that is there now: {text}"
    );
    // The full path of the file that looks like A's finding does not clear it.
    let scan = scan_of(&env);
    let full = format!("{root}/.vscode");
    assert_eq!(code(accept_path(&store, &full, &scan)), "review_not_found");
    // B's own full path clears B's pointer only.
    let accepted = accept_path(&store, &root, &scan).unwrap();
    assert!(!accepted.earlier);
    let after = list_all(&store).unwrap();
    assert!(
        after
            .workspaces
            .iter()
            .any(|w| w.earlier && !w.findings.is_empty()),
        "A's finding is still there: {after:?}"
    );
    // A's id clears it, and the output names the earlier folder instead of the next command.
    let finding = &a.findings[0];
    let id = finding_id(&a.key, &finding.kind, &finding.path);
    let Reviewed::Findings(done) = accept_id(&store, &id, &scan).unwrap() else {
        panic!("a finding was accepted");
    };
    assert!(done.earlier);
    let said = render_accepted(&done);
    assert!(said.contains("earlier folder"), "{said}");
    assert!(
        said.contains(&format!("{}:{}", a.root.dev, a.root.ino)),
        "{said}"
    );
    assert!(!said.contains("can start"), "{said}");
    let left = list_all(&store).unwrap();
    assert!(
        left.workspaces.iter().all(|w| w.findings.is_empty()),
        "{left:?}"
    );
}

#[test]
fn the_uninstall_dry_run_names_an_earlier_folders_findings_relative_to_it() {
    let env = Env::new();
    earlier_folder(&env);
    let removal = remove_store(&env.settings(), true).unwrap();
    let earlier: Vec<_> = removal
        .findings
        .iter()
        .filter(|f| f.earlier.is_some())
        .collect();
    assert_eq!(earlier.len(), 1, "{removal:?}");
    assert_eq!(earlier[0].path, ".vscode");
}
