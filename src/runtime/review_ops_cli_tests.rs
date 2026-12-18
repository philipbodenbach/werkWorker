use super::*;
use crate::runtime::review_guard::test_support::Env;

fn code<T>(result: Result<T>) -> String {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(e) => e.code,
    }
}

fn scan(env: &Env) -> impl Fn(BorrowedFd<'_>, &Path, &[OwnedRecord]) -> Result<ScanOutcome> + '_ {
    move |root, path, owned| env.settings().scan(root, path, owned)
}

/// A workspace with one stored finding (`.vscode`).
fn with_finding(env: &Env) {
    env.dir("x");
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.finish_blocking();
}

#[test]
fn a_busy_orphan_keeps_its_run_file_and_is_named() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.abandon();
    let store = env.store();
    let s = process_orphans_unless_busy(&store, &scan(&env), &|_| true).unwrap();
    assert!(s.reports.is_empty());
    assert_eq!(s.kept.len(), 1);
    assert_eq!(s.kept[0].workspace, env.root.to_string_lossy());
    let listing = env.list();
    assert_eq!(listing.runs.len(), 1);
    assert!(!listing.runs[0].live);
    assert!(listing.workspaces.is_empty());
}

#[test]
fn a_free_orphan_is_settled_like_process_orphans_all() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir(".vscode");
    guard.abandon();
    let store = env.store();
    let s = process_orphans_unless_busy(&store, &scan(&env), &|_| false).unwrap();
    assert!(s.kept.is_empty());
    assert_eq!(s.reports.len(), 1);
    assert_eq!(s.reports[0].new_findings, 1);
    assert!(env.list().runs.is_empty());
    assert_eq!(env.list().workspaces[0].findings[0].path, ".vscode");
}

#[test]
fn project_block_allows_a_missing_store_without_creating_it() {
    let env = Env::new();
    assert!(!env.store_dir.exists());
    assert_eq!(project_block(&env.settings(), &env.root).unwrap(), None);
    assert!(
        !env.store_dir.exists(),
        "the query must not create the folder"
    );
}

#[test]
fn project_block_allows_a_clean_store_and_a_live_read_only_run() {
    let env = Env::new();
    env.store();
    assert_eq!(project_block(&env.settings(), &env.root).unwrap(), None);
    let (_, guard) = env.begin(false, false).unwrap();
    assert_eq!(project_block(&env.settings(), &env.root).unwrap(), None);
    guard.finish_blocking();
}

#[test]
fn project_block_refuses_an_open_finding_also_under_a_moved_path() {
    let env = Env::new();
    with_finding(&env);
    assert_eq!(
        project_block(&env.settings(), &env.root).unwrap(),
        Some(ProjectBlock::OpenFindings(1))
    );
    let moved = env.base().join("moved");
    std::fs::rename(&env.root, &moved).unwrap();
    assert_eq!(
        project_block(&env.settings(), &moved).unwrap(),
        Some(ProjectBlock::OpenFindings(1)),
        "found by root identity"
    );
}

#[test]
fn project_block_refuses_an_orphan_run() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    guard.abandon();
    assert_eq!(
        project_block(&env.settings(), &env.root).unwrap(),
        Some(ProjectBlock::OrphanRun)
    );
}

#[test]
fn project_block_refuses_a_live_writable_run_only() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    assert_eq!(
        project_block(&env.settings(), &env.root).unwrap(),
        Some(ProjectBlock::LiveWritableRun)
    );
    guard.finish_blocking();
    assert_eq!(project_block(&env.settings(), &env.root).unwrap(), None);
}

#[test]
fn project_block_ignores_other_workspaces() {
    let env = Env::new();
    with_finding(&env);
    let other = env.base().join("other");
    std::fs::create_dir(&other).unwrap();
    assert_eq!(project_block(&env.settings(), &other).unwrap(), None);
}

#[test]
fn project_block_fails_closed_on_an_unusable_store() {
    let env = Env::new();
    std::fs::create_dir_all(env.store_dir.parent().unwrap()).unwrap();
    std::fs::write(&env.store_dir, "not a folder").unwrap();
    assert_eq!(
        code(project_block(&env.settings(), &env.root)),
        "sandbox_review_store_unusable"
    );
    // A folder of another user is unusable as well.
    let env = Env::new();
    env.store();
    let mut settings = env.settings();
    settings.store_uid = Some(u32::MAX - 1);
    assert_eq!(
        code(project_block(&settings, &env.root)),
        "sandbox_review_store_unusable"
    );
}

#[test]
fn remove_store_without_a_folder_does_nothing() {
    let env = Env::new();
    let r = remove_store(&env.settings(), false).unwrap();
    assert_eq!(r, StoreRemoval::default());
    assert!(!env.store_dir.exists());
}

#[test]
fn remove_store_dry_run_lists_findings_and_keeps_the_folder() {
    let env = Env::new();
    with_finding(&env);
    let r = remove_store(&env.settings(), true).unwrap();
    assert!(r.existed && !r.removed);
    assert_eq!(
        r.findings,
        vec![RemovalFinding {
            workspace: env.root.to_string_lossy().into_owned(),
            path: ".vscode".to_owned(),
            earlier: None,
        }]
    );
    assert!(env.store_dir.exists());
}

#[test]
fn remove_store_removes_the_folder() {
    let env = Env::new();
    with_finding(&env);
    let r = remove_store(&env.settings(), false).unwrap();
    assert!(r.existed && r.removed);
    assert_eq!(r.findings.len(), 1);
    assert!(!env.store_dir.exists());
}

#[test]
fn remove_store_keeps_everything_while_a_run_is_live() {
    let env = Env::new();
    with_finding(&env);
    let other = env.base().join("busy-ws");
    std::fs::create_dir(&other).unwrap();
    let (_, guard) = env.begin_at(&other, true, false).unwrap();
    let error = remove_store(&env.settings(), false).unwrap_err();
    assert_eq!(error.code, "sandbox_busy");
    assert!(
        error
            .message
            .contains(&other.to_string_lossy().into_owned()),
        "{}",
        error.message
    );
    assert!(env.store_dir.exists());
    assert_eq!(
        env.list().workspaces.len(),
        1,
        "the findings are still there"
    );
    guard.finish_blocking();
    assert!(remove_store(&env.settings(), false).unwrap().removed);
}
