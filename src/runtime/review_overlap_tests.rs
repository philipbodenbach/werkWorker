//! Tests of design 12.6: workspaces whose roots lie inside each other count for each other.
use super::*;
use crate::protected_paths::Class;
use crate::runtime::review_guard::test_support::{Env, code, message};
use crate::runtime::review_ops::{ProjectBlock, project_block};
use crate::runtime::review_store::{
    Draft, Hook, KIND_SUMMARY, MAX_FINDINGS, Record, RootId, StoredFinding, normalize,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

fn pkg(env: &Env) -> PathBuf {
    env.dir("pkg");
    env.path("pkg")
}

#[test]
fn a_run_in_the_enclosing_workspace_that_plants_settings_below_blocks_the_inner_workspace() {
    let env = Env::new();
    let inner = pkg(&env);
    let (_, guard) = env.begin(true, false).unwrap();
    // The host writes `pkg/.werkworker/config.json` during the run.
    env.file("pkg/.werkworker/config.json", "{}");
    guard.finish_blocking();
    // The finding went to the record of the enclosing workspace.
    assert!(
        env.list()
            .workspaces
            .iter()
            .all(|w| w.workspace == env.root.to_string_lossy())
    );
    assert_eq!(
        project_block(&env.settings(), &inner).unwrap(),
        Some(ProjectBlock::OverlappingWorkspace(
            env.root.to_string_lossy().into_owned()
        ))
    );
    let refused = message(env.begin_at(&inner, true, false));
    assert!(refused.contains("ww sandbox review"), "{refused}");
    assert!(
        refused.contains(&env.root.to_string_lossy().into_owned()),
        "{refused}"
    );
    assert_eq!(
        code(env.begin_at(&inner, true, false)),
        "sandbox_review_required"
    );
}

#[test]
fn an_open_finding_of_an_inner_workspace_blocks_the_enclosing_one() {
    let env = Env::new();
    let inner = pkg(&env);
    let (_, guard) = env.begin_at(&inner, true, false).unwrap();
    env.dir("pkg/.vscode");
    guard.finish_blocking();
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert_eq!(
        project_block(&env.settings(), &env.root).unwrap(),
        Some(ProjectBlock::OverlappingWorkspace(
            inner.to_string_lossy().into_owned()
        ))
    );
    // The inner workspace is blocked by its own finding.
    assert_eq!(
        code(env.begin_at(&inner, true, false)),
        "sandbox_review_required"
    );
}

#[test]
fn only_the_findings_of_an_enclosing_workspace_at_or_below_the_inner_root_count() {
    let env = Env::new();
    let inner = pkg(&env);
    env.dir("other");
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir("other/.vscode");
    guard.finish_blocking();
    // The finding of `/p` is at `/p/other/.vscode`, not at or below `/p/pkg`.
    assert_eq!(project_block(&env.settings(), &inner).unwrap(), None);
    assert!(env.begin_at(&inner, true, false).is_ok());
}

#[test]
fn an_orphan_of_an_overlapping_workspace_blocks_both_ways() {
    let env = Env::new();
    let inner = pkg(&env);
    let (_, guard) = env.begin_at(&inner, true, false).unwrap();
    guard.abandon();
    assert_eq!(code(env.begin(true, false)), "sandbox_review_required");
    assert_eq!(
        project_block(&env.settings(), &env.root).unwrap(),
        Some(ProjectBlock::OverlappingWorkspace(
            inner.to_string_lossy().into_owned()
        ))
    );
}

#[test]
fn an_earlier_folder_at_an_enclosing_path_does_not_block() {
    let env = Env::new();
    let (_, guard) = env.begin(true, false).unwrap();
    env.dir("pkg/.vscode");
    guard.finish_blocking();
    // The enclosing folder is moved away; a new folder with a `pkg` is at its path.
    std::fs::rename(&env.root, env.base().join("ws-old")).unwrap();
    std::fs::create_dir(&env.root).unwrap();
    let inner = pkg(&env);
    assert_eq!(project_block(&env.settings(), &inner).unwrap(), None);
    assert!(env.begin_at(&inner, true, false).is_ok());
}

#[test]
fn a_claim_of_an_overlapping_workspace_refuses_with_sandbox_busy() {
    let env = Env::new();
    let inner = pkg(&env);
    let (_, guard) = env.begin_at(&inner, true, false).unwrap();
    guard.abandon();
    let seen = Arc::new(Mutex::new(None));
    let fired = Arc::new(AtomicBool::new(false));
    let (slot, plain, root) = (seen.clone(), env.settings(), env.root.clone());
    let mut settings = env.settings();
    settings.hook = Some(Hook(Arc::new(move |point| {
        if point == "after_walk" && !fired.swap(true, Ordering::SeqCst) {
            let handle = std::fs::File::open(&root).unwrap();
            *slot.lock().unwrap() = Some(
                begin_blocking(&plain, handle.as_fd(), &root, true, false)
                    .map(|_| ())
                    .map_err(|e| e.code),
            );
        }
        None
    })));
    // The inner begin claims its own orphan; a begin in the enclosing workspace meanwhile is
    // told that an earlier run is being checked.
    let handle = std::fs::File::open(&inner).unwrap();
    let (_, guard) = begin_blocking(&settings, handle.as_fd(), &inner, true, false).unwrap();
    assert_eq!(
        seen.lock().unwrap().take(),
        Some(Err("sandbox_busy".to_owned()))
    );
    guard.finish_blocking();
}

#[test]
fn a_live_writable_run_of_an_enclosing_workspace_blocks_the_gate_of_the_inner_one() {
    let env = Env::new();
    let inner = pkg(&env);
    let (_, outer) = env.begin(true, false).unwrap();
    assert_eq!(
        project_block(&env.settings(), &inner).unwrap(),
        Some(ProjectBlock::LiveWritableRun)
    );
    outer.finish_blocking();
    // A live run of the inner workspace does not block the enclosing one's gate.
    let (_, run) = env.begin_at(&inner, true, false).unwrap();
    assert_eq!(project_block(&env.settings(), &env.root).unwrap(), None);
    run.finish_blocking();
}

// ---- C-1 (design 14.1): the cuts of the finding list cannot open a nested workspace -----------

/// Stores the findings of the enclosing workspace through the real `add_findings` path.
fn store_findings(env: &Env, drafts: &[Draft]) {
    let store = env.store();
    let locked = store.lock().unwrap();
    let mut ws = locked
        .gather(&env.key(), &env.root.to_string_lossy())
        .unwrap();
    ws.add_findings(drafts);
    ws.commit(&locked).unwrap();
}

fn decoy(path: String) -> Draft {
    Draft::new(&path, Some(Class::AutoRun), "new", "planted")
}

fn planted_settings() -> Draft {
    Draft::new(
        "pkg/.werkworker/config.json",
        Some(Class::WwState),
        "new",
        "planted",
    )
}

fn assert_nested_workspace_is_blocked(env: &Env, inner: &Path) {
    assert_eq!(
        project_block(&env.settings(), inner).unwrap(),
        Some(ProjectBlock::OverlappingWorkspace(
            env.root.to_string_lossy().into_owned()
        ))
    );
    assert_eq!(
        code(env.begin_at(inner, true, false)),
        "sandbox_review_required"
    );
}

fn listed(env: &Env) -> Vec<(String, String)> {
    env.list()
        .workspaces
        .iter()
        .flat_map(|w| w.findings.iter().map(|f| (f.path.clone(), f.kind.clone())))
        .collect()
}

#[test]
fn the_cap_of_the_finding_list_cannot_open_a_nested_workspace() {
    let env = Env::new();
    let inner = pkg(&env);
    // 1,001 decoys sort before `pkg`; the planted settings come last.
    let mut drafts: Vec<Draft> = (0..1_001)
        .map(|i| decoy(format!("d{i:04}/.vscode")))
        .collect();
    drafts.push(planted_settings());
    store_findings(&env, &drafts);
    assert_nested_workspace_is_blocked(&env, &inner);
    let found = listed(&env);
    assert!(
        found.contains(&("pkg/.werkworker/config.json".to_owned(), "new".to_owned())),
        "the WwState finding is kept first"
    );
    assert!(
        found.contains(&(".".to_owned(), KIND_SUMMARY.to_owned())),
        "the cut leaves a summary"
    );
}

#[test]
fn the_size_cut_of_the_finding_list_cannot_open_a_nested_workspace() {
    let env = Env::new();
    let inner = pkg(&env);
    // About 4 KB per path: far fewer decoys exceed the size limit of one record.
    let long = "x".repeat(200);
    let deep = vec![long.as_str(); 20].join("/");
    let mut drafts: Vec<Draft> = (0..400)
        .map(|i| decoy(format!("d{i:04}/{deep}/.vscode")))
        .collect();
    drafts.push(planted_settings());
    store_findings(&env, &drafts);
    assert_nested_workspace_is_blocked(&env, &inner);
    let found = listed(&env);
    assert!(found.len() < 400, "the size cut removed findings");
    assert!(
        found.contains(&("pkg/.werkworker/config.json".to_owned(), "new".to_owned())),
        "the WwState finding is kept first"
    );
    assert!(
        found.contains(&(".".to_owned(), KIND_SUMMARY.to_owned())),
        "the cut leaves a summary"
    );
}

#[test]
fn every_cut_keeps_wwstate_then_repository_then_autorun_then_the_rest() {
    let mut record = Record::new("/w", RootId { dev: 1, ino: 2 });
    let finding = |path: &str, class: Option<Class>| StoredFinding {
        path: path.to_owned(),
        class,
        kind: "new".to_owned(),
        reason: "x".to_owned(),
        found_at: 1,
        earlier: None,
    };
    // The kept ones come last in the walk, so a plain cut from the end would lose them.
    for i in 0..MAX_FINDINGS {
        record
            .findings
            .push(finding(&format!("a{i:04}"), Some(Class::Secret)));
    }
    record
        .findings
        .push(finding("z-auto", Some(Class::AutoRun)));
    record
        .findings
        .push(finding("z-repo", Some(Class::Repository)));
    record.findings.push(finding("z-ww", Some(Class::WwState)));
    normalize(&mut record);
    let paths: Vec<&str> = record.findings.iter().map(|f| f.path.as_str()).collect();
    assert_eq!(record.findings.len(), MAX_FINDINGS + 1);
    for kept in ["z-ww", "z-repo", "z-auto"] {
        assert!(paths.contains(&kept), "{kept} is kept");
    }
    assert_eq!(paths.last(), Some(&"."), "the summary is last");
    // Three of the lowest group are cut, none of the kept ones.
    let body = &paths[..paths.len() - 1];
    assert!(body.windows(2).all(|w| w[0] < w[1]), "the walk order stays");
    assert!(record.findings[MAX_FINDINGS].reason.starts_with("3 more"));
}

#[test]
fn a_finding_that_the_cap_cut_still_blocks_the_nested_workspace_through_the_summary() {
    let env = Env::new();
    let inner = pkg(&env);
    // 1,000 findings of werkWorker's own state are kept first, so the AutoRun finding below
    // `pkg` is the one that is cut: only the summary at `.` still stands for it.
    let mut drafts: Vec<Draft> = (0..MAX_FINDINGS)
        .map(|i| {
            Draft::new(
                &format!("d{i:04}/.werkworker/config.json"),
                Some(Class::WwState),
                "new",
                "planted",
            )
        })
        .collect();
    drafts.push(decoy("pkg/.vscode".to_owned()));
    store_findings(&env, &drafts);
    let found = listed(&env);
    assert!(
        !found.iter().any(|(path, _)| path == "pkg/.vscode"),
        "the finding below pkg was cut"
    );
    assert!(found.contains(&(".".to_owned(), KIND_SUMMARY.to_owned())));
    assert_nested_workspace_is_blocked(&env, &inner);
}
