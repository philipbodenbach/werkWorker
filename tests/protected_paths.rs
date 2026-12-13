//! B0: protected workspace targets at the tool and policy layers.
use serde_json::{Value, json};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use werk_worker::{
    policy::{ApprovalMode, CapabilityGrant, HostPolicy, PolicyDecision, ToolPermission},
    runtime::*,
    tools::*,
    *,
};

async fn context(dir: &std::path::Path) -> ToolContext {
    ToolContext {
        workspace: Workspace::open(dir).await.unwrap(),
        workspace_lease: None,
        session_id: "session_test".into(),
        run_id: "run_test".into(),
        invocation_id: "invocation_test".into(),
        writable: true,
        cancel: CancellationToken::new(),
        sandbox: Sandbox::default(),
        jobs: Arc::new(JobManager::default()),
        artifacts: None,
        artifact_refs: vec![],
        skills: Default::default(),
        native_receipts: vec![],
    }
}
async fn prepared(ctx: &ToolContext, name: &str, args: Value) -> Result<Value> {
    ToolRegistry::builtins()?
        .get(name)?
        .prepare(args, ctx)
        .await
}
async fn run(ctx: &ToolContext, name: &str, args: Value) -> Result<ToolResult> {
    let tool = ToolRegistry::builtins()?.get(name)?;
    tool.execute(tool.prepare(args, ctx).await?, ctx).await
}
fn write_args(path: &str) -> Value {
    json!({"path": path, "content": "x"})
}

#[tokio::test]
async fn hard_targets_are_refused_in_prepare_and_execute() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".werkworker")).unwrap();
    std::fs::create_dir_all(dir.path().join("sub/.git")).unwrap();
    let ctx = context(dir.path()).await;
    for path in [
        ".werkworker/x",
        "./.WERKWORKER/x",
        "a//..//x".replace("a//..//", ".werkworker//").as_str(),
        "sub/.git/config",
        "/workspace/.GIT/config",
    ] {
        let error = prepared(&ctx, "files.write", write_args(path))
            .await
            .unwrap_err();
        assert_eq!(error.code, "protected_path", "prepare {path}");
        // A prepared record that skipped the check must still be refused at execution.
        let tool = ToolRegistry::builtins()
            .unwrap()
            .get("files.write")
            .unwrap();
        let error = tool
            .execute(json!({"path": path, "content": "x"}), &ctx)
            .await
            .unwrap_err();
        assert_eq!(error.code, "protected_path", "execute {path}");
    }
    assert!(!dir.path().join(".werkworker/x").exists());
    assert!(!dir.path().join("sub/.git/config").exists());
}

#[tokio::test]
async fn read_of_werkworker_is_refused_but_git_reads_work() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".werkworker")).unwrap();
    std::fs::write(dir.path().join(".werkworker/secrets.json"), "{}").unwrap();
    std::fs::create_dir_all(dir.path().join(".git")).unwrap();
    std::fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    let ctx = context(dir.path()).await;
    let error = run(
        &ctx,
        "files.read",
        json!({"path": ".werkworker/secrets.json"}),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, "protected_path");
    run(&ctx, "files.read", json!({"path": ".git/HEAD"}))
        .await
        .unwrap();
}

#[tokio::test]
async fn ordinary_metadata_files_stay_writable() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".github")).unwrap();
    let ctx = context(dir.path()).await;
    for path in [
        ".gitignore",
        ".gitattributes",
        ".gitmodules",
        ".github/dependabot.yml",
        ".env.example",
    ] {
        run(&ctx, "files.write", write_args(path))
            .await
            .unwrap_or_else(|e| panic!("{path}: {e:?}"));
        assert!(dir.path().join(path).exists(), "{path}");
    }
}

#[tokio::test]
async fn save_in_workspace_still_writes_the_project_config() {
    let dir = tempfile::tempdir().unwrap();
    let project = project::Project::load(dir.path()).await.unwrap();
    let workspace = Workspace::open(dir.path()).await.unwrap();
    project
        .save_in_workspace(&workspace, &project::ProjectConfig::default())
        .await
        .unwrap();
    assert!(dir.path().join(project::CONFIG).exists());
}

fn policy() -> HostPolicy {
    HostPolicy {
        workspace_writable: true,
        ..Default::default()
    }
}
fn grant(resource: &str) -> CapabilityGrant {
    CapabilityGrant {
        tool: "files.write".into(),
        version: "1".into(),
        resource: resource.into(),
        arguments_hash: None,
        expires_at_ms: None,
        preapproved: true,
    }
}

#[test]
fn step_up_is_never_satisfied_by_grants_allow_or_full_access() {
    let registry = ToolRegistry::builtins().unwrap();
    let def = registry.get("files.write").unwrap().definition();
    let mut p = policy();
    p.mode = ApprovalMode::FullAccess;
    p.tool_permissions
        .insert("files.write".into(), ToolPermission::Allow);
    let mut g = grant(".");
    g.version = def.version.clone();
    p.grants.push(g.clone());
    p.remembered_grants.push(g);
    for path in [
        ".github/workflows/ci.yml",
        ".env",
        "x/.vscode/a.json",
        ".husky/pre-commit",
        ".ENV.local",
        ".v\u{17F}code/a.json",
        ".hu\u{17F}ky/pre-push",
        ".github/work\u{FB02}ows/x.yml",
    ] {
        assert_eq!(
            p.evaluate(&def, &json!({"path": path}), &[]),
            PolicyDecision::Ask,
            "{path}"
        );
        let same = vec![policy::approval_key(&def, &json!({"path": path}))];
        assert_eq!(
            p.evaluate(&def, &json!({"path": path}), &same),
            PolicyDecision::Ask
        );
    }
    // Ordinary paths keep the remembered grant.
    assert_eq!(
        p.evaluate(&def, &json!({"path": ".gitignore"}), &[]),
        PolicyDecision::Allow
    );
    p.workspace_writable = false;
    assert_eq!(
        p.evaluate(&def, &json!({"path": ".env"}), &[]),
        PolicyDecision::Deny
    );
}

fn read_policy() -> HostPolicy {
    HostPolicy {
        workspace_writable: true,
        ..Default::default()
    }
}

#[test]
fn step_up_never_widens_a_deny_into_an_ask() {
    let registry = ToolRegistry::builtins().unwrap();
    let def = registry.get("files.write").unwrap().definition();
    let args = json!({"path": ".env"});
    // No grant and no approval prompt possible: Deny stays Deny.
    let p = read_policy();
    assert_eq!(p.evaluate(&def, &args, &[]), PolicyDecision::Deny);
    // A grant for another path does not help either.
    let mut p = read_policy();
    let mut g = grant("docs");
    g.version = def.version.clone();
    p.grants.push(g);
    assert_eq!(p.evaluate(&def, &args, &[]), PolicyDecision::Deny);
    // request_approvals=false and a remembered grant for a foreign path: still Deny.
    let mut p = read_policy();
    p.request_approvals = false;
    let mut g = grant("other");
    g.version = def.version.clone();
    p.remembered_grants.push(g);
    assert_eq!(p.evaluate(&def, &args, &[]), PolicyDecision::Deny);
    // With a way to ask, the same call asks.
    let mut p = read_policy();
    p.request_approvals = true;
    assert_eq!(p.evaluate(&def, &args, &[]), PolicyDecision::Ask);
    // An Allow permission only turns into Ask.
    let mut p = read_policy();
    p.tool_permissions
        .insert("files.write".into(), ToolPermission::Allow);
    assert_eq!(p.evaluate(&def, &args, &[]), PolicyDecision::Ask);
}

#[tokio::test]
async fn read_style_tools_cannot_use_werkworker_as_their_root() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".werkworker")).unwrap();
    std::fs::write(dir.path().join(".werkworker/secrets.json"), "token-xyz").unwrap();
    let ctx = context(dir.path()).await;
    for (tool, args) in [
        ("files.list", json!({"path": ".werkworker"})),
        (
            "files.search",
            json!({"path": ".WerkWorker", "query": "token"}),
        ),
        (
            "files.find",
            json!({"path": "./.werkworker", "pattern": "*"}),
        ),
        ("files.read_image", json!({"path": ".werkworker/x.png"})),
    ] {
        let error = prepared(&ctx, tool, args.clone()).await.unwrap_err();
        assert_eq!(error.code, "protected_path", "{tool}");
    }
}

#[tokio::test]
async fn recursive_discovery_skips_werkworker_even_with_hidden_true() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".werkworker")).unwrap();
    std::fs::write(dir.path().join(".werkworker/secrets.json"), "token-xyz").unwrap();
    std::fs::write(dir.path().join(".hidden-ok.txt"), "token-xyz").unwrap();
    std::fs::write(dir.path().join("a.txt"), "token-xyz").unwrap();
    let ctx = context(dir.path()).await;
    let found = run(
        &ctx,
        "files.find",
        json!({"path": ".", "pattern": "**/*", "hidden": true}),
    )
    .await
    .unwrap()
    .data
    .to_string();
    assert!(found.contains("a.txt"), "{found}");
    assert!(found.contains(".hidden-ok.txt"), "{found}");
    assert!(!found.contains("werkworker"), "{found}");
    for (tool, args) in [
        (
            "files.search",
            json!({"path": ".", "query": "token", "recursive": true, "hidden": true}),
        ),
        (
            "files.find",
            json!({"path": ".", "pattern": "*", "hidden": true}),
        ),
    ] {
        let result = run(&ctx, tool, args).await.unwrap();
        assert!(
            !result.data.to_string().contains("werkworker"),
            "{tool}: {}",
            result.data
        );
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn real_directory_name_on_disk_is_checked_after_opening() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join(".werkworker")).unwrap();
    std::fs::write(dir.path().join(".werkworker/secrets.json"), "{}").unwrap();
    std::fs::create_dir_all(dir.path().join(".github/workflows")).unwrap();
    let ctx = context(dir.path()).await;
    // Layer b alone: these spellings reach the real directory on case/normalization
    // insensitive APFS; the opened object's real path decides.
    for path in [
        ".wer\u{212A}worker/secrets.json",
        ".WERKWORKER/secrets.json",
        ".werkworker/new.txt",
        ".WerKworker",
    ] {
        let error = ctx
            .workspace
            .refuse_if_protected_on_disk(path, false)
            .await
            .unwrap_err();
        assert_eq!(error.code, "protected_path", "{path}");
    }
    ctx.workspace
        .refuse_if_protected_on_disk("a.txt", true)
        .await
        .unwrap();
    // Layer a and b together through the tools.
    for path in [
        ".wer\u{212A}worker/secrets.json",
        ".WerKWorker/secrets.json",
        ".werkworker/secrets.json",
    ] {
        let error = run(&ctx, "files.read", json!({"path": path}))
            .await
            .unwrap_err();
        assert_eq!(error.code, "protected_path", "{path}");
    }
    let error = run(&ctx, "files.write", write_args(".wer\u{212A}worker/x"))
        .await
        .unwrap_err();
    assert_eq!(error.code, "protected_path");
    assert!(!dir.path().join(".werkworker/x").exists());
}

#[tokio::test]
async fn unicode_spellings_are_refused_by_the_tool_layer() {
    let dir = tempfile::tempdir().unwrap();
    let ctx = context(dir.path()).await;
    for path in [
        ".wer\u{212A}worker/x",
        ".g\u{131}t/config",
        ".werkw\u{FF4F}rker/x",
    ] {
        let error = prepared(&ctx, "files.write", write_args(path))
            .await
            .unwrap_err();
        assert_eq!(error.code, "protected_path", "{path}");
    }
}

async fn next_approval(run: &RunHandle) -> ApprovalRequest {
    use futures_util::StreamExt;
    let mut events = run.events(0);
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Some(event) = events.next().await {
            if let EventKind::ApprovalRequested { request } = event.unwrap().event {
                return request;
            }
        }
        panic!("no approval request");
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn step_up_approvals_accept_only_one_time_decisions_and_label_only_step_up_calls() {
    use werk_worker::{
        profiles::AgentProfile,
        providers::{ScriptedProvider, ScriptedTurn},
    };
    let workspace = tempfile::tempdir().unwrap();
    let call = |path: &str| {
        ScriptedTurn::calls(
            "",
            vec![ToolCall {
                id: id("call"),
                name: "files.write".into(),
                arguments: json!({"path": path, "content": "x"}),
            }],
        )
    };
    let provider = Arc::new(ScriptedProvider::new(vec![
        call(".env"),
        call("plain.txt"),
        ScriptedTurn::text("done"),
    ]));
    let engine = WorkerEngine::builder(provider)
        .harness(werk_worker::harness::HarnessConfig {
            coding_checks: false,
            ..Default::default()
        })
        .build()
        .await
        .unwrap();
    let mut ask = project::Access::Ask.policy();
    ask.allow_similar = true;
    let session = engine
        .create_session(
            AgentProfile::bundled("coding-basic").unwrap(),
            workspace.path(),
            ask,
            Value::Null,
        )
        .await
        .unwrap();
    let run = session
        .submit("write", "start", Limits::default(), None)
        .await
        .unwrap();
    let request = next_approval(&run).await;
    assert_eq!(request.description["protected_path"], "protected path");
    for (n, decision) in [
        ApprovalDecision::AllowForSession,
        ApprovalDecision::AllowSameArguments,
    ]
    .into_iter()
    .enumerate()
    {
        let error = run
            .respond_to_approval(&request.request_id, decision, &format!("bad-{n}"))
            .await
            .unwrap_err();
        assert_eq!(error.code, "protected_path_approval", "{n}");
    }
    run.respond_to_approval(&request.request_id, ApprovalDecision::AllowOnce, "ok")
        .await
        .unwrap();
    // The second (ordinary) call asks too, and its description has no protected_path key.
    let mut events = {
        use futures_util::StreamExt;
        let mut events = run.events(0);
        let mut seen = 0;
        let mut found = None;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while let Some(event) = events.next().await {
                if let EventKind::ApprovalRequested { request } = event.unwrap().event {
                    seen += 1;
                    if seen == 2 {
                        found = Some(request);
                        break;
                    }
                }
            }
        })
        .await;
        found
    };
    let second = events.take().expect("second approval");
    assert!(
        second.description.get("protected_path").is_none(),
        "{}",
        second.description
    );
    run.respond_to_approval(&second.request_id, ApprovalDecision::Deny, "deny2")
        .await
        .unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), run.wait()).await;
}

/// The real on-disk spelling `real` must also be reachable through the ASCII spelling
/// `ascii` (case- and normalization-insensitive volumes); otherwise the test has no subject.
#[cfg(target_os = "macos")]
fn resolves_through(dir: &std::path::Path, real: &str, ascii: &str) -> bool {
    dir.join(real).exists() && dir.join(ascii).exists()
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn long_s_and_ligature_directories_resolve_to_their_real_names_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let real_dirs = [
        (".v\u{17F}code", ".vscode"),
        (".github/work\u{FB02}ows", ".github/workflows"),
    ];
    let ctx = context(dir.path()).await;
    for (real, ascii) in real_dirs {
        std::fs::create_dir_all(dir.path().join(real)).unwrap();
        std::fs::write(dir.path().join(real).join("t.json"), "{}").unwrap();
        if !resolves_through(dir.path(), real, ascii) {
            assert!(
                std::env::var_os("REQUIRE_MACOS_TREE").is_none_or(|v| v != "1"),
                "REQUIRE_MACOS_TREE=1 but this volume does not fold {real} to {ascii}"
            );
            eprintln!(
                "SKIP: this volume does not fold {real} to {ascii} (case-sensitive or non-normalizing volume), nothing to test"
            );
            continue;
        }
        // Reads are fine, writes stay step-up (never silently allowed, never a hard refusal).
        let target = format!("{ascii}/t.json");
        ctx.workspace
            .refuse_if_protected_on_disk(&target, false)
            .await
            .unwrap();
        ctx.workspace
            .refuse_if_protected_on_disk(&target, true)
            .await
            .unwrap();
        assert!(
            werk_worker::protected_paths::needs_step_up_target(&target),
            "{target}"
        );
    }
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn an_unreadable_target_falls_back_to_the_real_name_of_its_parent() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    // A hard directory holding a file nobody may open (EACCES).
    std::fs::create_dir_all(dir.path().join(".werkworker")).unwrap();
    let file = dir.path().join(".werkworker/locked.json");
    std::fs::write(&file, "{}").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    if !dir.path().join(".WERKWORKER").exists() {
        eprintln!("case-sensitive volume; skipping");
        return;
    }
    let ctx = context(dir.path()).await;
    // Even with the exact name the leaf cannot be opened (EACCES); the parent decides.
    for write in [false, true] {
        let error = ctx
            .workspace
            .refuse_if_protected_on_disk(".WerkWorker/locked.json", write)
            .await
            .map(|_| ())
            .unwrap_err();
        assert_eq!(error.code, "protected_path", "write={write}");
    }
}
