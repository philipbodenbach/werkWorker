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

// ---- Policy round T1: secrets need a one-time approval for reads, new auto-run names for writes.

fn read_def() -> werk_worker::core::ToolDefinition {
    ToolRegistry::builtins()
        .unwrap()
        .get("files.read")
        .unwrap()
        .definition()
}

#[test]
fn secret_reads_ask_and_ordinary_reads_do_not() {
    let def = read_def();
    let mut p = policy();
    p.mode = ApprovalMode::FullAccess;
    p.tool_permissions
        .insert("files.read".into(), ToolPermission::Allow);
    let mut g = grant(".");
    g.tool = "files.read".into();
    g.version = def.version.clone();
    p.grants.push(g.clone());
    p.remembered_grants.push(g);
    for path in [
        ".env",
        ".env.local",
        ".envrc",
        "sub/.ENV.production",
        "certs/server.pem",
        "id.KEY",
        ".git/deploy.key",
    ] {
        assert_eq!(
            p.evaluate(&def, &json!({"path": path}), &[]),
            PolicyDecision::Ask,
            "{path}"
        );
        let same = vec![policy::approval_key(&def, &json!({"path": path}))];
        assert_eq!(
            p.evaluate(&def, &json!({"path": path}), &same),
            PolicyDecision::Ask,
            "{path}"
        );
    }
    // Reads of every other protected name, and of templates, stay free.
    for path in [
        ".npmrc",
        ".vscode/tasks.json",
        ".git/HEAD",
        ".env.example",
        ".env/bin/activate",
        ".envs/.production/.django",
        "talk.key/Index.zip",
        "src/main.rs",
    ] {
        assert_eq!(
            p.evaluate(&def, &json!({"path": path}), &[]),
            PolicyDecision::Allow,
            "{path}"
        );
    }
    // A Deny never becomes an Ask.
    let mut p = read_policy();
    p.tool_permissions
        .insert("files.read".into(), ToolPermission::Deny);
    assert_eq!(
        p.evaluate(&def, &json!({"path": ".env"}), &[]),
        PolicyDecision::Deny
    );
}

#[test]
fn writes_of_the_new_auto_run_names_need_allow_once() {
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
        ".idea/workspace.xml",
        ".devcontainer/devcontainer.json",
        "x/.DevContainer/a.json",
        ".pre-commit-config.yaml",
        ".cargo/config.toml",
        "sub/.CARGO/config",
        "rust-toolchain.toml",
        "rust-toolchain",
        ".npmrc",
        "a/.yarnrc.yml",
        ".yarnrc",
        ".pnpmfile.cjs",
        "sub/.env.local",
        "k/server.pem",
        "k/id.key",
    ] {
        assert_eq!(
            p.evaluate(&def, &json!({"path": path}), &[]),
            PolicyDecision::Ask,
            "{path}"
        );
    }
    for path in [
        ".cargo/registry.toml",
        "rust-toolchain.md",
        ".npmignore",
        ".env.sample",
    ] {
        assert_eq!(
            p.evaluate(&def, &json!({"path": path}), &[]),
            PolicyDecision::Allow,
            "{path}"
        );
    }
}

#[tokio::test]
async fn secret_read_approvals_accept_only_one_time_decisions_and_carry_the_label() {
    use werk_worker::{
        profiles::AgentProfile,
        providers::{ScriptedProvider, ScriptedTurn},
    };
    let workspace = tempfile::tempdir().unwrap();
    std::fs::write(workspace.path().join(".env"), "TOKEN=hunter2\n").unwrap();
    let call = |path: &str| {
        ScriptedTurn::calls(
            "",
            vec![ToolCall {
                id: id("call"),
                name: "files.read".into(),
                arguments: json!({"path": path}),
            }],
        )
    };
    let provider = Arc::new(ScriptedProvider::new(vec![
        call(".env"),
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
        .submit("read", "start", Limits::default(), None)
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
    // Without approval the file is never read: a denial ends the call.
    run.respond_to_approval(&request.request_id, ApprovalDecision::Deny, "deny")
        .await
        .unwrap();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), run.wait()).await;
}

#[tokio::test]
async fn files_search_skips_secret_content_and_counts_it() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".env"), "needle=secret-one\n").unwrap();
    std::fs::write(dir.path().join("server.pem"), "needle secret-two\n").unwrap();
    std::fs::write(dir.path().join(".env.example"), "needle=template\n").unwrap();
    std::fs::write(dir.path().join(".npmrc"), "needle=npm\n").unwrap();
    std::fs::write(dir.path().join("plain.txt"), "needle plain\n").unwrap();
    std::fs::create_dir_all(dir.path().join(".env-dir")).unwrap();
    std::fs::create_dir_all(dir.path().join("sub/.env")).unwrap();
    std::fs::write(dir.path().join("sub/.env/activate"), "needle venv\n").unwrap();
    let ctx = context(dir.path()).await;
    let result = run(
        &ctx,
        "files.search",
        json!({"path": ".", "query": "needle", "hidden": true}),
    )
    .await
    .unwrap();
    let text = result.data.to_string();
    assert!(!text.contains("secret-one"), "{text}");
    assert!(!text.contains("secret-two"), "{text}");
    assert!(!text.contains("server.pem"), "{text}");
    assert!(text.contains("template"), "{text}");
    assert!(text.contains("npm"), "{text}");
    assert!(text.contains("plain"), "{text}");
    assert!(text.contains("venv"), "{text}");
    assert_eq!(result.data["skipped_protected"], 2, "{text}");
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn a_secret_behind_an_unrecognized_spelling_is_refused_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".env"), "TOKEN=x\n").unwrap();
    std::fs::create_dir_all(dir.path().join("sub/.env")).unwrap();
    std::fs::write(dir.path().join("sub/.env/activate"), "x\n").unwrap();
    let ctx = context(dir.path()).await;
    // The recognized spelling is judged by the approval flow; the on-disk check agrees with it.
    ctx.workspace
        .refuse_if_protected_on_disk(".env", false)
        .await
        .unwrap();
    // A directory named like a secret is never a secret on disk (virtualenv).
    ctx.workspace
        .refuse_if_protected_on_disk("sub/.env", false)
        .await
        .unwrap();
    ctx.workspace
        .refuse_if_protected_on_disk("sub/.env/activate", false)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_workspace_inside_protected_data_is_refused_for_every_file_tool() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("r/.github/workflows");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("ci.yml"), "x").unwrap();
    let ctx = context(&root).await;
    let error = run(&ctx, "files.read", json!({"path": "ci.yml"}))
        .await
        .unwrap_err();
    assert_eq!(error.code, "protected_path");
    let error = prepared(&ctx, "files.write", write_args("new.txt"))
        .await
        .unwrap_err();
    assert_eq!(error.code, "protected_path");
    assert!(!root.join("new.txt").exists());
    // A plain folder next to it is unaffected.
    let plain = dir.path().join("r/plain");
    std::fs::create_dir_all(&plain).unwrap();
    std::fs::write(plain.join("a.txt"), "x").unwrap();
    let ctx = context(&plain).await;
    run(&ctx, "files.read", json!({"path": "a.txt"}))
        .await
        .unwrap();
}

// ---- Design 19.6: files with several names (hard links) ----

/// A workspace with `secret.txt` (the content under one free name), a hard link of it under
/// the free name `notes/cache.txt`, and a single-name file `plain.txt` with the same content.
#[cfg(unix)]
fn linked_workspace() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("notes")).unwrap();
    std::fs::write(dir.path().join("hidden.dat"), "API_KEY=needle-one\n").unwrap();
    std::fs::hard_link(
        dir.path().join("hidden.dat"),
        dir.path().join("notes/cache.txt"),
    )
    .unwrap();
    std::fs::write(dir.path().join("plain.txt"), "API_KEY=needle-one\n").unwrap();
    dir
}

#[cfg(unix)]
fn assert_several_names_refusal(error: &WorkerError, what: &str) {
    assert_eq!(error.code, "protected_path", "{what}");
    assert!(error.message.contains("several names"), "{what}: {error:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn read_and_read_image_refuse_a_file_with_several_names_under_a_free_name() {
    let dir = linked_workspace();
    let ctx = context(dir.path()).await;
    for tool in ["files.read", "files.read_image"] {
        let error = run(&ctx, tool, json!({"path": "notes/cache.txt"}))
            .await
            .unwrap_err();
        assert_several_names_refusal(&error, tool);
        let error = run(&ctx, tool, json!({"path": "hidden.dat"}))
            .await
            .unwrap_err();
        assert_several_names_refusal(&error, tool);
    }
    // A file with one name is unchanged.
    let result = run(&ctx, "files.read", json!({"path": "plain.txt"}))
        .await
        .unwrap();
    assert_eq!(result.data["content"], "API_KEY=needle-one");
}

#[cfg(unix)]
#[tokio::test]
async fn edit_and_insert_refuse_a_file_with_several_names_and_change_nothing() {
    let dir = linked_workspace();
    let ctx = context(dir.path()).await;
    let hash = run(&ctx, "files.read", json!({"path": "plain.txt"}))
        .await
        .unwrap()
        .data["sha256"]
        .clone();
    let error = prepared(
        &ctx,
        "files.edit",
        json!({"path": "notes/cache.txt", "old": "needle-one", "new": "x", "expected_hash": hash}),
    )
    .await
    .unwrap_err();
    assert_several_names_refusal(&error, "edit");
    let error = prepared(
        &ctx,
        "files.insert",
        json!({"path": "notes/cache.txt", "after_line": 0, "content": "x\n", "expected_hash": hash}),
    )
    .await
    .unwrap_err();
    assert_several_names_refusal(&error, "insert");
    assert_eq!(
        std::fs::read_to_string(dir.path().join("hidden.dat")).unwrap(),
        "API_KEY=needle-one\n"
    );
    // The single-name copy is edited as before.
    prepared(
        &ctx,
        "files.edit",
        json!({"path": "plain.txt", "old": "needle-one", "new": "x", "expected_hash": hash}),
    )
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn search_skips_a_file_with_several_names_and_counts_it() {
    let dir = linked_workspace();
    let ctx = context(dir.path()).await;
    let result = run(
        &ctx,
        "files.search",
        json!({"path": ".", "query": "needle", "hidden": true}),
    )
    .await
    .unwrap();
    let text = result.data.to_string();
    // Both names of the linked file are skipped; the file with one name is found.
    assert_eq!(result.data["skipped_protected"], 2, "{text}");
    let matches = result.data["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1, "{text}");
    assert_eq!(matches[0]["path"], "plain.txt", "{text}");
    assert!(!text.contains("cache.txt"), "{text}");
    assert!(!text.contains("hidden.dat"), "{text}");
}

#[cfg(unix)]
#[tokio::test]
async fn write_with_expected_hash_on_a_file_with_several_names_is_refused() {
    let dir = linked_workspace();
    let ctx = context(dir.path()).await;
    // Neither the right hash nor a wrong one gets an answer: the comparison would confirm a
    // guess of a file that may be a secret under another name.
    let right = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(b"API_KEY=needle-one\n"))
    };
    for hash in [json!(right), json!("0".repeat(64))] {
        let error = prepared(
            &ctx,
            "files.write",
            json!({"path": "notes/cache.txt", "content": "fresh\n", "expected_hash": hash}),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "protected_path", "{error:?}");
        assert!(
            error.message.contains("expected_hash") && error.message.contains("several names"),
            "{error:?}"
        );
        assert!(!error.message.contains("needle-one"));
    }
    // Without `expected_hash` a new file is written as before.
    let created = run(
        &ctx,
        "files.write",
        json!({"path": "fresh.txt", "content": "new\n"}),
    )
    .await
    .unwrap();
    assert_eq!(created.data["bytes_written"], 4);
    // A file with one name still compares.
    let hash = run(&ctx, "files.read", json!({"path": "plain.txt"}))
        .await
        .unwrap()
        .data["sha256"]
        .clone();
    prepared(
        &ctx,
        "files.write",
        json!({"path": "plain.txt", "content": "fresh\n", "expected_hash": hash}),
    )
    .await
    .unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn write_replaces_a_file_with_several_names_by_rename_and_shows_no_old_content() {
    use std::os::unix::fs::MetadataExt;
    let dir = linked_workspace();
    let ctx = context(dir.path()).await;
    // The file tool no longer takes `expected_hash` for such a file (see the test above), so
    // the workspace's own write is used: it replaces the name and compares the old content.
    let hash = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(b"API_KEY=needle-one\n"))
    };
    let before = std::fs::metadata(dir.path().join("hidden.dat"))
        .unwrap()
        .ino();
    ctx.workspace
        .write("notes/cache.txt", b"fresh\n".to_vec(), Some(hash))
        .await
        .unwrap();
    // The write replaced the name, it did not write through the other name.
    assert_eq!(
        std::fs::read_to_string(dir.path().join("notes/cache.txt")).unwrap(),
        "fresh\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("hidden.dat")).unwrap(),
        "API_KEY=needle-one\n"
    );
    assert_eq!(
        std::fs::metadata(dir.path().join("hidden.dat"))
            .unwrap()
            .ino(),
        before
    );
    assert_ne!(
        std::fs::metadata(dir.path().join("notes/cache.txt"))
            .unwrap()
            .ino(),
        before
    );
}

#[cfg(unix)]
#[tokio::test]
async fn several_names_are_read_inside_git_and_dependency_trees() {
    let dir = tempfile::tempdir().unwrap();
    for folder in [".git/objects", "web/node_modules/pkg", "py/SITE-PACKAGES/x"] {
        std::fs::create_dir_all(dir.path().join(folder)).unwrap();
    }
    for (file, link) in [
        ("shared-git.txt", ".git/objects/linked"),
        ("shared-node.txt", "web/node_modules/pkg/linked.js"),
        ("shared-site.txt", "py/SITE-PACKAGES/x/linked.py"),
    ] {
        std::fs::write(dir.path().join(file), "same\n").unwrap();
        std::fs::hard_link(dir.path().join(file), dir.path().join(link)).unwrap();
    }
    let ctx = context(dir.path()).await;
    for path in [
        ".git/objects/linked",
        "web/node_modules/pkg/linked.js",
        "py/SITE-PACKAGES/x/linked.py",
    ] {
        let result = run(&ctx, "files.read", json!({"path": path}))
            .await
            .unwrap_or_else(|e| panic!("{path}: {e:?}"));
        assert_eq!(result.data["content"], "same", "{path}");
    }
    // Outside the trees the same file is refused under its free name.
    let error = run(&ctx, "files.read", json!({"path": "shared-node.txt"}))
        .await
        .unwrap_err();
    assert_several_names_refusal(&error, "shared-node.txt");
}

#[cfg(unix)]
#[tokio::test]
async fn a_secret_name_with_several_names_reads_on_the_one_time_approval_path() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".env"), "TOKEN=abc\n").unwrap();
    std::fs::hard_link(dir.path().join(".env"), dir.path().join("copy.txt")).unwrap();
    let ctx = context(dir.path()).await;
    // The secret name needs "Allow once" (the session asks before execute); once it reached
    // execution it is read as before.
    let result = run(&ctx, "files.read", json!({"path": ".env"}))
        .await
        .unwrap();
    assert_eq!(result.data["content"], "TOKEN=abc");
    // Under the free name the other name of the same file is refused.
    let error = run(&ctx, "files.read", json!({"path": "copy.txt"}))
        .await
        .unwrap_err();
    assert_several_names_refusal(&error, "copy.txt");
}

#[cfg(unix)]
#[tokio::test]
async fn a_name_that_needs_approval_only_for_writes_is_still_free_for_reads() {
    // `.npmrc` is an AutoRun name: reading it is free, writing it needs "Allow once". A read of
    // its hard link under that name is a free read, so a file with several names is refused;
    // an edit, which the user approves for exactly that name, goes through.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(".npmrc"), "registry=x\n").unwrap();
    std::fs::hard_link(dir.path().join(".npmrc"), dir.path().join("elsewhere.txt")).unwrap();
    let ctx = context(dir.path()).await;
    for tool in ["files.read", "files.read_image"] {
        let error = run(&ctx, tool, json!({"path": ".npmrc"}))
            .await
            .unwrap_err();
        assert_several_names_refusal(&error, tool);
    }
    std::fs::write(dir.path().join("same.txt"), "registry=x\n").unwrap();
    let hash = run(&ctx, "files.read", json!({"path": "same.txt"}))
        .await
        .unwrap()
        .data["sha256"]
        .clone();
    prepared(
        &ctx,
        "files.edit",
        json!({"path": ".npmrc", "old": "x", "new": "y", "expected_hash": hash}),
    )
    .await
    .unwrap();
}
