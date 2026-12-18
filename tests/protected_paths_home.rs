//! B0: home directory used as the workspace. Kept in its own test binary because it changes
//! HOME and the XDG variables, which must not race with any other test.
#![cfg(unix)]
use serde_json::{Value, json};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use werk_worker::{runtime::*, tools::*, *};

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
async fn run(ctx: &ToolContext, name: &str, args: Value) -> Result<ToolResult> {
    let tool = ToolRegistry::builtins()?.get(name)?;
    tool.execute(tool.prepare(args, ctx).await?, ctx).await
}

#[test]
fn home_as_workspace_discovery_skips_the_user_config_data_and_state_dirs() {
    let home = tempfile::tempdir().unwrap();
    let home_path = home.path().canonicalize().unwrap();
    for rel in [
        ".config/werkworker",
        ".local/state/werk-worker",
        ".local/share/werk-worker",
        ".config/other",
    ] {
        std::fs::create_dir_all(home_path.join(rel)).unwrap();
        let content = if rel.ends_with("other") {
            "visible-token"
        } else {
            "hunter2-token"
        };
        std::fs::write(home_path.join(rel).join("secret-file.txt"), content).unwrap();
    }
    // SAFETY: this is the only test in this binary and it is a plain (non-async) `#[test]`
    // that has not spawned any thread or runtime yet, so nothing reads or writes the
    // environment concurrently while it is changed.
    unsafe {
        std::env::set_var("HOME", &home_path);
        for name in ["XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"] {
            std::env::remove_var(name);
        }
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let ctx = context(&home_path).await;
            for (tool, args) in [
                (
                    "files.search",
                    json!({"path": ".config", "query": "hunter2", "hidden": true}),
                ),
                (
                    "files.find",
                    json!({"path": ".local/state", "pattern": "**/*", "hidden": true}),
                ),
                (
                    "files.find",
                    json!({"path": ".", "pattern": "**/*", "hidden": true}),
                ),
                (
                    "files.search",
                    json!({"path": ".", "query": "hunter2", "hidden": true}),
                ),
                (
                    "files.find",
                    json!({"path": ".config/werkworker", "pattern": "**/*", "hidden": true}),
                ),
            ] {
                let data = match run(&ctx, tool, args.clone()).await {
                    Ok(result) => result.data.to_string(),
                    Err(error) => {
                        assert_eq!(error.code, "protected_path", "{tool} {args}");
                        continue;
                    }
                };
                assert!(!data.contains("werkworker"), "{tool} {args}: {data}");
                assert!(!data.contains("werk-worker"), "{tool} {args}: {data}");
                assert!(!data.contains("hunter2"), "{tool} {args}: {data}");
            }
            // Sanity: the unrelated hidden directory is still discoverable.
            let data = run(
                &ctx,
                "files.find",
                json!({"path": ".", "pattern": "**/*", "hidden": true}),
            )
            .await
            .unwrap()
            .data
            .to_string();
            assert!(data.contains(".config/other/secret-file.txt"), "{data}");
        });
}
