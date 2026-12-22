//! `ww data`, `ww sessions prune`, `ww uninstall` and `ww sandbox list` against fixture
//! directories only: every base directory is redirected into one temporary directory, so no
//! real user data is read or removed and nothing is left behind.
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
    time::{Duration, SystemTime},
};
use werk_worker::{
    core::{ArtifactRef, EventKind, Outcome, ToolResult, WorkerEvent, fingerprint, now_ms},
    policy::HostPolicy,
    profiles::AgentProfile,
    providers::ScriptedProvider,
    sessions::{SessionStore, SqliteStore},
    *,
};

const DAY_MS: u64 = 86_400_000;

struct Fx {
    root: tempfile::TempDir,
}

impl Fx {
    fn new() -> Self {
        let fx = Self {
            root: tempfile::tempdir().unwrap(),
        };
        for name in [
            "home", "appdata", "data", "state", "tmp", "tree", "install", "work",
        ] {
            fs::create_dir_all(fx.p(name)).unwrap();
        }
        fx
    }
    fn p(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }
    fn db(&self) -> PathBuf {
        self.p("state/werk-worker/sessions.sqlite")
    }
    fn artifacts(&self) -> PathBuf {
        self.p("state/werk-worker/artifacts")
    }
    fn cfg(&self) -> PathBuf {
        self.p("appdata/werkworker")
    }
    fn tools(&self) -> PathBuf {
        self.p("data/werk-worker/tools")
    }
    fn write(&self, path: &Path, text: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ww"));
        command.current_dir(self.p("work"));
        for (variable, name) in [
            ("HOME", "home"),
            ("USERPROFILE", "home"),
            ("APPDATA", "appdata"),
            ("XDG_CONFIG_HOME", "appdata"),
            ("XDG_DATA_HOME", "data"),
            ("XDG_STATE_HOME", "state"),
            ("LOCALAPPDATA", "state"),
            ("XDG_CACHE_HOME", "state"),
            ("CARGO_HOME", "state"),
            ("TMPDIR", "tmp"),
            ("TMP", "tmp"),
            ("TEMP", "tmp"),
            // macOS: the tree-orphan area of `ww tmp` and `ww sandbox` is private too (the seam
            // exists in test builds only).
            ("WW_TEST_TREE_TEMP_DIR", "tree"),
            ("WERK_WORKER_INSTALL_DIR", "install"),
        ] {
            command.env(variable, self.p(name));
        }
        command.env_remove("WERK_WORKER_BROWSER_RUNTIME");
        command
    }
    fn output(&self, args: &[&str]) -> Output {
        self.command().args(args).output().unwrap()
    }
    fn json(&self, args: &[&str]) -> Value {
        let output = self.output(args);
        assert!(
            output.status.success(),
            "{args:?}\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn failure(&self, args: &[&str]) -> String {
        let output = self.output(args);
        assert!(!output.status.success(), "{args:?} should fail");
        String::from_utf8_lossy(&output.stderr).into_owned()
    }
    fn kind(&self, kind: &str) -> Value {
        let list = self.json(&["data", "list", "--json", "--kind", kind]);
        list["kinds"][0].clone()
    }
    /// Every remaining path below `dir`.
    fn remaining(&self, dir: &str) -> Vec<PathBuf> {
        fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    out.push(entry.path());
                    if entry.file_type().unwrap().is_dir() {
                        walk(&entry.path(), out);
                    }
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.p(dir), &mut out);
        out
    }
}

fn old(path: &Path) {
    let file = fs::OpenOptions::new().write(true).open(path).unwrap();
    file.set_modified(SystemTime::now() - Duration::from_secs(10 * 86_400))
        .unwrap();
}

fn reference(id: &str, session: &str, expires: u64) -> ArtifactRef {
    ArtifactRef {
        id: id.into(),
        session_id: session.into(),
        run_id: "run_a".into(),
        bytes: 3,
        sha256: "x".into(),
        expires_at_ms: expires,
    }
}

struct Stored {
    workspace: PathBuf,
    identity: String,
}

/// Create a real session in `workspace` and age it; `artifacts` are referenced by it.
async fn add_session(
    db: &Path,
    workspace: &Path,
    age_ms: u64,
    artifacts: Vec<ArtifactRef>,
) -> (String, Stored) {
    let store = Arc::new(SqliteStore::open(db).await.unwrap());
    let engine = WorkerEngine::builder(Arc::new(ScriptedProvider::new(vec![])))
        .store(store.clone())
        .build()
        .await
        .unwrap();
    let handle = engine
        .create_session(
            AgentProfile::bundled("general-readonly").unwrap(),
            workspace,
            HostPolicy::default(),
            Value::Null,
        )
        .await
        .unwrap();
    let id = handle.id().await;
    engine.close().await.unwrap();
    let store = SqliteStore::open(db).await.unwrap();
    let mut data = store.load(&id).await.unwrap();
    let at = now_ms() - age_ms;
    for event in &mut data.events {
        event.timestamp_ms = at;
    }
    for run in &mut data.runs {
        run.started_at_ms = at;
    }
    let mut result = ToolResult::ok(json!({}));
    result.status = Outcome::Succeeded;
    result.artifacts = artifacts;
    data.events.push(WorkerEvent {
        schema_version: 1,
        event_id: format!("evt_art_{id}"),
        session_id: id.clone(),
        run_id: Some("run_a".into()),
        cursor: data.events.len() as u64 + 1,
        timestamp_ms: at,
        event: EventKind::ToolCompleted {
            invocation_id: "inv".into(),
            result,
        },
    });
    let revision = data.revision;
    let stored = Stored {
        workspace: data.workspace.clone(),
        identity: data.workspace_identity.clone(),
    };
    store.save(&data, Some(revision)).await.unwrap();
    store.close().await.unwrap();
    (id, stored)
}

/// One of every kind. Returns (live workspace, gone workspace).
async fn populate(fx: &Fx) -> (Stored, Stored) {
    let live = fx.p("work/live");
    let gone = fx.p("work/gone");
    fs::create_dir_all(&live).unwrap();
    fs::create_dir_all(&gone).unwrap();
    fs::create_dir_all(fx.artifacts()).unwrap();
    let past = now_ms() - 20 * DAY_MS;
    let (_, live_info) = add_session(
        &fx.db(),
        &live,
        DAY_MS,
        vec![reference("artifact_live", "x", now_ms() + DAY_MS)],
    )
    .await;
    let (_, gone_info) = add_session(
        &fx.db(),
        &gone,
        20 * DAY_MS,
        vec![reference("artifact_stale", "x", past)],
    )
    .await;
    fs::remove_dir_all(&gone).unwrap();
    fx.write(&fx.artifacts().join("artifact_live"), "abc");
    fx.write(&fx.artifacts().join("artifact_stale"), "abc");
    fx.write(&fx.artifacts().join("artifact_loose"), "abc");
    old(&fx.artifacts().join("artifact_loose"));
    // Settings.
    fx.write(&fx.cfg().join("config.json"), "{}");
    // The saved layout of the TUI belongs to the kind `config`.
    fx.write(&fx.cfg().join("ui.json"), "{\"layout\":\"cockpit\"}");
    fx.write(&fx.cfg().join("observe-api-key"), "0123456789abcdef0123");
    fx.write(
        &fx.cfg().join("native-sandbox.json"),
        "{\"process_limits\":null}",
    );
    for info in [&live_info, &gone_info] {
        fx.write(
            &fx.cfg()
                .join("connections")
                .join(format!("{}.json", fingerprint(&info.workspace))),
            "{}",
        );
        fx.write(
            &fx.cfg()
                .join("workspace-access")
                .join(format!("v2-{}.json", fingerprint(&info.identity))),
            &json!({"workspace_identity": info.identity}).to_string(),
        );
    }
    fx.write(&fx.cfg().join("connections/unknown.json"), "{}");
    fx.write(&fx.cfg().join("connection_1.tmp"), "half");
    old(&fx.cfg().join("connection_1.tmp"));
    fx.write(&fx.tools().join("browser/python/x.py"), "print()");
    fx.write(&fx.tools().join("bubblewrap/usr/bin/bwrap"), "elf");
    // Backups and temporary files.
    fx.write(&fx.p("state/werk-worker/backups/v1/ww"), "binary");
    fx.write(&fx.p("tmp/ww-leftover.log"), "log");
    fx.write(&fx.p("tmp/werk_process_crash/x"), "log");
    (live_info, gone_info)
}

/// Store companions (not valid SQLite WAL files: only their removal matters; a host that
/// is running would keep real ones).
fn fake_wal(fx: &Fx) {
    fx.write(&fx.p("state/werk-worker/sessions.sqlite-wal"), "wal");
    fx.write(&fx.p("state/werk-worker/sessions.sqlite-shm"), "shm");
}

fn find<'a>(list: &'a Value, kind: &str) -> &'a Value {
    list["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kind"] == kind)
        .unwrap_or_else(|| panic!("kind {kind} missing"))
}

#[tokio::test]
async fn list_reports_every_kind_with_path_size_count_and_state() {
    let fx = Fx::new();
    let (live, gone) = populate(&fx).await;
    let list = fx.json(&["data", "list", "--json"]);
    let names: Vec<&str> = list["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "store",
            "artifacts",
            "config",
            "connections",
            "access",
            "network-grants",
            "network-hosts",
            "stray",
            "tools",
            "host-config",
            "observe-key",
            "lpac-profiles",
            "windows-tree",
            "attachments",
            "review-findings",
            "sandbox-cargo-cache",
            "fetch-work",
            "sandbox-workspace",
            "backups",
            "temp"
        ]
    );
    let store = find(&list, "store");
    assert_eq!(store["state"], "idle");
    assert_eq!(store["items"], 2, "{store}");
    let detail = store["entries"][0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("2 sessions") && detail.contains("owner.lock"),
        "{detail}"
    );
    fake_wal(&fx);
    let detail = fx.kind("store")["entries"][0]["detail"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(detail.contains("sessions.sqlite-wal") && detail.contains("sessions.sqlite-shm"));
    let artifacts = find(&list, "artifacts");
    assert_eq!(artifacts["items"], 3);
    // One referenced and expired, one unreferenced and older than the retention.
    assert_eq!(artifacts["state"], "2 expired");
    // `config.json` and `ui.json`.
    assert_eq!(find(&list, "config")["items"], 2);
    assert_eq!(find(&list, "host-config")["items"], 1);
    assert_eq!(find(&list, "observe-key")["items"], 1);
    let connections = find(&list, "connections");
    assert_eq!(connections["items"], 3);
    assert_eq!(connections["state"], "1 orphaned");
    let orphan = connections["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["state"] == "orphaned")
        .unwrap();
    assert!(
        orphan["detail"]
            .as_str()
            .unwrap()
            .contains(&*gone.workspace.display().to_string())
    );
    assert!(connections["entries"].as_array().unwrap().iter().any(|e| {
        e["state"] == "present"
            && e["detail"]
                .as_str()
                .unwrap()
                .contains(&*live.workspace.display().to_string())
    }));
    let access = find(&list, "access");
    assert_eq!(access["items"], 2);
    assert_eq!(access["state"], "1 orphaned");
    assert_eq!(find(&list, "stray")["items"], 1);
    let tools = find(&list, "tools");
    assert_eq!(tools["items"], 2);
    assert!(tools["bytes"].as_u64().unwrap() > 0);
    assert_eq!(find(&list, "backups")["items"], 1);
    assert_eq!(find(&list, "temp")["items"], 2);
    assert!(list["total_bytes"].as_u64().unwrap() > 0);
    // The text form lists the same kinds and never changes anything.
    let text = String::from_utf8(fx.output(&["data", "list"]).stdout).unwrap();
    assert!(text.contains("host-config") && text.contains("remove: ww data purge"));
    println!("{text}");
}

#[tokio::test]
async fn dry_run_never_deletes_and_each_kind_purges_only_itself() {
    let fx = Fx::new();
    populate(&fx).await;
    fake_wal(&fx);
    let before =
        fx.remaining("state").len() + fx.remaining("appdata").len() + fx.remaining("data").len();
    for (kind, extra) in [
        ("store", None),
        ("artifacts", None),
        ("stray", None),
        ("connections", None),
        ("tools", None),
        ("access", Some("--include-config")),
        ("config", Some("--include-config")),
        ("host-config", Some("--include-config")),
        ("observe-key", Some("--include-config")),
    ] {
        let mut args = vec![
            "data",
            "purge",
            "--kind",
            kind,
            "--all",
            "--dry-run",
            "--json",
        ];
        args.extend(extra);
        let report = fx.json(&args);
        assert_eq!(report["dry_run"], true);
        assert_eq!(report["removed"].as_array().unwrap().len(), 0, "{kind}");
        assert!(!report["entries"].as_array().unwrap().is_empty(), "{kind}");
    }
    let after =
        fx.remaining("state").len() + fx.remaining("appdata").len() + fx.remaining("data").len();
    assert_eq!(before, after);

    let purge = |kind: &str, extra: &[&str]| {
        let mut args = vec!["data", "purge", "--kind", kind, "--all", "--json"];
        args.extend(extra);
        fx.json(&args)
    };
    purge("tools", &[]);
    assert!(!fx.tools().exists() && !fx.p("data/werk-worker").exists());
    purge("stray", &[]);
    assert!(!fx.cfg().join("connection_1.tmp").exists());
    assert!(fx.cfg().join("config.json").exists());
    purge("connections", &[]);
    assert!(!fx.cfg().join("connections").exists());
    assert!(fx.cfg().join("workspace-access").exists());
    purge("artifacts", &[]);
    assert!(!fx.artifacts().exists());
    assert!(fx.db().exists());
    purge("store", &[]);
    assert!(!fx.db().exists());
    // Backups beside the store were never part of any `data purge` kind.
    assert!(fx.p("state/werk-worker/backups/v1/ww").exists());
    purge("observe-key", &["--include-config"]);
    purge("host-config", &["--include-config"]);
    purge("access", &["--include-config"]);
    assert!(!fx.cfg().join("workspace-access").exists());
    assert!(fx.cfg().join("config.json").exists());
    assert!(fx.cfg().join("ui.json").exists());
    purge("config", &["--include-config"]);
    assert!(!fx.cfg().join("ui.json").exists());
    assert!(!fx.cfg().exists(), "{:?}", fx.remaining("appdata"));
}

#[tokio::test]
async fn store_purge_removes_database_wal_shm_and_lock_together() {
    let fx = Fx::new();
    populate(&fx).await;
    fake_wal(&fx);
    let dir = fx.p("state/werk-worker");
    assert!(dir.join("sessions.sqlite-wal").exists());
    assert!(dir.join("sessions.owner.lock").exists());
    let report = fx.json(&["data", "purge", "--kind", "store", "--all", "--json"]);
    assert_eq!(report["removed"].as_array().unwrap().len(), 4);
    for name in [
        "sessions.sqlite",
        "sessions.sqlite-wal",
        "sessions.sqlite-shm",
        "sessions.owner.lock",
    ] {
        assert!(!dir.join(name).exists(), "{name}");
    }
    // Artifacts and backups are separate kinds and stay.
    assert!(fx.artifacts().exists());
    assert!(dir.join("backups").exists());
}

#[tokio::test]
async fn locked_store_is_refused_and_nothing_is_removed() {
    let fx = Fx::new();
    populate(&fx).await;
    let host = SqliteStore::open(fx.db()).await.unwrap();
    let list = fx.json(&["data", "list", "--json"]);
    assert_eq!(find(&list, "store")["state"], "locked");
    for args in [
        vec!["data", "purge", "--kind", "store", "--all"],
        vec!["data", "purge", "--kind", "store", "--all", "--dry-run"],
        vec!["data", "purge", "--kind", "artifacts", "--all"],
        vec![
            "data",
            "purge",
            "--kind",
            "all",
            "--all",
            "--include-config",
        ],
    ] {
        let message = fx.failure(&args);
        assert!(
            message.contains("Session store in use"),
            "{args:?}: {message}"
        );
    }
    assert!(fx.db().exists() && fx.artifacts().join("artifact_live").exists());
    assert!(fx.cfg().join("config.json").exists());
    // Settings do not depend on the store lock.
    fx.json(&["data", "purge", "--kind", "stray", "--all", "--json"]);
    host.close().await.unwrap();
    fx.json(&["data", "purge", "--kind", "store", "--all", "--json"]);
}

#[tokio::test]
async fn settings_need_include_config_and_all_skips_them_without_it() {
    let fx = Fx::new();
    populate(&fx).await;
    for kind in ["config", "access", "host-config", "observe-key"] {
        let message = fx.failure(&["data", "purge", "--kind", kind, "--all"]);
        assert!(message.contains("--include-config"), "{kind}: {message}");
    }
    let report = fx.json(&["data", "purge", "--kind", "all", "--all", "--json"]);
    assert_eq!(report["skipped"].as_array().unwrap().len(), 4);
    assert!(fx.cfg().join("config.json").exists());
    assert!(fx.cfg().join("observe-api-key").exists());
    assert!(!fx.db().exists());
    // Only the kinds `data purge` can remove are accepted.
    for kind in [
        "lpac-profiles",
        "windows-tree",
        "attachments",
        "backups",
        "temp",
    ] {
        let message = fx.failure(&["data", "purge", "--kind", kind, "--all"]);
        assert!(
            message.contains("not removed by `ww data purge`"),
            "{message}"
        );
    }
    assert!(
        fx.output(&["data", "purge", "--kind", "store"])
            .status
            .code()
            != Some(0)
    );
}

/// `ww data` reads the saved files with the reader of the program (design F-9): an access file
/// and a host configuration that others can write are listed as untrusted.
#[cfg(unix)]
#[test]
fn untrusted_access_and_host_files_are_listed_as_untrusted() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    let mode = |path: &Path, mode: u32| {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    };
    let access = fx.cfg().join("workspace-access/v2-abc.json");
    let host = fx.cfg().join("native-sandbox.json");
    fx.write(&access, r#"{"workspace_identity":"w"}"#);
    fx.write(&host, r#"{"process_limits":null}"#);
    for folder in [fx.cfg(), access.parent().unwrap().to_path_buf()] {
        mode(&folder, 0o700);
    }
    for file in [&access, &host] {
        mode(file, 0o600);
    }
    let detail = |kind: &str| {
        fx.kind(kind)["entries"][0]["detail"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert!(
        !detail("access").starts_with("untrusted"),
        "{}",
        detail("access")
    );
    assert!(!detail("host-config").starts_with("untrusted"));
    for file in [&access, &host] {
        mode(file, 0o666);
    }
    for kind in ["access", "host-config"] {
        let text = detail(kind);
        assert!(text.starts_with("untrusted: "), "{kind}: {text}");
        assert!(text.contains("chmod go-w"), "{kind}: {text}");
    }
    // A folder that others can write makes the files untrusted too.
    for file in [&access, &host] {
        mode(file, 0o600);
    }
    mode(&fx.cfg(), 0o775);
    for kind in ["access", "host-config"] {
        let text = detail(kind);
        assert!(text.starts_with("untrusted: "), "{kind}: {text}");
        assert!(text.contains("-type d -exec chmod go-w"), "{kind}: {text}");
    }
    mode(&fx.cfg(), 0o700);
}

/// `ww observe key generate` through the real binary (design D-H4, F-10): exclusive without
/// `--force`, an atomic replace with it, and a refusal with the fix in a folder others can write.
#[cfg(unix)]
#[test]
fn observe_key_generate_is_exclusive_replaces_atomically_and_refuses_an_untrusted_folder() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    let key = fx.cfg().join("observe-api-key");
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let first = fx.output(&["observe", "key", "generate"]);
    assert!(first.status.success(), "{first:?}");
    assert_eq!(mode(&key), 0o600);
    let before = fs::read(&key).unwrap();
    let error = fx.failure(&["observe", "key", "generate"]);
    assert!(error.contains("An exporter key already exists"), "{error}");
    assert_eq!(fs::read(&key).unwrap(), before);
    fs::set_permissions(&key, fs::Permissions::from_mode(0o666)).unwrap();
    let forced = fx.output(&["observe", "key", "generate", "--force"]);
    assert!(forced.status.success(), "{forced:?}");
    assert_eq!(mode(&key), 0o600);
    assert_ne!(fs::read(&key).unwrap(), before);
    // A folder that others can write: refused with the fix, and the key is untouched.
    let kept = fs::read(&key).unwrap();
    fs::set_permissions(fx.cfg(), fs::Permissions::from_mode(0o775)).unwrap();
    let error = fx.failure(&["observe", "key", "generate", "--force"]);
    assert!(error.contains("-type d -exec chmod go-w"), "{error}");
    assert_eq!(fs::read(&key).unwrap(), kept);
    fs::set_permissions(fx.cfg(), fs::Permissions::from_mode(0o700)).unwrap();
}

#[tokio::test]
async fn expired_artifacts_only_and_selection_by_exact_id() {
    let fx = Fx::new();
    populate(&fx).await;
    let preview = fx.json(&[
        "data",
        "purge",
        "--kind",
        "artifacts",
        "--expired",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(preview["entries"].as_array().unwrap().len(), 2);
    assert!(fx.artifacts().join("artifact_stale").exists());
    fx.json(&[
        "data",
        "purge",
        "--kind",
        "artifacts",
        "--expired",
        "--json",
    ]);
    assert!(!fx.artifacts().join("artifact_stale").exists());
    assert!(!fx.artifacts().join("artifact_loose").exists());
    assert!(fx.artifacts().join("artifact_live").exists());
    // Exact ID; unknown IDs, paths and mixed selectors are rejected.
    let live = fx.kind("artifacts");
    let id = live["entries"][0]["id"].as_str().unwrap().to_owned();
    assert!(
        fx.failure(&["data", "purge", "--kind", "artifacts", "0123456789abcdef"])
            .contains("Cleanup")
    );
    assert!(
        !fx.output(&["data", "purge", "--kind", "artifacts", "../x"])
            .status
            .success()
    );
    assert!(
        !fx.output(&["data", "purge", "--kind", "artifacts", &id, "--all"])
            .status
            .success()
    );
    assert!(
        !fx.output(&["data", "purge", "--kind", "store", "--expired"])
            .status
            .success()
    );
    fx.json(&["data", "purge", "--kind", "artifacts", &id, "--json"]);
    assert!(!fx.artifacts().exists());
}

#[tokio::test]
async fn orphaned_connections_and_access_are_found_and_removed() {
    let fx = Fx::new();
    let (live, gone) = populate(&fx).await;
    let connections = fx.kind("connections");
    let states: Vec<(&str, &str)> = connections["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| (e["state"].as_str().unwrap(), e["detail"].as_str().unwrap()))
        .collect();
    assert_eq!(states.iter().filter(|(s, _)| *s == "orphaned").count(), 1);
    assert!(states.iter().any(|(_, d)| d.contains("not determinable")));
    assert!(
        states
            .iter()
            .any(|(s, d)| *s == "present" && d.contains(&*live.workspace.display().to_string()))
    );
    fx.json(&[
        "data",
        "purge",
        "--kind",
        "connections",
        "--orphaned",
        "--json",
    ]);
    let left = fx.kind("connections");
    assert_eq!(left["items"], 2);
    assert!(
        !fx.cfg()
            .join("connections")
            .join(format!("{}.json", fingerprint(&gone.workspace)))
            .exists()
    );
    // Access: needs --include-config even for orphans.
    assert!(
        fx.failure(&["data", "purge", "--kind", "access", "--orphaned"])
            .contains("--include-config")
    );
    fx.json(&[
        "data",
        "purge",
        "--kind",
        "access",
        "--orphaned",
        "--include-config",
        "--json",
    ]);
    let access = fx.kind("access");
    assert_eq!(access["items"], 1);
    assert_eq!(access["entries"][0]["state"], "present");
    let _ = live;
}

#[tokio::test]
async fn approved_network_hosts_are_their_own_listed_kind_and_purged_with_it() {
    let fx = Fx::new();
    let (live, _gone) = populate(&fx).await;
    let file = fx
        .cfg()
        .join("workspace-access")
        .join(format!("net-v2-{}.json", fingerprint(&live.identity)));
    fx.write(
        &file,
        &json!({"workspace_identity": live.identity, "grants": [
            {"tool":"net.proxy","version":"1","resource":"github.com:443","arguments_hash":null,"expires_at_ms":null,"preapproved":true},
            {"tool":"net.proxy","version":"1","resource":"pypi.org:443","arguments_hash":null,"expires_at_ms":null,"preapproved":true}
        ]})
        .to_string(),
    );
    let access = fx.kind("access");
    assert!(
        !access["entries"].to_string().contains("net-v2-"),
        "the grants are not listed as access any more"
    );
    let grants = fx.kind("network-grants");
    let entry = grants["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"].as_str().unwrap_or_default().contains("net-v2-"))
        .expect("the grants file is listed as network-grants");
    // The old per-folder files are no longer read; the entry says so.
    assert!(
        entry["detail"]
            .as_str()
            .unwrap()
            .ends_with("· names 2 hosts, not used"),
        "{entry}"
    );
    assert_eq!(entry["state"], "present");
    // A dry run keeps it; the real purge needs no --include-config and touches nothing else.
    fx.json(&[
        "data",
        "purge",
        "--kind",
        "network-grants",
        "--all",
        "--dry-run",
        "--json",
    ]);
    assert!(file.exists());
    fx.json(&[
        "data",
        "purge",
        "--kind",
        "network-grants",
        "--all",
        "--json",
    ]);
    assert!(!file.exists());
}

fn entry_names(kind: &Value) -> Vec<String> {
    let mut names: Vec<String> = kind["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            Path::new(e["path"].as_str().unwrap())
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// The user host list, its lock file and the temporary files of its writes are the kind
/// `network-hosts` (task 5, M-5): listed, checked with a dry run and deletable, and the list
/// itself only with `--include-config`.
#[test]
fn network_hosts_kind_lists_gates_and_purges_the_list_its_lock_and_temp_files() {
    let fx = Fx::new();
    let list = fx.cfg().join("network-hosts.json");
    let lock = fx.cfg().join("network-hosts.lock");
    let tmp = fx
        .cfg()
        .join("network-hosts.json.0123456789abcdef0123456789abcdef.tmp");
    // Nothing yet.
    assert_eq!(fx.kind("network-hosts")["state"], "absent");
    // Written by the real command, exactly like a user's approval.
    let output = fx
        .command()
        .args(["sandbox", "net", "allow", "--global", "--yes", "github.com"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    fs::write(&tmp, "x").unwrap();

    let kind = fx.kind("network-hosts");
    assert_eq!(
        entry_names(&kind),
        [
            "network-hosts.json",
            "network-hosts.json.0123456789abcdef0123456789abcdef.tmp",
            "network-hosts.lock"
        ]
    );
    // The listing shows the canonical spelling of the folder (a temp folder may sit behind a link).
    let shown = fs::canonicalize(&list).unwrap();
    assert!(
        kind["path"]
            .as_str()
            .unwrap()
            .ends_with(&*shown.file_name().unwrap().to_string_lossy()),
        "{kind}"
    );
    assert_eq!(
        fs::canonicalize(kind["path"].as_str().unwrap()).unwrap(),
        shown
    );
    assert!(
        kind["remove_with"]
            .as_str()
            .unwrap()
            .contains("--kind network-hosts --orphaned"),
        "{kind}"
    );
    let state_of = |name: &str| -> String {
        kind["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["path"].as_str().unwrap().ends_with(name))
            .unwrap()["state"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    assert_eq!(state_of("network-hosts.json"), "present");
    assert_eq!(state_of("network-hosts.lock"), "present");
    assert_eq!(state_of(".tmp"), "stray");
    // The legacy kind and the stray kind do not list them.
    assert_eq!(fx.kind("network-grants")["items"], 0);
    assert_eq!(fx.kind("stray")["items"], 0);
    // The text form names the kind too.
    let text = String::from_utf8(
        fx.output(&["data", "list", "--kind", "network-hosts"])
            .stdout,
    )
    .unwrap();
    assert!(
        text.contains("network-hosts") && text.contains("loaded with 1 host"),
        "{text}"
    );

    // The list needs `--include-config`, with or without a dry run, and nothing is deleted.
    for extra in [&["--dry-run"][..], &[][..]] {
        let mut args = vec!["data", "purge", "--kind", "network-hosts", "--all"];
        args.extend_from_slice(extra);
        let message = fx.failure(&args);
        assert!(
            message.contains("data_include_config") || message.contains("--include-config"),
            "{message}"
        );
        assert!(list.exists() && lock.exists() && tmp.exists());
    }
    // `--kind all --all` keeps the list and its lock, removes the stray file, and says so.
    let report = fx.json(&[
        "data",
        "purge",
        "--kind",
        "all",
        "--all",
        "--dry-run",
        "--json",
    ]);
    assert!(
        report["skipped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap().starts_with("network-hosts:")),
        "{report}"
    );
    assert!(list.exists() && lock.exists() && tmp.exists());
    fx.json(&["data", "purge", "--kind", "all", "--all", "--json"]);
    assert!(list.exists() && lock.exists());
    assert!(!tmp.exists());
    // `--orphaned` finds nothing while a list exists.
    let report = fx.json(&[
        "data",
        "purge",
        "--kind",
        "network-hosts",
        "--orphaned",
        "--json",
    ]);
    assert!(report["entries"].as_array().unwrap().is_empty(), "{report}");
    // A dry run with the confirmation names all it would remove, and removes nothing.
    let report = fx.json(&[
        "data",
        "purge",
        "--kind",
        "network-hosts",
        "--all",
        "--include-config",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(report["entries"].as_array().unwrap().len(), 2, "{report}");
    assert!(
        report["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["action"] == "would remove")
    );
    assert!(report["removed"].as_array().unwrap().is_empty());
    assert!(list.exists() && lock.exists());

    // The last revoke leaves the lock file: orphaned, and removed without `--include-config`.
    let output = fx
        .command()
        .args(["sandbox", "net", "revoke", "--global", "github.com"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(!list.exists() && lock.exists());
    let kind = fx.kind("network-hosts");
    assert_eq!(kind["state"], "orphaned");
    fs::write(&tmp, "x").unwrap();
    let report = fx.json(&[
        "data",
        "purge",
        "--kind",
        "network-hosts",
        "--orphaned",
        "--json",
    ]);
    assert_eq!(report["entries"].as_array().unwrap().len(), 2, "{report}");
    assert!(!lock.exists() && !tmp.exists());
    assert_eq!(fx.kind("network-hosts")["state"], "absent");
    assert_eq!(
        fx.remaining("appdata"),
        Vec::<PathBuf>::new(),
        "the empty folder is tidied"
    );

    // With the confirmation the list itself is deleted, then its lock.
    let output = fx
        .command()
        .args(["sandbox", "net", "allow", "--global", "--yes", "pypi.org"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let report = fx.json(&[
        "data",
        "purge",
        "--kind",
        "network-hosts",
        "--all",
        "--include-config",
        "--json",
    ]);
    assert!(report["errors"].as_array().unwrap().is_empty(), "{report}");
    assert!(!list.exists() && !lock.exists());
    // A list that is in the way of nothing else: the approvals are really gone.
    let text = String::from_utf8(fx.output(&["sandbox", "net", "list"]).stdout).unwrap();
    assert!(text.contains("State: missing"), "{text}");
}

#[cfg(windows)]
#[tokio::test]
async fn junctions_inside_managed_directories_are_never_followed() {
    let fx = Fx::new();
    populate(&fx).await;
    let outside = fx.p("work/precious");
    fx.write(&outside.join("keep.txt"), "user data");
    let link: PathBuf = fx
        .artifacts()
        .join("artifact_junction")
        .components()
        .collect();
    let outside: PathBuf = outside.components().collect();
    let status = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(&link)
        .arg(&outside)
        .output()
        .unwrap();
    assert!(status.status.success(), "{status:?}");
    let report = fx.json(&["data", "purge", "--kind", "artifacts", "--all", "--json"]);
    let entry = report["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"].as_str().unwrap().ends_with("artifact_junction"))
        .unwrap();
    assert!(entry["protected"].as_str().unwrap().contains("Symbolic"));
    assert!(outside.join("keep.txt").exists());
    // Remove the junction itself (not its target) so the fixture cleans up.
    fs::remove_dir(&link).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn symlinks_inside_managed_directories_are_never_followed() {
    let fx = Fx::new();
    populate(&fx).await;
    let outside = fx.p("work/precious");
    fx.write(&outside.join("keep.txt"), "user data");
    std::os::unix::fs::symlink(&outside, fx.artifacts().join("artifact_link")).unwrap();
    let report = fx.json(&["data", "purge", "--kind", "artifacts", "--all", "--json"]);
    assert!(
        report["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["protected"].is_string())
    );
    assert!(outside.join("keep.txt").exists());
}

#[tokio::test]
async fn purging_every_kind_leaves_nothing_but_unmanaged_neighbours() {
    let fx = Fx::new();
    populate(&fx).await;
    fake_wal(&fx);
    let report = fx.json(&[
        "data",
        "purge",
        "--kind",
        "all",
        "--all",
        "--include-config",
        "--json",
    ]);
    assert!(report["errors"].as_array().unwrap().is_empty());
    for dir in ["appdata", "data"] {
        assert_eq!(fx.remaining(dir), Vec::<PathBuf>::new(), "{dir}");
    }
    // Only the backups (own command) remain in the state directory.
    let state: Vec<PathBuf> = fx.remaining("state");
    assert!(
        state
            .iter()
            .all(|p| p.to_string_lossy().contains("backups") || p.ends_with("werk-worker")),
        "{state:?}"
    );
    let list = fx.json(&["data", "list", "--json"]);
    for kind in [
        "store",
        "artifacts",
        "config",
        "connections",
        "access",
        "stray",
        "tools",
        "host-config",
        "observe-key",
    ] {
        assert_eq!(find(&list, kind)["state"], "absent", "{kind}");
    }
    // Backups and temporary files have their own commands.
    fx.json(&["cache", "purge", "--all", "--kind", "backup", "--json"]);
    fx.json(&["tmp", "purge", "--all", "--older-than-hours", "0", "--json"]);
    assert_eq!(fx.remaining("tmp"), Vec::<PathBuf>::new());
    // `ww cache` leaves its (now empty) folders; no file remains.
    assert!(fx.remaining("state").iter().all(|p| p.is_dir()));
}

#[test]
fn tmp_recognises_macos_process_leftovers() {
    let fx = Fx::new();
    fx.write(&fx.p("tmp/werk_process_abc/log"), "x");
    fx.write(&fx.p("tmp/other_abc/log"), "x");
    let list = fx.json(&["tmp", "list", "--json", "--older-than-hours", "0"]);
    let entries = list["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert!(
        entries[0]["path"]
            .as_str()
            .unwrap()
            .contains("werk_process_abc")
    );
    fx.json(&["tmp", "purge", "--all", "--older-than-hours", "0", "--json"]);
    assert!(!fx.p("tmp/werk_process_abc").exists() && fx.p("tmp/other_abc").exists());
}

#[tokio::test]
async fn sessions_prune_deletes_old_sessions_and_their_unshared_artifacts() {
    let fx = Fx::new();
    populate(&fx).await;
    // Missing store: nothing is created.
    let empty = Fx::new();
    let report = empty.json(&["sessions", "prune", "--older-than-days", "5"]);
    assert_eq!(report["sessions"].as_array().unwrap().len(), 0);
    assert!(!empty.db().exists());

    let dry = fx.json(&["sessions", "prune", "--older-than-days", "5", "--dry-run"]);
    assert_eq!(dry["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(dry["artifacts"], json!(["artifact_stale"]));
    assert!(fx.artifacts().join("artifact_stale").exists());
    let real = fx.json(&["sessions", "prune", "--older-than-days", "5"]);
    assert_eq!(real["artifacts_removed"], 1);
    assert!(!fx.artifacts().join("artifact_stale").exists());
    // The young session and everything unrelated stay.
    assert!(fx.artifacts().join("artifact_live").exists());
    assert!(fx.artifacts().join("artifact_loose").exists());
    let remaining = fx.json(&["data", "list", "--json", "--kind", "store"]);
    assert_eq!(remaining["kinds"][0]["items"], 1);
}

#[tokio::test]
async fn uninstall_plans_removes_data_and_only_werkworker_binaries() {
    let fx = Fx::new();
    populate(&fx).await;
    let marker = "werkWorker general-purpose local agent engine";
    let names: &[&str] = if cfg!(windows) {
        &[
            "ww.exe",
            "werk-worker.exe",
            "ww-windows-provision.exe",
            "other.exe",
        ]
    } else {
        &["ww", "werk-worker", "other"]
    };
    for name in names {
        let text = if name.starts_with("ww-windows") || *name == "other.exe" || *name == "other" {
            "helper".to_owned()
        } else {
            format!("MZ {marker}")
        };
        fx.write(&fx.p("install").join(name), &text);
    }
    let preview = String::from_utf8(fx.output(&["uninstall", "--dry-run"]).stdout).unwrap();
    assert!(
        preview.contains("Would remove") && preview.contains("Dry run"),
        "{preview}"
    );
    assert!(fx.p("install").join(names[0]).exists() && fx.db().exists());
    // Non-interactive without --yes: refused.
    assert!(fx.failure(&["uninstall"]).contains("--yes"));
    assert!(fx.db().exists());
    let done = String::from_utf8(fx.output(&["uninstall", "--yes"]).stdout).unwrap();
    assert!(done.contains("Done"), "{done}");
    assert!(!fx.db().exists() && !fx.cfg().exists() && !fx.tools().exists());
    for name in names.iter().filter(|n| !n.starts_with("other")) {
        assert!(!fx.p("install").join(name).exists(), "{name}");
    }
    // A program that is not a werkWorker binary stays, and so does its directory.
    assert!(fx.p("install").join(names[names.len() - 1]).exists());
    assert!(fx.p("state/werk-worker/backups/v1/ww").exists());
}

#[tokio::test]
async fn uninstall_keeps_data_on_request_and_refuses_with_provisioning_or_active_host() {
    let fx = Fx::new();
    populate(&fx).await;
    let name = if cfg!(windows) { "ww.exe" } else { "ww" };
    fx.write(
        &fx.p("install").join(name),
        "werkWorker general-purpose local agent engine",
    );
    fx.json(&["data", "list", "--json"]);
    let out = fx.output(&["uninstall", "--yes", "--keep-data"]);
    assert!(out.status.success());
    assert!(!fx.p("install").join(name).exists());
    assert!(fx.db().exists() && fx.cfg().join("config.json").exists());

    // A provisioning that still exists blocks everything.
    let manifest = fx.p("prov/windows-sandbox/provision.json");
    fx.write(
        &manifest,
        &json!({"workspace": fx.p("work/live")}).to_string(),
    );
    fx.write(
        &fx.cfg().join("native-sandbox.json"),
        &json!({"windows_process_tree": {"provisioning": manifest}}).to_string(),
    );
    fx.write(
        &fx.p("install").join(name),
        "werkWorker general-purpose local agent engine",
    );
    let message = fx.failure(&["uninstall", "--yes"]);
    assert!(message.contains("ww sandbox remove"), "{message}");
    assert!(fx.p("install").join(name).exists() && fx.db().exists());
    // The listing shows the provisioning with its sizes; purge refuses to touch it.
    let tree = fx.kind("windows-tree");
    assert_eq!(tree["state"], "provisioned");
    assert!(
        tree["entries"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("ww sandbox remove")
    );
    assert!(
        fx.failure(&["data", "purge", "--kind", "windows-tree", "--all"])
            .contains("ww sandbox remove")
    );
    let skipped = fx.json(&[
        "data",
        "purge",
        "--kind",
        "host-config",
        "--all",
        "--include-config",
        "--json",
    ]);
    assert!(
        skipped["entries"][0]["action"]
            .as_str()
            .unwrap()
            .contains("ww sandbox remove")
    );
    assert_eq!(skipped["removed"].as_array().unwrap().len(), 0);
    assert!(fx.cfg().join("native-sandbox.json").exists());
    // Selected by exact ID it is an error.
    let id = fx.kind("host-config")["entries"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        fx.failure(&[
            "data",
            "purge",
            "--kind",
            "host-config",
            &id,
            "--include-config"
        ])
        .contains("could not be removed")
    );
    fs::remove_file(&manifest).unwrap();

    // An active host protects the store from an uninstall.
    let host = SqliteStore::open(fx.db()).await.unwrap();
    assert!(
        fx.failure(&["uninstall", "--yes"])
            .contains("Session store in use")
    );
    assert!(fx.p("install").join(name).exists());
    host.close().await.unwrap();
}

#[cfg(windows)]
#[tokio::test]
async fn lpac_profiles_are_listed_with_their_workspace_and_never_purged() {
    let fx = Fx::new();
    let (live, _) = populate(&fx).await;
    let hash = &fingerprint(&live.identity)[..32];
    for mode in ["ro", "rw"] {
        fx.write(
            &fx.p(&format!(
                "state/Packages/werkworker.v1.{hash}.{mode}/AC/Temp/x"
            )),
            "temp",
        );
    }
    let stale = "0".repeat(32);
    fx.write(
        &fx.p(&format!("state/Packages/werkWorker.v1.{stale}.ro/x")),
        "t",
    );
    fx.write(&fx.p("state/Packages/Microsoft.Other/x"), "t");
    let list = fx.json(&["sandbox", "list", "--json"]);
    let profiles = list
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kind"] == "lpac-profiles")
        .unwrap();
    assert_eq!(profiles["items"], 2);
    let details: Vec<&str> = profiles["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["detail"].as_str().unwrap())
        .collect();
    assert!(
        details
            .iter()
            .any(|d| d.contains(&*live.workspace.display().to_string()))
    );
    assert!(details.iter().any(|d| d.contains("not determinable")));
    assert!(fx.p("state/Packages/Microsoft.Other/x").exists());
    let text = String::from_utf8(fx.output(&["sandbox", "list"]).stdout).unwrap();
    assert!(text.contains("remove-workspace-profiles"), "{text}");
}

/// Attached project folders are listed as their own kind; "removing" one means detaching it and
/// `ww data purge` never touches the folder.
#[cfg(windows)]
#[tokio::test]
async fn attached_folders_are_a_listed_kind_that_only_detach_can_remove() {
    use werk_worker::runtime::windows_provision::{Attachment, AttachmentState, ProvisionManifest};
    let fx = Fx::new();
    let project = fx.p("work/proj");
    fx.write(&project.join("src/main.rs"), "fn main() {}");
    let manifest = fx.p("prov/runtime-1/provisioning.json");
    let record = ProvisionManifest {
        schema_version: 6,
        host_sid: "S-1-5-21-1-2-3-1001".into(),
        username: "wwbox_0123456789ab".into(),
        user_sid: "S-1-5-21-1-2-3-1002".into(),
        appcontainer_sid: "S-1-15-2-1".into(),
        writer_sid: "S-1-5-21-1-2-3-1003".into(),
        workspace: fx.p("work/live"),
        private_temp: fx.p("prov/temp"),
        runner: PathBuf::new(),
        runner_sha256: String::new(),
        toolchain_roots: vec![],
        installed_toolchain_hashes: Default::default(),
        toolchain_environment: Default::default(),
        network_sublayer_key: String::new(),
        network_sublayer_weight: 1,
        network_filter_keys: vec![],
        session_id: 1,
        credential_file: "credential.dpapi".into(),
        attachments: vec![Attachment {
            id: "aaaaaaaaaaaa".into(),
            path: project.clone(),
            volume_serial: 1,
            file_id: "00".repeat(16),
            deny_paths: vec![".git".into()],
            state: AttachmentState::Attached,
        }],
        network_proxy: None,
    };
    fx.write(&manifest, &serde_json::to_string(&record).unwrap());
    fx.write(
        &fx.cfg().join("native-sandbox.json"),
        &json!({"windows_process_tree": {"provisioning": manifest}}).to_string(),
    );
    let kind = fx.kind("attachments");
    assert_eq!(kind["kind"], "attachments");
    assert_eq!(kind["items"], 1, "{kind}");
    let entry = &kind["entries"][0];
    // No journal exists for this invented entry, so verification reports drift, not "attached".
    assert_eq!(entry["state"], "drift", "{entry}");
    let detail = entry["detail"].as_str().unwrap();
    assert!(
        detail.contains("ww sandbox detach") && detail.contains("never deleted"),
        "{detail}"
    );
    assert!(
        kind["remove_with"]
            .as_str()
            .unwrap()
            .contains("ww sandbox detach")
    );
    let message = fx.failure(&["data", "purge", "--kind", "attachments", "--all"]);
    assert!(message.contains("ww sandbox detach"), "{message}");
    assert!(
        project.join("src/main.rs").exists(),
        "the folder is never deleted"
    );
    // `ww sandbox list` shows the same kind.
    let list = fx.json(&["sandbox", "list", "--json"]);
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .any(|k| k["kind"] == "attachments" && k["items"] == 1),
        "{list}"
    );
}

#[tokio::test]
async fn werk_tmp_leftovers_in_known_workspaces_are_listed_dry_run_checked_and_purged() {
    let fx = Fx::new();
    let (live, _) = populate(&fx).await;
    let uuid = "123e4567-e89b-42d3-a456-426614174000";
    let sub = live.workspace.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let old_leftover = sub.join(format!(".werk-{uuid}.tmp"));
    let recent = live
        .workspace
        .join(".werk-223e4567-e89b-42d3-a456-426614174000.tmp");
    let decoys = [
        live.workspace.join(".werk-notauuid.tmp"),
        live.workspace.join(format!(".werk-{uuid}.txt")),
        live.workspace.join(format!("werk-{uuid}.tmp")),
    ];
    fx.write(&old_leftover, "half");
    old(&old_leftover);
    fx.write(&recent, "half");
    for decoy in &decoys {
        fx.write(decoy, "mine");
        old(decoy);
    }
    let stray = fx.kind("stray");
    let entries = stray["entries"].as_array().unwrap();
    let find_entry = |path: &Path| {
        entries
            .iter()
            .find(|e| Path::new(e["path"].as_str().unwrap()).ends_with(path.file_name().unwrap()))
    };
    let listed = find_entry(&old_leftover).expect("old leftover listed");
    assert!(listed["protected"].is_null(), "{listed}");
    assert!(
        listed["detail"].as_str().unwrap().contains("download"),
        "{listed}"
    );
    // A leftover younger than the grace period may still be a running write.
    assert!(find_entry(&recent).unwrap()["protected"].is_string());
    for decoy in &decoys {
        assert!(find_entry(decoy).is_none(), "{decoy:?} is not ours");
    }
    // Dry run first.
    let dry = fx.json(&[
        "data",
        "purge",
        "--kind",
        "stray",
        "--all",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(dry["removed"].as_array().unwrap().len(), 0);
    assert!(old_leftover.exists());
    fx.json(&["data", "purge", "--kind", "stray", "--all", "--json"]);
    assert!(!old_leftover.exists());
    assert!(recent.exists(), "a recent leftover stays");
    assert!(decoys.iter().all(|d| d.exists()), "user files stay");
}

#[tokio::test]
async fn the_workspace_walk_for_werk_tmp_leftovers_runs_only_for_the_stray_kind() {
    let uuid = "123e4567-e89b-42d3-a456-426614174000";
    let leftover_of = |live: &Stored| {
        let path = live.workspace.join(format!(".werk-{uuid}.tmp"));
        fs::write(&path, "half").unwrap();
        old(&path);
        path
    };
    let listed = |value: &Value, path: &Path| {
        value["kinds"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|k| k["entries"].as_array().unwrap().iter())
            .any(|e| Path::new(e["path"].as_str().unwrap()).ends_with(path.file_name().unwrap()))
    };

    let fx = Fx::new();
    let (live, _) = populate(&fx).await;
    let leftover = leftover_of(&live);
    // The overview never walks the project folders of stored sessions.
    let all = fx.json(&["data", "list", "--json"]);
    assert!(!listed(&all, &leftover), "{all}");
    // Asked for explicitly, the leftover is listed and removed.
    let stray = fx.json(&["data", "list", "--json", "--kind", "stray"]);
    assert!(listed(&stray, &leftover), "{stray}");
    fx.json(&["data", "purge", "--kind", "stray", "--all", "--json"]);
    assert!(!leftover.exists());

    // `purge --kind all` (what `ww uninstall` runs) leaves project folders alone.
    let fx = Fx::new();
    let (live, _) = populate(&fx).await;
    let leftover = leftover_of(&live);
    // Dry runs come first: the real purge deletes the store, and with it the session
    // facts the walk would start from, so only a dry run can prove the walk stays off.
    let name = leftover.file_name().unwrap().to_str().unwrap().to_owned();
    let dry = fx.json(&[
        "data",
        "purge",
        "--kind",
        "all",
        "--all",
        "--dry-run",
        "--json",
    ]);
    assert!(
        !dry["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["path"].as_str().unwrap().ends_with(&name)),
        "{dry}"
    );
    assert!(!dry["entries"].as_array().unwrap().is_empty(), "{dry}");
    let preview = String::from_utf8(fx.output(&["uninstall", "--dry-run"]).stdout).unwrap();
    assert!(!preview.contains(&name), "{preview}");
    assert!(preview.contains("Would remove"), "{preview}");
    fx.json(&["data", "purge", "--kind", "all", "--all", "--json"]);
    assert!(
        leftover.exists(),
        "purge of all kinds must not enter projects"
    );
}

#[tokio::test]
async fn the_overview_notes_the_workspace_search_only_when_stray_files_are_reported() {
    // A clean system: no stray report, so no note.
    let fx = Fx::new();
    let clean = fx.json(&["data", "list", "--json"]);
    let stray = clean["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kind"] == "stray")
        .unwrap();
    assert!(stray["note"].is_null(), "{stray}");

    // A settings leftover is reported: the overview says the workspaces were not searched.
    let fx = Fx::new();
    populate(&fx).await;
    let overview = fx.json(&["data", "list", "--json"]);
    let stray = overview["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kind"] == "stray")
        .unwrap();
    assert!(
        stray["note"]
            .as_str()
            .unwrap()
            .contains("Only the settings folder was checked"),
        "{stray}"
    );
    // Asked for by name, the workspaces are searched and the note does not apply.
    assert!(fx.kind("stray")["note"].is_null());

    // An unreadable store is reported on the stray report that depends on it.
    fs::write(fx.db(), "not a database").unwrap();
    let note = fx.kind("stray")["note"].as_str().unwrap().to_owned();
    assert!(note.contains("Sessions could not be read"), "{note}");
}

/// The review store of the fixture (macOS and Linux): one workspace with a finding, one with an
/// interrupted run (an orphan run file) and, with `live`, one with a run that is still open.
#[cfg(unix)]
struct ReviewFixture {
    store: PathBuf,
    finding: PathBuf,
    orphan: PathBuf,
    live: PathBuf,
    guard: Option<werk_worker::runtime::review_guard::RunGuard>,
}

#[cfg(unix)]
impl ReviewFixture {
    fn new(fx: &Fx, live: bool) -> Self {
        use std::os::fd::AsFd;
        use werk_worker::runtime::review_guard::{Settings, begin_blocking};
        let store = fx.p("state/werk-worker/sandbox-review");
        let mut settings = Settings::at(&store);
        settings.hard_dirs = Some(Vec::new());
        let base = fs::canonicalize(fx.p("work")).unwrap();
        let dir = |name: &str| {
            let path = base.join(name);
            fs::create_dir_all(&path).unwrap();
            path
        };
        let run = |path: &Path| {
            let handle = fs::File::open(path).unwrap();
            begin_blocking(&settings, handle.as_fd(), path, true, false)
                .unwrap()
                .1
        };
        let finding = dir("ws-finding");
        let guard = run(&finding);
        fs::create_dir(finding.join(".vscode")).unwrap();
        guard.finish_blocking();
        let orphan = dir("ws-orphan");
        drop(run(&orphan));
        let live_dir = dir("ws-live");
        let guard = live.then(|| run(&live_dir));
        Self {
            store,
            finding,
            orphan,
            live: live_dir,
            guard,
        }
    }
}

#[cfg(unix)]
#[test]
fn review_findings_lists_the_store_on_macos_and_linux() {
    let fx = Fx::new();
    assert_eq!(fx.kind("review-findings")["state"], "absent");
    let review = ReviewFixture::new(&fx, true);
    let report = fx.kind("review-findings");
    assert_eq!(report["path"], review.store.to_str().unwrap(), "{report}");
    let entries = report["entries"].as_array().unwrap();
    let by_state =
        |state: &str| -> Vec<&Value> { entries.iter().filter(|e| e["state"] == state).collect() };
    let finding = by_state("unreviewed");
    assert_eq!(finding.len(), 1, "{report}");
    assert_eq!(
        finding[0]["path"],
        review.finding.join(".vscode").to_str().unwrap()
    );
    let detail = finding[0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("blocks further runs") && detail.contains("0 owned"),
        "{detail}"
    );
    assert!(finding[0]["protected"].is_string());
    let orphan = by_state("orphan run");
    assert_eq!(orphan.len(), 1, "{report}");
    assert!(
        orphan[0]["detail"]
            .as_str()
            .unwrap()
            .contains(review.orphan.to_str().unwrap())
    );
    let live = by_state("live run");
    assert_eq!(live.len(), 1, "{report}");
    assert!(
        live[0]["detail"]
            .as_str()
            .unwrap()
            .contains(review.live.to_str().unwrap())
    );
    assert_eq!(entries.len(), 3, "{report}");
    drop(review.guard);
}

/// Stores in the review store of the fixture: a workspace that holds owned entries and no
/// finding (a secret file the sandbox made inside a dependency tree), a workspace whose record
/// file is damaged afterwards, and a workspace with an interrupted run (a pending check).
#[cfg(unix)]
struct StoredOnlyFixture {
    store: PathBuf,
    kept: PathBuf,
    damaged: PathBuf,
    pending: PathBuf,
}

#[cfg(unix)]
impl StoredOnlyFixture {
    fn new(fx: &Fx) -> Self {
        use std::os::fd::AsFd;
        use werk_worker::runtime::review_guard::{Settings, begin_blocking};
        let store = fx.p("state/werk-worker/sandbox-review");
        let mut settings = Settings::at(&store);
        settings.hard_dirs = Some(Vec::new());
        let base = fs::canonicalize(fx.p("work")).unwrap();
        let dir = |name: &str| {
            let path = base.join(name);
            fs::create_dir_all(&path).unwrap();
            path
        };
        let run = |path: &Path| {
            let handle = fs::File::open(path).unwrap();
            begin_blocking(&settings, handle.as_fd(), path, true, false)
                .unwrap()
                .1
        };
        let kept = dir("ws-kept");
        let guard = run(&kept);
        fs::create_dir_all(kept.join("node_modules/p")).unwrap();
        fs::write(kept.join("node_modules/p/.env"), "x").unwrap();
        guard.finish_blocking();
        let damaged = dir("ws-damaged");
        let guard = run(&damaged);
        fs::create_dir(damaged.join(".vscode")).unwrap();
        guard.finish_blocking();
        let pending = dir("ws-pending");
        drop(run(&pending));
        Self {
            store,
            kept,
            damaged,
            pending,
        }
    }

    /// The record files (not run files, not the lock) of the store.
    fn record_files(&self) -> Vec<PathBuf> {
        let mut files: Vec<PathBuf> = fs::read_dir(&self.store)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                name.ends_with(".json") && !name.contains(".run-")
            })
            .collect();
        files.sort();
        files
    }
}

/// The last 12 hex characters after `id ` of a detail text.
#[cfg(unix)]
fn id_in(detail: &str) -> String {
    let at = detail.rfind("id ").unwrap_or_else(|| panic!("{detail}")) + 3;
    detail[at..]
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect()
}

#[cfg(unix)]
#[test]
fn review_findings_lists_kept_records_unreadable_records_and_pending_checks() {
    let fx = Fx::new();
    let stored = StoredOnlyFixture::new(&fx);
    // Damage the record of the workspace with the finding.
    let records = stored.record_files();
    assert_eq!(records.len(), 2, "{records:?}");
    let damaged_record = records
        .iter()
        .find(|p| fs::read_to_string(p).unwrap().contains(".vscode"))
        .unwrap()
        .clone();
    fs::write(&damaged_record, "damaged").unwrap();
    let kept_record = records.iter().find(|p| **p != damaged_record).unwrap();
    let report = fx.kind("review-findings");
    let entries = report["entries"].as_array().unwrap();
    let by_state =
        |state: &str| -> Vec<&Value> { entries.iter().filter(|e| e["state"] == state).collect() };
    // A record with owned entries and no finding is stored data: listed as kept, with the count.
    let kept = by_state("kept");
    assert_eq!(kept.len(), 1, "{report}");
    assert_eq!(kept[0]["path"], kept_record.to_str().unwrap(), "{report}");
    let detail = kept[0]["detail"].as_str().unwrap();
    assert!(
        detail.contains(stored.kept.to_str().unwrap()) && detail.contains("1 owned record"),
        "{detail}"
    );
    assert!(kept[0]["protected"].is_string());
    // An unreadable record is its own item (the record file) with the id that accepts it.
    let unreadable = by_state("unreadable record");
    assert_eq!(unreadable.len(), 1, "{report}");
    assert_eq!(
        unreadable[0]["path"],
        damaged_record.to_str().unwrap(),
        "{report}"
    );
    let detail = unreadable[0]["detail"].as_str().unwrap();
    assert!(detail.contains("--accept-id"), "{detail}");
    assert_eq!(id_in(detail).len(), 12, "{detail}");
    // A pending check has its id and state.
    let pending = by_state("orphan run");
    assert_eq!(pending.len(), 1, "{report}");
    let detail = pending[0]["detail"].as_str().unwrap();
    assert!(
        detail.contains(stored.pending.to_str().unwrap()),
        "{detail}"
    );
    let run_name = Path::new(pending[0]["path"].as_str().unwrap())
        .file_name()
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        id_in(detail),
        werk_worker::runtime::review_ops::pending_id(&run_name),
        "{detail}"
    );
    assert!(
        by_state("unreviewed").is_empty(),
        "an unreadable record is not listed as a finding: {report}"
    );
    assert_eq!(entries.len(), 3, "{report}");
    let _ = &stored.damaged;
}

#[cfg(unix)]
#[test]
fn review_findings_lists_interrupted_writes_unknown_names_and_earlier_folders() {
    let fx = Fx::new();
    let stored = StoredOnlyFixture::new(&fx);
    // An interrupted write and a name that is not the store's.
    let record = stored.record_files()[0].clone();
    let key = record
        .file_name()
        .unwrap()
        .to_string_lossy()
        .replace(".json", "");
    fs::write(stored.store.join(format!("{key}.tmp-abc123")), "x").unwrap();
    fs::write(stored.store.join("notes.txt"), "x").unwrap();
    // Two folders that are not at their paths any more: one with a finding, one with a pending
    // check.
    fs::rename(&stored.damaged, stored.damaged.with_extension("old")).unwrap();
    fs::rename(&stored.pending, stored.pending.with_extension("old")).unwrap();
    let report = fx.kind("review-findings");
    let entries = report["entries"].as_array().unwrap();
    let by_state =
        |state: &str| -> Vec<&Value> { entries.iter().filter(|e| e["state"] == state).collect() };
    let temp = by_state("interrupted write");
    assert_eq!(temp.len(), 1, "{report}");
    assert!(
        temp[0]["detail"]
            .as_str()
            .unwrap()
            .contains("interrupted write; removed by the next launch"),
        "{report}"
    );
    assert_eq!(by_state("unknown file").len(), 1, "{report}");
    let earlier = by_state("earlier folder");
    assert_eq!(earlier.len(), 1, "{report}");
    let hint = earlier[0]["protected"].as_str().unwrap();
    assert!(hint.contains("--accept-id"), "{hint}");
    assert!(!hint.contains("--accept <path>"), "{hint}");
    let pending = by_state("orphan run");
    assert_eq!(pending.len(), 1, "{report}");
    assert!(
        pending[0]["detail"]
            .as_str()
            .unwrap()
            .contains("earlier folder at"),
        "{report}"
    );
}

#[cfg(unix)]
#[test]
fn a_finding_is_listed_with_the_id_that_ww_sandbox_review_accepts() {
    let fx = Fx::new();
    let review = ReviewFixture::new(&fx, false);
    let report = fx.kind("review-findings");
    let entries = report["entries"].as_array().unwrap();
    let finding = entries.iter().find(|e| e["state"] == "unreviewed").unwrap();
    let id = id_in(finding["detail"].as_str().unwrap());
    assert_eq!(id.len(), 12, "{finding}");
    // The two ways to accept exclude each other.
    let both = fx.output(&["sandbox", "review", "--accept", "/x", "--accept-id", &id]);
    assert!(!both.status.success());
    let output = fx.output(&["sandbox", "review", "--accept-id", &id]);
    let text = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("Reviewed 1 finding"), "{text}");
    assert!(
        fx.kind("review-findings")["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["state"] != "unreviewed")
    );
    let _ = &review.store;
}

#[cfg(unix)]
#[test]
fn review_accept_takes_the_path_as_listed_or_relative_to_the_current_folder() {
    let fx = Fx::new();
    let review = ReviewFixture::new(&fx, false);
    // The command runs in `work`, where the fixture workspaces are.
    let output = fx.output(&["sandbox", "review", "--accept", "ws-finding/.vscode"]);
    let text = String::from_utf8_lossy(&output.stdout).into_owned()
        + &String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{text}");
    assert!(text.contains("Reviewed 1 finding"), "{text}");
    let again = fx.output(&["sandbox", "review", "--accept", "ws-finding/.vscode"]);
    assert!(!again.status.success());
    assert!(
        String::from_utf8_lossy(&again.stderr).contains("review_not_found"),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    let _ = &review.store;
}

#[cfg(unix)]
#[test]
fn purge_never_clears_the_review_store() {
    let fx = Fx::new();
    let review = ReviewFixture::new(&fx, false);
    let before = fs::read_dir(&review.store).unwrap().count();
    let output = fx.output(&["data", "purge", "--kind", "review-findings", "--all"]);
    let text = String::from_utf8_lossy(&output.stderr).into_owned()
        + &String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("ww sandbox review"), "{text}");
    let report = fx.json(&[
        "data",
        "purge",
        "--kind",
        "all",
        "--all",
        "--include-config",
        "--json",
    ]);
    assert!(report["errors"].as_array().unwrap().is_empty(), "{report}");
    assert_eq!(fs::read_dir(&review.store).unwrap().count(), before);
    assert_eq!(fx.kind("review-findings")["items"], 2);
}

#[cfg(unix)]
#[test]
fn uninstall_dry_run_lists_findings_and_the_real_run_removes_the_store() {
    let fx = Fx::new();
    let review = ReviewFixture::new(&fx, false);
    let preview = String::from_utf8(fx.output(&["uninstall", "--dry-run"]).stdout).unwrap();
    let finding = review.finding.join(".vscode");
    assert!(
        preview.contains(&format!("Open finding {}", finding.display())),
        "{preview}"
    );
    assert!(
        preview.contains(&format!(
            "Would remove {} (review store)",
            review.store.display()
        )),
        "{preview}"
    );
    assert!(review.store.exists(), "a dry run changes nothing");
    let output = fx.output(&["uninstall", "--yes"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!review.store.exists());
    // `ww sandbox remove` is not part of it; a second uninstall finds no store.
    let again = String::from_utf8(fx.output(&["uninstall", "--dry-run"]).stdout).unwrap();
    assert!(!again.contains("review store"), "{again}");
}

#[cfg(unix)]
#[test]
fn uninstall_keeps_the_store_while_a_run_is_live() {
    let fx = Fx::new();
    let review = ReviewFixture::new(&fx, true);
    let error = fx.failure(&["uninstall", "--yes"]);
    assert!(
        error.contains("uninstall_failed") && error.contains(review.live.to_str().unwrap()),
        "{error}"
    );
    assert!(review.store.exists());
    assert_eq!(fx.kind("review-findings")["items"], 3, "findings kept");
    drop(review.guard);
}

#[cfg(unix)]
#[test]
fn uninstall_removes_a_store_that_holds_kept_records_and_pending_checks() {
    let fx = Fx::new();
    let stored = StoredOnlyFixture::new(&fx);
    let records = stored.record_files();
    assert_eq!(records.len(), 2, "{records:?}");
    // Damage one record: an unreadable record does not keep the store either.
    fs::write(&records[0], "damaged").unwrap();
    let preview = String::from_utf8(fx.output(&["uninstall", "--dry-run"]).stdout).unwrap();
    assert!(
        preview.contains(&format!(
            "Would remove {} (review store)",
            stored.store.display()
        )),
        "{preview}"
    );
    assert!(stored.store.exists(), "a dry run changes nothing");
    let output = fx.output(&["uninstall", "--yes"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!stored.store.exists());
}

#[cfg(unix)]
#[test]
fn keep_data_keeps_the_review_store() {
    let fx = Fx::new();
    let review = ReviewFixture::new(&fx, false);
    let output = fx.output(&["uninstall", "--yes", "--keep-data"]);
    assert!(output.status.success());
    assert!(review.store.exists());
}

#[cfg(unix)]
#[test]
fn review_findings_lists_a_store_without_a_lock_file_and_uninstall_removes_it() {
    let fx = Fx::new();
    let review = ReviewFixture::new(&fx, false);
    fs::remove_file(review.store.join(".lock")).unwrap();
    let report = fx.kind("review-findings");
    let entries = report["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{report}");
    assert_eq!(entries[0]["state"], "damaged review store (no lock file)");
    let detail = entries[0]["detail"].as_str().unwrap();
    assert!(
        detail.contains(".json") && detail.contains("ww sandbox review"),
        "{detail}"
    );
    let preview = String::from_utf8(fx.output(&["uninstall", "--dry-run"]).stdout).unwrap();
    assert!(
        preview.contains("Damaged review store (no lock file): "),
        "{preview}"
    );
    assert!(review.store.exists());
    let output = fx.output(&["uninstall", "--yes"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!review.store.exists());
}

#[cfg(unix)]
#[test]
fn review_findings_labels_an_earlier_folder_and_lists_leftover_folders() {
    let fx = Fx::new();
    let review = ReviewFixture::new(&fx, false);
    // The folder with the finding is moved away and a new one takes its place.
    let moved = review.finding.with_file_name("ws-finding-old");
    fs::rename(&review.finding, &moved).unwrap();
    fs::create_dir(&review.finding).unwrap();
    let leftover = review.store.with_file_name(".sandbox-review.removing-abc");
    fs::create_dir(&leftover).unwrap();
    let report = fx.kind("review-findings");
    let entries = report["entries"].as_array().unwrap();
    let earlier = entries
        .iter()
        .find(|e| e["state"] == "earlier folder")
        .expect("earlier");
    let path = earlier["path"].as_str().unwrap();
    assert!(
        path.ends_with(".vscode") && !path.starts_with('/'),
        "{path}"
    );
    assert!(
        earlier["detail"]
            .as_str()
            .unwrap()
            .contains("not at that path with its identity"),
        "{earlier}"
    );
    assert!(entries.iter().any(|e| e["state"] == "leftover"), "{report}");
    let preview = String::from_utf8(fx.output(&["uninstall", "--dry-run"]).stdout).unwrap();
    assert!(
        preview.contains("Open finding in the earlier folder "),
        "{preview}"
    );
    assert!(preview.contains("Would remove "), "{preview}");
    let output = fx.output(&["uninstall", "--yes"]);
    assert!(output.status.success());
    assert!(!leftover.exists() && !review.store.exists());
}

// ---- relative variables are ignored and named (design D-H3) ----
// Variables are set on the spawned `ww` only, never in this process.

/// `ww data list` names a relative variable it ignored: one note in the text output and one
/// entry in `ignored_variables` of the JSON output, with the folder used instead.
#[cfg(unix)]
#[test]
fn data_list_names_a_relative_variable_it_ignored_and_the_folder_it_uses() {
    let fx = Fx::new();
    let list = |extra: &[(&str, &str)], args: &[&str]| {
        let mut command = fx.command();
        for (name, value) in extra {
            command.env(name, value);
        }
        let output = command.args(args).output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let using = fx.p("home").join(".config");
    let relative = [("XDG_CONFIG_HOME", "relative/config")];
    let text = list(&relative, &["data", "list"]);
    let note = format!(
        "XDG_CONFIG_HOME is relative and ignored; using {}",
        using.display()
    );
    assert_eq!(text.matches(&note).count(), 1, "{text}");
    let json: Value = serde_json::from_str(&list(&relative, &["data", "list", "--json"])).unwrap();
    assert_eq!(
        json["ignored_variables"],
        json!([{
            "variable": "XDG_CONFIG_HOME",
            "value": "relative/config",
            "using": using,
        }])
    );
    // The listing shows the default folder, not one below the current folder.
    assert!(!fx.p("work/relative").exists());
    // A relative HOME with no usable XDG value leaves no folder: `using` is null.
    let json: Value = serde_json::from_str(&list(
        &[("HOME", "relative-home"), ("XDG_CONFIG_HOME", "")],
        &["data", "list", "--json"],
    ))
    .unwrap();
    assert_eq!(
        json["ignored_variables"],
        json!([{"variable": "HOME", "value": "relative-home", "using": null}])
    );
    // An empty value is unset, and absolute values are used: nothing to report.
    for extra in [&[("XDG_CONFIG_HOME", "")][..], &[][..]] {
        let json: Value = serde_json::from_str(&list(extra, &["data", "list", "--json"])).unwrap();
        assert_eq!(json["ignored_variables"], json!([]), "{extra:?}");
        assert!(!list(extra, &["data", "list"]).contains("ignored"));
    }
}

/// The same on Windows, where `APPDATA` is the configuration root and has no fallback.
#[cfg(windows)]
#[test]
fn data_list_names_a_relative_appdata_it_ignored() {
    let fx = Fx::new();
    let output = fx
        .command()
        .env("APPDATA", "relative\\appdata")
        .args(["data", "list", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let json: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        json["ignored_variables"],
        json!([{"variable": "APPDATA", "value": "relative\\appdata", "using": null}])
    );
}

/// `ww data purge` refuses while a variable it depends on is ignored: `cleanup_path`, the
/// variable is named, and nothing is removed (also not in the default folder).
#[cfg(unix)]
#[test]
fn data_purge_refuses_a_relative_variable_and_removes_nothing() {
    let fx = Fx::new();
    fx.write(&fx.p("state/werk-worker/backups/v1/ww"), "backup");
    fx.write(&fx.cfg().join("config.json"), "{}");
    fx.write(&fx.p("home/.local/share/werk-worker/tools/x"), "tool");
    for (variable, args) in [
        (
            "XDG_DATA_HOME",
            vec!["data", "purge", "--kind", "tools", "--all"],
        ),
        (
            "XDG_DATA_HOME",
            vec!["data", "purge", "--kind", "tools", "--all", "--dry-run"],
        ),
        (
            "XDG_CONFIG_HOME",
            vec!["data", "purge", "--kind", "all", "--all"],
        ),
    ] {
        let output = fx
            .command()
            .env(variable, "relative/dir")
            .args(&args)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{variable} {args:?}");
        let text = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(
            text.contains("cleanup_path") && text.contains(variable),
            "{variable} {args:?}: {text}"
        );
    }
    for kept in [
        "state/werk-worker/backups/v1/ww",
        "appdata/werkworker/config.json",
        "home/.local/share/werk-worker/tools/x",
    ] {
        assert!(fx.p(kept).exists(), "{kept}");
    }
    // An empty value is unset: the default data home is used and the purge goes on.
    fx.command()
        .env("XDG_DATA_HOME", "")
        .args(["data", "purge", "--kind", "tools", "--all", "--json"])
        .output()
        .unwrap();
    assert!(!fx.p("home/.local/share/werk-worker/tools/x").exists());
}

/// `ww uninstall` refuses a relative `WERK_WORKER_INSTALL_DIR` (it would delete below the
/// current folder) and a relative `HOME`, with `cleanup_path`, naming the variable. Nothing is
/// changed, not even by `--dry-run`.
#[cfg(unix)]
#[test]
fn uninstall_refuses_a_relative_install_dir_or_home_and_changes_nothing() {
    let fx = Fx::new();
    let marker = "werkWorker general-purpose local agent engine";
    // The folder a relative value would name, below the current folder of the command.
    fx.write(&fx.p("work/relative-bin/ww"), &format!("MZ {marker}"));
    fx.write(&fx.cfg().join("config.json"), "{}");
    for (variable, value) in [
        ("WERK_WORKER_INSTALL_DIR", "relative-bin"),
        ("HOME", "relative-home"),
    ] {
        for args in [
            vec!["uninstall", "--yes"],
            vec!["uninstall", "--dry-run"],
            vec!["uninstall", "--yes", "--keep-data"],
        ] {
            let output = fx
                .command()
                .env(variable, value)
                .args(&args)
                .output()
                .unwrap();
            assert!(!output.status.success(), "{variable} {args:?}");
            let text = String::from_utf8_lossy(&output.stderr).into_owned();
            assert!(
                text.contains("cleanup_path") && text.contains(variable),
                "{variable} {args:?}: {text}"
            );
        }
    }
    assert!(fx.p("work/relative-bin/ww").exists());
    assert!(fx.cfg().join("config.json").exists());
    // An empty install folder is unset: the default below HOME is used, which holds nothing.
    let output = fx
        .command()
        .env("WERK_WORKER_INSTALL_DIR", "")
        .args(["uninstall", "--dry-run"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(fx.p("work/relative-bin/ww").exists());
}
