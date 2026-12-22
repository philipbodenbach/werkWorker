//! `--net-allow`, `--net-preset`, `--net-user-hosts` and the `--grants` split, through the real
//! `ww` binary (network approvals design 3.1). The process environment of the test is never
//! changed: every variable is set on the child only, and everything stays in one temp folder.
#![cfg(feature = "tui")]
use serde_json::{Value, json};
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use werk_worker::{
    core::SessionData,
    sessions::{SessionStore, SqliteStore},
};

struct Fx {
    root: tempfile::TempDir,
}

impl Fx {
    fn new() -> Self {
        let fx = Self {
            root: tempfile::tempdir().unwrap(),
        };
        for name in ["home", "config", "state", "work", "tree"] {
            std::fs::create_dir_all(fx.p(name)).unwrap();
        }
        fx
    }
    fn p(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }
    fn store(&self) -> PathBuf {
        self.p("state/sessions.sqlite")
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ww"));
        command
            .arg("--store")
            .arg(self.store())
            .arg("--workspace")
            .arg(self.p("work"))
            .args(args)
            .current_dir(self.p("work"));
        for (variable, name) in [
            ("HOME", "home"),
            ("USERPROFILE", "home"),
            ("APPDATA", "config"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_STATE_HOME", "state"),
            ("LOCALAPPDATA", "state"),
            // macOS: the tree-orphan area of `ww tmp` and `ww sandbox` is private too (the seam
            // exists in test builds only).
            ("WW_TEST_TREE_TEMP_DIR", "tree"),
        ] {
            command.env(variable, self.p(name));
        }
        command
    }
    fn output(&self, args: &[&str]) -> Output {
        self.command(args).output().unwrap()
    }
    fn ok(&self, args: &[&str]) -> String {
        let output = self.output(args);
        assert!(
            output.status.success(),
            "{args:?}\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }
    fn failure(&self, args: &[&str]) -> String {
        let output = self.output(args);
        assert!(!output.status.success(), "{args:?} should fail");
        String::from_utf8_lossy(&output.stderr).into_owned()
    }
    fn write(&self, name: &str, value: &Value) -> PathBuf {
        let path = self.p(name);
        std::fs::write(&path, serde_json::to_vec(value).unwrap()).unwrap();
        path
    }
    /// Every session in the store, as persisted.
    async fn sessions(&self) -> Vec<SessionData> {
        let store = SqliteStore::open(&self.store()).await.unwrap();
        let mut all = Vec::new();
        for id in store.list().await.unwrap() {
            all.push(store.load(&id).await.unwrap());
        }
        store.close().await.unwrap();
        all
    }
}

fn proxy_grant(resource: &str) -> Value {
    json!({"tool":"net.proxy","version":"1","resource":resource,
        "arguments_hash":null,"expires_at_ms":null,"preapproved":true})
}

fn path(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn proxy_entries(data: &SessionData) -> usize {
    data.policy
        .grants
        .iter()
        .chain(&data.policy.remembered_grants)
        .filter(|g| g.tool == "net.proxy")
        .count()
}

#[tokio::test]
async fn the_flags_are_accepted_before_and_after_the_command() {
    let fx = Fx::new();
    for args in [
        &[
            "--net-allow",
            "Example.COM",
            "--net-preset",
            "rust",
            "run",
            "--demo",
            "one",
        ][..],
        &[
            "run",
            "--demo",
            "two",
            "--net-allow",
            "other.example:8443",
            "--net-allow",
            "other.example:8443",
        ][..],
    ] {
        assert!(fx.ok(args).contains("offline demo completed"));
    }
    let sessions = fx.sessions().await;
    assert_eq!(sessions.len(), 2);
    // The flags are process-wide and in memory: no session stores any of them.
    for data in &sessions {
        assert_eq!(proxy_entries(data), 0);
        let text = serde_json::to_string(data).unwrap();
        assert!(
            !text.contains("example.com") && !text.contains("other.example"),
            "{text}"
        );
    }
}

#[tokio::test]
async fn an_invalid_host_or_an_unknown_preset_fails_before_any_session_starts() {
    let fx = Fx::new();
    let error = fx.failure(&["run", "--demo", "x", "--net-allow", "https://example.com"]);
    assert!(error.contains("net_grant_invalid"), "{error}");
    let error = fx.failure(&[
        "run",
        "--demo",
        "x",
        "--net-allow",
        "ok.example",
        "--net-preset",
        "nope",
    ]);
    assert!(error.contains("net_preset_unknown"), "{error}");
    // Nothing was created: not even the store.
    assert!(!fx.store().exists());
}

#[test]
fn the_flags_are_refused_on_a_command_that_runs_no_session() {
    let fx = Fx::new();
    for args in [
        &["--net-allow", "a.example", "sessions", "list"][..],
        &["--net-preset", "rust", "sandbox", "doctor"][..],
        &["--net-user-hosts", "tools", "list"][..],
    ] {
        let error = fx.failure(args);
        assert!(error.contains("invalid_arguments"), "{args:?}\n{error}");
        for name in ["tui", "run", "resume", "rpc"] {
            assert!(error.contains(name), "{args:?}\n{error}");
        }
    }
    // After such a command the flag does not exist at all: clap's usage error.
    for args in [
        &["diagnose", "--net-allow", "a.example"][..],
        &["data", "list", "--net-preset", "rust"][..],
    ] {
        let error = fx.failure(args);
        assert!(error.contains("unexpected argument"), "{args:?}\n{error}");
    }
    assert!(!fx.store().exists());
}

/// The flag values of both places count (the review's silent loss: with clap `global` the
/// values in front of the command were dropped when the command repeated the flag).
#[test]
fn a_bad_value_fails_whichever_side_of_the_command_it_is_on() {
    let fx = Fx::new();
    for (args, code) in [
        (
            &[
                "--net-allow",
                "bad host",
                "run",
                "--demo",
                "x",
                "--net-allow",
                "ok.example",
            ][..],
            "net_grant_invalid",
        ),
        (
            &[
                "--net-allow",
                "ok.example",
                "run",
                "--demo",
                "x",
                "--net-allow",
                "bad host",
            ][..],
            "net_grant_invalid",
        ),
        (
            &[
                "--net-preset",
                "nope",
                "run",
                "--demo",
                "y",
                "--net-preset",
                "rust",
            ][..],
            "net_preset_unknown",
        ),
    ] {
        let error = fx.failure(args);
        assert!(error.contains(code), "{args:?}\n{error}");
    }
    assert!(!fx.store().exists());
}

/// The commands that refuse the flags no longer advertise them.
#[test]
fn only_the_session_commands_list_the_flags_in_their_help() {
    let fx = Fx::new();
    for args in [
        &["--help"][..],
        &["run", "--help"][..],
        &["rpc", "--help"][..],
    ] {
        let help = fx.ok(args);
        assert!(help.contains("--net-allow"), "{args:?}\n{help}");
    }
    for args in [&["data", "list", "--help"][..], &["diagnose", "--help"][..]] {
        let help = fx.ok(args);
        assert!(!help.contains("--net-"), "{args:?}\n{help}");
    }
}

/// An unusable user host list stops a process tool call with its code and a fixed text, and
/// the stored session never holds the path; the user sees the full reason once, on stderr.
/// The refusal comes from `prepare`, before any approval, so no sandbox is needed.
#[tokio::test]
async fn an_unusable_host_list_refuses_process_run_without_the_path_in_the_session() {
    use werk_worker::{core::ToolCall, providers::ScriptedTurn};
    let fx = Fx::new();
    // The config root of the child (`XDG_CONFIG_HOME`, `APPDATA` on Windows) is `config`.
    let folder = fx.p("config").join("werkworker");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(
        folder.join("network-hosts.json"),
        br#"{"version":9,"grants":[]}"#,
    )
    .unwrap();
    let script = fx.write(
        "script.json",
        &serde_json::to_value(vec![
            ScriptedTurn::calls(
                "",
                vec![ToolCall {
                    id: "call-1".into(),
                    name: "process.run".into(),
                    arguments: json!({"argv": ["echo", "hi"]}),
                }],
            ),
            ScriptedTurn::text("done"),
        ])
        .unwrap(),
    );
    // The host lets the model run processes, so only the list can stop the call.
    let grants = fx.write(
        "process-grants.json",
        &json!({"tool_permissions": {"process.run": "allow"}}),
    );
    let output = fx.output(&[
        "--script",
        path(&script),
        "--grants",
        path(&grants),
        "run",
        "--profile",
        "coding-basic",
        "go",
    ]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "{}\n{stderr}",
        String::from_utf8_lossy(&output.stdout)
    );
    // Locally, once: the full reason with the path of the file.
    assert!(stderr.contains("network_hosts_"), "{stderr}");
    assert!(stderr.contains("network-hosts.json"), "{stderr}");
    assert_eq!(
        stderr.matches("Error [network_hosts_").count(),
        1,
        "{stderr}"
    );

    let sessions = fx.sessions().await;
    assert_eq!(sessions.len(), 1);
    let stored = serde_json::to_string(&sessions[0]).unwrap();
    // On Windows the same file may count as untrusted (ACL) instead of invalid.
    let code = if cfg!(windows) {
        "network_hosts_"
    } else {
        "network_hosts_invalid"
    };
    assert!(stored.contains(code), "{stored}");
    assert!(
        stored.contains("no sandboxed process starts until the user fixes or deletes it"),
        "{stored}"
    );
    // Not the config folder (the user name lives in such paths; the workspace path is another
    // matter and is stored with every session).
    let config = fx.p("config").to_string_lossy().replace('\\', "\\\\");
    assert!(!stored.contains(&*config), "{stored}");
    assert!(!stored.contains("network-hosts.json:"), "{stored}");
    // The refusal is the tool result: the command never ran.
    assert!(!stored.contains("\"exit_code\""), "{stored}");
    // The engine refuses it like a launch-path refusal: status `failed`, not
    // `validation_error`, and so no `tool_validation` aid telling the model to fix arguments.
    let stored_value = serde_json::to_value(&sessions[0]).unwrap();
    let invocation = &stored_value["runs"][0]["invocations"][0];
    assert_eq!(invocation["call"]["name"], "process.run", "{stored}");
    assert_eq!(invocation["result"]["status"], "failed", "{stored}");
    assert_eq!(invocation["result"]["data"]["executed"], false, "{stored}");
    assert!(invocation["approval"].is_null(), "{stored}");
    assert!(!stored.contains("tool_validation"), "{stored}");
    assert!(
        !stored.contains("harness_tool_validation_activated"),
        "{stored}"
    );
}

/// One scripted `process.run` through the real `ww run` with `args` before the command. The
/// native sandbox configuration is an explicit empty one, so the sandbox is the default
/// single-process one of the platform whatever the runner has installed (D7-15): it cannot
/// serve approved hosts on any of the three platforms. Returns the process output and the
/// stored invocation of the call. It does not assert that `ww run` succeeded.
async fn scripted_process_run_unchecked(fx: &Fx, args: &[&str]) -> (Output, Value) {
    use werk_worker::{core::ToolCall, providers::ScriptedTurn};
    let script = fx.write(
        "script.json",
        &serde_json::to_value(vec![
            ScriptedTurn::calls(
                "",
                vec![ToolCall {
                    id: "call-1".into(),
                    name: "process.run".into(),
                    arguments: json!({"argv": ["echo", "hi"]}),
                }],
            ),
            ScriptedTurn::text("done"),
        ])
        .unwrap(),
    );
    let grants = fx.write(
        "process-grants.json",
        &json!({"tool_permissions": {"process.run": "allow"}}),
    );
    let native = fx.write("native.json", &json!({}));
    let mut all = vec![
        "--script",
        path(&script),
        "--grants",
        path(&grants),
        "--native-sandbox-config",
        path(&native),
    ];
    all.extend_from_slice(args);
    all.extend(["run", "--profile", "coding-basic", "go"]);
    let output = fx.output(&all);
    let sessions = fx.sessions().await;
    assert_eq!(
        sessions.len(),
        1,
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let stored = serde_json::to_value(&sessions[0]).unwrap();
    (output, stored["runs"][0]["invocations"][0].clone())
}

/// `scripted_process_run_unchecked` and the assertion that `ww run` itself succeeded.
async fn scripted_process_run(fx: &Fx, args: &[&str]) -> (Output, Value) {
    let (output, invocation) = scripted_process_run_unchecked(fx, args).await;
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output, invocation)
}

/// T5 (D13): `ww --net-allow example.com` on a sandbox that cannot serve hosts. The start
/// fails before the payload: failed, `network_unavailable`, `executed:false`, no approval
/// request, and the user sees the reason and the fix once at startup (not once per call).
#[tokio::test]
async fn a_host_flag_on_a_sandbox_without_network_support_fails_every_process_start() {
    let fx = Fx::new();
    let (output, invocation) = scripted_process_run(&fx, &["--net-allow", "example.com"]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let shown = invocation.to_string();
    assert_eq!(invocation["call"]["name"], "process.run", "{shown}");
    assert_eq!(invocation["result"]["status"], "failed", "{shown}");
    assert_eq!(
        invocation["result"]["error_code"], "network_unavailable",
        "{shown}"
    );
    assert_eq!(invocation["result"]["data"]["executed"], false, "{shown}");
    assert!(invocation["approval"].is_null(), "{shown}");
    assert!(!shown.contains("\"exit_code\""), "the payload ran: {shown}");
    // The model gets the reason and the way out, but neither a path nor the host name.
    let message = invocation["result"]["data"]["message"].as_str().unwrap();
    assert!(message.contains("the program did not start"), "{message}");
    assert!(message.contains("--net-off"), "{message}");
    assert!(!shown.contains("example.com"), "{shown}");
    // The startup notice is shown once, with the same code and the fix.
    assert_eq!(
        stderr.matches("Error [network_unavailable]").count(),
        1,
        "{stderr}"
    );
    assert!(stderr.contains("--net-off"), "{stderr}");
}

/// `--net-off` with a user list that has a host: the process has no approved hosts at all, so
/// the start never fails with a `network_*` code, and there is no startup notice.
#[tokio::test]
async fn net_off_with_a_user_list_never_fails_with_a_network_code() {
    let fx = Fx::new();
    let list = fx.p("config").join("werkworker").join("network-hosts.json");
    werk_worker::net_proxy::user_hosts::add(
        &list,
        &[werk_worker::net_proxy::allowlist::grant_for(
            "user.example.com",
        )],
    )
    .unwrap();
    // Where the sandbox works (Linux CI) `echo` really runs, and `coding-basic` then asks for a
    // check before it accepts the scripted final answer, which this two-turn script does not
    // have (`script_exhausted`). The run's own outcome is not what this test is about; the
    // call's is.
    let (output, invocation) = scripted_process_run_unchecked(&fx, &["--net-off"]).await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    let code = invocation["result"]["error_code"].as_str().unwrap_or("");
    assert!(!code.starts_with("network_"), "{code}\n{invocation}");
    assert_ne!(code, "sandbox_network_ca_missing", "{invocation}");
    assert!(!stderr.contains("network_unavailable"), "{stderr}");
    assert!(!stderr.contains("network_hosts_"), "{stderr}");
    assert_eq!(invocation["call"]["name"], "process.run", "{invocation}");
    // With a real sandbox the start must really happen: `--net-off` turns the start that fails
    // below (`network_unavailable`) into a run.
    if cfg!(target_os = "linux") && std::env::var_os("REQUIRE_SANDBOX").is_some() {
        assert_eq!(invocation["result"]["status"], "succeeded", "{invocation}");
    }
    // The same list without the flag is a host, and the same sandbox cannot serve it.
    let again = Fx::new();
    let list = again
        .p("config")
        .join("werkworker")
        .join("network-hosts.json");
    werk_worker::net_proxy::user_hosts::add(
        &list,
        &[werk_worker::net_proxy::allowlist::grant_for(
            "user.example.com",
        )],
    )
    .unwrap();
    let (_, invocation) = scripted_process_run(&again, &[]).await;
    assert_eq!(
        invocation["result"]["error_code"], "network_unavailable",
        "{invocation}"
    );
}

/// `--net-off` and a flag that adds hosts contradict each other: refused before any session.
#[test]
fn net_off_with_a_flag_that_adds_hosts_is_refused_before_any_session() {
    let fx = Fx::new();
    let error = fx.failure(&[
        "run",
        "--demo",
        "x",
        "--net-off",
        "--net-allow",
        "example.com",
    ]);
    assert!(error.contains("invalid_arguments"), "{error}");
    assert!(error.contains("--net-off"), "{error}");
    // Another command refuses the flag as it refuses the other three.
    let error = fx.failure(&["--net-off", "sessions", "list"]);
    assert!(error.contains("--net-off"), "{error}");
}

/// The `net.proxy` grants of a `--grants` file leave the policy the sessions get, and so the
/// persisted session; a `net.proxy` deny and the other entries stay.
#[tokio::test]
async fn grants_net_proxy_entries_are_not_in_the_persisted_session() {
    let fx = Fx::new();
    let grants = fx.write(
        "grants.json",
        &json!({
            "grants": [proxy_grant("g.example:443"),
                {"tool":"files.write","version":"1","resource":"src","arguments_hash":null,
                 "expires_at_ms":null,"preapproved":true}],
            "remembered_grants": [proxy_grant("r.example:8443")],
            "hard_denied_tools": ["process.start"],
            "tool_permissions": {"files.read": "allow"}
        }),
    );
    fx.ok(&[
        "--grants",
        path(&grants),
        "--net-allow",
        "f.example",
        "run",
        "--demo",
        "x",
    ]);
    let denying = fx.write(
        "deny.json",
        &json!({"grants": [proxy_grant("g.example:443")], "tool_permissions": {"net.proxy": "deny"}}),
    );
    // A deny applies to the whole process: flags that add hosts contradict it (design D-3).
    let error = fx.failure(&[
        "--grants",
        path(&denying),
        "--net-allow",
        "f.example",
        "run",
        "--demo",
        "z",
    ]);
    assert!(error.contains("invalid_arguments"), "{error}");
    assert!(error.contains("--grants"), "{error}");
    fx.ok(&["--grants", path(&denying), "run", "--demo", "y"]);

    let sessions = fx.sessions().await;
    assert_eq!(sessions.len(), 2);
    for data in &sessions {
        assert_eq!(proxy_entries(data), 0, "{:?}", data.policy);
        let text = serde_json::to_string(&data.policy).unwrap();
        assert!(
            !text.contains("g.example") && !text.contains("r.example"),
            "{text}"
        );
    }
    let (first, second) = if sessions[0].policy.hard_denied_tools.is_empty() {
        (&sessions[1], &sessions[0])
    } else {
        (&sessions[0], &sessions[1])
    };
    assert_eq!(first.policy.hard_denied_tools, ["process.start"]);
    assert_eq!(first.policy.grants.len(), 1);
    assert_eq!(first.policy.grants[0].tool, "files.write");
    assert!(first.policy.remembered_grants.is_empty());
    // The deny stays in the policy, so the host can still switch the network off.
    assert_eq!(
        serde_json::to_value(&second.policy.tool_permissions).unwrap()["net.proxy"],
        "deny"
    );
}

/// `ww rpc --net-allow h --net-user-hosts`: the process starts, a session is created from the
/// host policy, and the hosts are not stored with it.
#[tokio::test]
async fn rpc_takes_the_flags_and_its_sessions_store_none_of_them() {
    let fx = Fx::new();
    let script = fx.write("script.json", &json!([]));
    let grants = fx.write(
        "grants.json",
        &json!({"grants": [proxy_grant("g.example:443")]}),
    );
    let mut child = fx
        .command(&[
            "--script",
            path(&script),
            "--grants",
            path(&grants),
            "--net-allow",
            "h.example",
            "--net-user-hosts",
            "rpc",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        for request in [
            json!({"id":1,"method":"initialize","params":{"protocol_version":1}}),
            json!({"id":2,"method":"session.create","params":{"profile":"general-readonly"}}),
            json!({"id":3,"method":"shutdown","params":{}}),
        ] {
            writeln!(stdin, "{request}").unwrap();
        }
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout.contains("session_id"), "{stdout}");
    let sessions = fx.sessions().await;
    assert_eq!(sessions.len(), 1);
    assert_eq!(proxy_entries(&sessions[0]), 0);
}
