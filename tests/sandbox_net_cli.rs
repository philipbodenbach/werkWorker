//! `ww sandbox net` and `ww sandbox doctor` through the real binary (network approvals design
//! 3.3, 3.4, 3.8). The process environment of the test is never changed: every variable is set
//! on the child only, and everything lives in one temp folder. None of the commands needs a
//! workspace: they are run with a `--workspace` that does not exist.
#![cfg(feature = "tui")]
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

struct Fx {
    root: tempfile::TempDir,
}

impl Fx {
    fn new() -> Self {
        let fx = Self {
            root: tempfile::tempdir().unwrap(),
        };
        for name in ["home", "config", "state", "tree"] {
            std::fs::create_dir_all(fx.p(name)).unwrap();
        }
        fx
    }
    fn p(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }
    /// The user host list of the child's private configuration folder.
    fn list(&self) -> PathBuf {
        self.p("config")
            .join("werkworker")
            .join("network-hosts.json")
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ww"));
        command
            .arg("--store")
            .arg(self.p("state/sessions.sqlite"))
            // A folder that does not exist: no command here may open a workspace.
            .arg("--workspace")
            .arg(self.p("no-such-workspace"))
            .args(args)
            .current_dir(self.p("home"))
            .stdin(Stdio::null());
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
}

fn shown(path: &Path) -> String {
    path.display().to_string()
}

/// T6 (D13, M4): on a sandbox that cannot serve approved hosts, the doctor reports it in JSON
/// (`capabilities.network_proxy.available == false` with the error) always, and as a Problem
/// only when hosts exist (here: one host in the user list). The sandbox is the default
/// single-process one of the platform, chosen explicitly with an empty native configuration, so
/// the answer does not depend on what the runner has installed (D7-15). Only the output is
/// checked, never the exit code.
#[test]
fn the_doctor_reports_a_sandbox_that_cannot_serve_hosts_as_a_problem_when_hosts_exist() {
    let fx = Fx::new();
    let native = fx.p("native.json");
    // No tree profile; the macOS single profile needs its two host options to be usable at all.
    std::fs::write(
        &native,
        br#"{"macos_path_based_workspace":true,"macos_system_task_access":true}"#,
    )
    .unwrap();
    let native = native.to_str().unwrap().to_owned();
    let doctor = |extra: &[&str]| {
        let mut args = vec![
            "--native-sandbox-config",
            native.as_str(),
            "sandbox",
            "doctor",
        ];
        args.extend_from_slice(extra);
        fx.output(&args)
    };
    let json_of = |output: &Output| -> Value {
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "{e}: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
    };
    // No host anywhere: the capability is false, there is nothing to fix.
    let report = json_of(&doctor(&["--json"]));
    let capability = &report["capabilities"]["network_proxy"];
    assert_eq!(capability["available"], false, "{report}");
    assert_eq!(
        capability["error"]["code"], "network_unavailable",
        "{report}"
    );
    assert!(
        capability["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--net-off"),
        "{report}"
    );
    assert_eq!(report["schema_version"], 2);
    let text = String::from_utf8_lossy(&doctor(&[]).stdout).into_owned();
    assert!(!text.contains("[network_unavailable]"), "{text}");
    // One host in the user list: a Problem with its own area, the code and the way out.
    fx.ok(&[
        "sandbox",
        "net",
        "allow",
        "--global",
        "--yes",
        "example.com",
    ]);
    let text = String::from_utf8_lossy(&doctor(&[]).stdout).into_owned();
    assert!(text.contains("\nProblems\n"), "{text}");
    assert!(text.contains("Network support"), "{text}");
    assert!(text.contains("[network_unavailable]"), "{text}");
    assert!(text.contains("--net-off"), "{text}");
    // The same facts through the JSON of the same run; the host list is its own section.
    let report = json_of(&doctor(&["--json"]));
    assert_eq!(report["capabilities"]["network_proxy"]["available"], false);
    assert_eq!(report["network_hosts"]["state"], "loaded", "{report}");
    // Whether the process tool is available is the probe's own business and not decided by the
    // hosts (D7-14): its error, when there is one, is never a network code.
    let process = &report["capabilities"]["process"];
    assert!(
        !process["error"]["code"]
            .as_str()
            .unwrap_or("")
            .starts_with("network_"),
        "{report}"
    );
    // `allow --global` and `list` add the note once.
    let text = fx.ok(&["--native-sandbox-config", &native, "sandbox", "net", "list"]);
    assert_eq!(
        text.matches("Note: a process that uses approved hosts")
            .count(),
        1,
        "{text}"
    );
}

#[test]
fn allow_global_then_list_then_revoke_global_without_any_workspace() {
    let fx = Fx::new();
    // Nothing yet.
    let text = fx.ok(&["sandbox", "net", "list"]);
    assert!(text.contains(&shown(&fx.list())), "{text}");
    assert!(text.contains("State: missing"), "{text}");
    assert!(!fx.list().exists());

    // The confirmation shows the hosts, the file, the scope and the data warning; --yes writes.
    let text = fx.ok(&["sandbox", "net", "allow", "--global", "--yes", "GitHub.com"]);
    for part in [
        "github.com:443",
        &shown(&fx.list()),
        "applies to every project",
        "including repositories you do not trust",
        "can send data to every approved host",
        "Approved github.com:443 for every project",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    assert!(fx.list().is_file());
    let text = fx.ok(&[
        "sandbox", "net", "allow", "--global", "--yes", "--preset", "python",
    ]);
    assert!(text.contains("pypi.org:443"), "{text}");

    let text = fx.ok(&["sandbox", "net", "list"]);
    for part in [
        "State: loaded, 3 hosts approved",
        "github.com:443  until revoked",
        "pypi.org:443  until revoked",
        "files.pythonhosted.org:443  until revoked",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    // The file holds exactly what was approved and nothing else.
    let file: Value = serde_json::from_slice(&std::fs::read(fx.list()).unwrap()).unwrap();
    assert_eq!(file["version"], 1);
    assert_eq!(file["grants"].as_array().unwrap().len(), 3);

    let text = fx.ok(&["sandbox", "net", "revoke", "--global", "github.com"]);
    assert!(text.contains("Revoked github.com:443"), "{text}");
    let text = fx.ok(&["sandbox", "net", "revoke", "--global", "github.com"]);
    assert!(text.contains("was not approved"), "{text}");
    fx.ok(&["sandbox", "net", "revoke", "--global", "pypi.org"]);
    let text = fx.ok(&[
        "sandbox",
        "net",
        "revoke",
        "--global",
        "files.pythonhosted.org",
    ]);
    assert!(text.contains("file was deleted"), "{text}");
    assert!(
        text.contains(
            "Its lock file stays; `ww data purge --kind network-hosts --orphaned` removes it."
        ),
        "{text}"
    );
    assert!(!fx.list().exists(), "the file goes with the last host");
    let text = fx.ok(&["sandbox", "net", "list"]);
    assert!(text.contains("State: missing"), "{text}");
    // No temporary file stays behind (the lock file stays until
    // `ww data purge --kind network-hosts --orphaned` removes it).
    let names: Vec<_> = std::fs::read_dir(fx.list().parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
    assert!(names.iter().any(|n| n == "network-hosts.lock"), "{names:?}");
    // And that command really removes it.
    let text = fx.ok(&["data", "purge", "--kind", "network-hosts", "--orphaned"]);
    assert!(text.contains("network-hosts.lock"), "{text}");
    assert!(
        !fx.list()
            .parent()
            .unwrap()
            .join("network-hosts.lock")
            .exists(),
        "the lock file of the last revoke is gone"
    );
}

#[test]
fn the_scope_rules_refuse_loudly_and_write_nothing() {
    let fx = Fx::new();
    // No scope: the code and both routes.
    let error = fx.failure(&["sandbox", "net", "allow", "github.com"]);
    assert!(error.contains("net_scope_required"), "{error}");
    for route in [
        "ww sandbox net allow --global <host>",
        "ww run --net-allow <host>",
        "ww tui --net-allow <host>",
    ] {
        assert!(error.contains(route), "{route}\n{error}");
    }
    // The removed flags explain and still fail with the same code.
    for flag in ["--project", "--session"] {
        let error = fx.failure(&["sandbox", "net", "allow", "github.com", flag, "--yes"]);
        assert!(error.contains("net_scope_required"), "{flag}\n{error}");
        assert!(error.contains("removed"), "{flag}\n{error}");
        assert!(error.contains("--net-allow"), "{flag}\n{error}");
    }
    // They are hidden in the help.
    let help = fx.ok(&["sandbox", "net", "allow", "--help"]);
    assert!(help.contains("--global"), "{help}");
    assert!(
        !help.contains("--project") && !help.contains("--session"),
        "{help}"
    );
    // `--global` without a terminal and without --yes: an error, nothing written.
    let error = fx.failure(&["sandbox", "net", "allow", "--global", "github.com"]);
    assert!(error.contains("--yes"), "{error}");
    // A revoke needs its scope as well.
    let error = fx.failure(&["sandbox", "net", "revoke", "github.com"]);
    assert!(error.contains("net_scope_required"), "{error}");
    // A bad host and a bad preset keep their own codes.
    let error = fx.failure(&[
        "sandbox",
        "net",
        "allow",
        "--global",
        "--yes",
        "*.example.com",
    ]);
    assert!(error.contains("net_grant_invalid"), "{error}");
    let error = fx.failure(&[
        "sandbox", "net", "allow", "--global", "--yes", "--preset", "x",
    ]);
    assert!(error.contains("net_preset_unknown"), "{error}");
    assert!(!fx.list().exists());
    assert!(
        !fx.list().parent().unwrap().exists(),
        "not even the folder was created"
    );
    // `presets` needs nothing and ends with the global route.
    let text = fx.ok(&["sandbox", "net", "presets"]);
    assert!(
        text.lines()
            .last()
            .unwrap()
            .contains("ww sandbox net allow --global --preset <name>"),
        "{text}"
    );
}

/// Without an absolute configuration root the list is unavailable, and every command says so.
#[cfg(unix)]
#[test]
fn without_an_absolute_config_root_the_list_is_unavailable() {
    let fx = Fx::new();
    let run = |args: &[&str]| {
        let mut command = fx.command(args);
        // A relative XDG root is not used (it would name another file), and HOME is relative.
        command
            .env("XDG_CONFIG_HOME", "relative-config")
            .env("HOME", "relative-home");
        command.output().unwrap()
    };
    let output = run(&["sandbox", "net", "list"]);
    assert!(output.status.success());
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(text.contains("State: unavailable"), "{text}");
    for args in [
        &["sandbox", "net", "allow", "--global", "--yes", "github.com"][..],
        &["sandbox", "net", "revoke", "--global", "github.com"][..],
    ] {
        let output = run(args);
        assert!(!output.status.success(), "{args:?}");
        let error = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(error.contains("network_hosts_unavailable"), "{error}");
    }
    assert!(
        !fx.p("home").join("relative-config").exists()
            && !fx.p("home").join("relative-home").exists(),
        "nothing was created from a relative root"
    );
}

/// The doctor reports the list on its own (path, state, reason, consequence), also on a
/// machine where the sandbox probe itself fails: only the output is checked, never the exit code.
fn doctor_reports(fx: &Fx, state: &str, code: &str, reason: &str) {
    let list = shown(&fx.list());
    let output = fx.output(&["sandbox", "doctor"]);
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    for part in [
        "Network approvals",
        "ww sandbox net allow --global <host>",
        "ww run --net-allow <host>",
        &list,
        reason,
        // `ww sandbox doctor` starts no session: it names the processes that read the list.
        &format!(
            "`ww run`, `ww tui`, `ww resume` and `ww rpc --net-user-hosts` refuse every sandboxed process start ({code}), even one that needs no network"
        ),
        "Fix:",
    ] {
        assert!(text.contains(part), "text: {part}\n{text}");
    }
    assert!(
        text.contains(&format!("State: NOT USABLE, {state}")),
        "{text}"
    );
    assert!(text.contains(&format!("[{code}]")), "problem entry: {text}");

    let output = fx.output(&["sandbox", "doctor", "--json"]);
    let json: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let hosts = &json["network_hosts"];
    assert_eq!(hosts["path"], list);
    assert_eq!(hosts["state"], state);
    assert_eq!(hosts["refusal_code"], code);
    assert_eq!(hosts["readers_refuse_sandboxed_starts"], true);
    assert!(hosts.get("sandboxed_starts_refused").is_none(), "{hosts}");
    assert!(
        hosts["reason"].as_str().unwrap().contains(reason),
        "{hosts}"
    );
    assert!(
        hosts["fix"].as_str().unwrap().contains("--global"),
        "{hosts}"
    );
}

#[test]
fn the_doctor_names_an_invalid_list_its_path_and_the_reason() {
    let fx = Fx::new();
    fx.ok(&["sandbox", "net", "allow", "--global", "--yes", "github.com"]);
    // Overwrite in place (the file keeps its private mode or ACL): the content is unusable.
    std::fs::write(fx.list(), br#"{"version":9,"grants":[]}"#).unwrap();
    doctor_reports(&fx, "invalid", "network_hosts_invalid", "version 9");
    // The list command says the same.
    let text = fx.ok(&["sandbox", "net", "list"]);
    assert!(text.contains("State: NOT USABLE, invalid"), "{text}");
    assert!(text.contains("version 9"), "{text}");
    // And a change is refused, the file is not rewritten.
    let error = fx.failure(&["sandbox", "net", "allow", "--global", "--yes", "pypi.org"]);
    assert!(error.contains("network_hosts_invalid"), "{error}");
    assert_eq!(
        std::fs::read(fx.list()).unwrap(),
        br#"{"version":9,"grants":[]}"#
    );
}

#[test]
fn the_doctor_names_an_untrusted_list_its_path_and_the_reason() {
    let fx = Fx::new();
    fx.ok(&["sandbox", "net", "allow", "--global", "--yes", "github.com"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(fx.list(), std::fs::Permissions::from_mode(0o666)).unwrap();
    }
    #[cfg(windows)]
    {
        // Everyone may write the file: the trust check refuses it.
        let status = Command::new("icacls")
            .arg(fx.list())
            .args(["/grant", "*S-1-1-0:(W)"])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }
    // The reason is the check's own words; the path, state and code are what is fixed.
    let list = shown(&fx.list());
    doctor_reports(&fx, "untrusted", "network_hosts_untrusted", &list);
    let text = fx.ok(&["sandbox", "net", "list"]);
    assert!(text.contains("State: NOT USABLE, untrusted"), "{text}");
    assert!(
        !text.contains("github.com:443"),
        "no host of an untrusted list: {text}"
    );
    let error = fx.failure(&["sandbox", "net", "revoke", "--global", "github.com"]);
    assert!(error.contains("network_hosts_untrusted"), "{error}");
}
