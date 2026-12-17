//! Design D12: on macOS the limits saved in the host file apply only to the process-tree
//! profile; the single-process descriptor does not change after `ww sandbox setup`.
//! Nothing here reads or writes the user's real configuration: the host file is built and
//! parsed in memory, the way `ww` builds its sandbox from it.
#![cfg(all(target_os = "macos", target_arch = "aarch64"))]

use werk_worker::{
    native_host_config::{HostConfig, sandbox_parts},
    runtime::{ProcessLimits, Sandbox, Workspace},
};

/// What `main` builds from a host file when the host passes no flags.
fn sandbox_from(host_file: &str) -> Sandbox {
    let config: HostConfig = serde_json::from_str(host_file).unwrap();
    let (native, limits) = sandbox_parts(Some(&config), None, None);
    Sandbox {
        limits,
        native,
        ..Default::default()
    }
}

const ACCEPTANCES: &str = r#""macos_path_based_workspace":true,"macos_system_task_access":true"#;

#[tokio::test]
async fn saved_limits_do_not_change_the_single_process_descriptor() {
    let dir = tempfile::tempdir().unwrap();
    let workspace = Workspace::open(dir.path()).await.unwrap();
    let without = sandbox_from(&format!("{{{ACCEPTANCES}}}"));
    let with = sandbox_from(&format!(
        r#"{{{ACCEPTANCES},"process_limits":{{"timeout_ms":77000,"memory_bytes":3221225472,"cpu_seconds":99,"processes":9,"output_bytes":4096}}}}"#
    ));
    // The limits that single-process runs use are the built-in defaults either way.
    let defaults = serde_json::to_value(ProcessLimits::default()).unwrap();
    assert_eq!(serde_json::to_value(&without.limits).unwrap(), defaults);
    assert_eq!(serde_json::to_value(&with.limits).unwrap(), defaults);
    let a = without
        .execution_description(&workspace, false)
        .await
        .unwrap();
    let b = with.execution_description(&workspace, false).await.unwrap();
    assert_eq!(a["backend"], "seatbelt-single-process");
    assert_eq!(a["configuration_version"], 10);
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&b).unwrap(),
        "the single-process descriptor must be byte-identical"
    );
    // The descriptor does reflect limits that are applied: the check above is not vacuous.
    let applied = Sandbox {
        limits: ProcessLimits {
            timeout_ms: 77_000,
            memory_bytes: 3 << 30,
            cpu_seconds: 99,
            processes: 9,
            output_bytes: 4096,
            ..Default::default()
        },
        ..with.clone()
    };
    let c = applied
        .execution_description(&workspace, false)
        .await
        .unwrap();
    assert_ne!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&c).unwrap()
    );
}

#[test]
fn saved_limits_apply_once_the_tree_profile_is_selected() {
    let tree = sandbox_from(&format!(
        r#"{{{ACCEPTANCES},"macos_process_tree":{{"toolchain":"/t","developer_dir":"/d"}},"process_limits":{{"timeout_ms":77000,"processes":9}}}}"#
    ));
    assert!(tree.native.macos_process_tree.is_some());
    assert_eq!(tree.limits.timeout_ms, 77_000);
    assert_eq!(tree.limits.processes, 9);
    // The acceptances of the host file reach the native configuration.
    assert!(tree.native.macos_path_based_workspace && tree.native.macos_system_task_access);
}

/// Names of leftover scratch workspaces of the validation in the temporary directory.
fn scratch_dirs() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(std::env::temp_dir())
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("ww-validate-"))
        .collect();
    names.sort();
    names
}

/// `ww sandbox setup | status` validate against a private scratch workspace, never against
/// the folder they run in: run from a folder that contains the toolchain (`~` holds
/// `~/.rustup`) the check still passes. Read-only on the real toolchain; skipped without one.
#[test]
fn validation_does_not_depend_on_the_current_directory() {
    let Some(home) = std::env::var_os("HOME").map(std::path::PathBuf::from) else {
        return;
    };
    let Some(toolchain) = std::fs::read_dir(home.join(".rustup/toolchains"))
        .ok()
        .and_then(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .find(|path| path.join("bin/cargo").is_file())
        })
    else {
        return;
    };
    let developer_dir = std::path::PathBuf::from("/Library/Developer/CommandLineTools");
    if !developer_dir.is_dir() {
        return;
    }
    let config = werk_worker::runtime::MacosProcessTreeConfig {
        toolchain,
        developer_dir,
        supervisor: Some(env!("CARGO_BIN_EXE_ww-macos-tree-supervisor").into()),
    };
    let before = scratch_dirs();
    std::env::set_current_dir(&home).unwrap();
    let result = werk_worker::runtime::check_macos_tree_profile_scratch(&config, true, true);
    assert_eq!(
        scratch_dirs(),
        before,
        "the scratch workspace is removed again"
    );
    let check = result.expect("validation from a folder that holds the toolchain");
    assert!(
        check
            .toolchain
            .starts_with(std::fs::canonicalize(&home).unwrap())
    );
}

#[test]
fn saved_toolchain_dirs_reach_the_native_configuration_and_default_to_none() {
    let none = sandbox_from(&format!("{{{ACCEPTANCES}}}"));
    assert!(none.native.macos_toolchain_dirs.is_empty());
    // Absent from the serialized native configuration, so existing descriptors do not change.
    let serialized = serde_json::to_string(&none.native).unwrap();
    assert!(!serialized.contains("macos_toolchain_dirs"), "{serialized}");
    let with = sandbox_from(&format!(
        r#"{{{ACCEPTANCES},"macos_toolchain_dirs":["/opt/homebrew","/opt/other"]}}"#
    ));
    assert_eq!(
        with.native.macos_toolchain_dirs,
        vec![
            std::path::PathBuf::from("/opt/homebrew"),
            std::path::PathBuf::from("/opt/other")
        ]
    );
}
