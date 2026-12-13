//! `ww sandbox setup | remove | status` for the Linux process-tree profile (`bubblewrap-tree`).
//!
//! The profile needs no installation: it is one entry (`linux_process_tree.toolchain`) in the
//! trusted host file `native-sandbox.json`. Per-job systemd scopes are transient and vanish
//! when the job ends, so this file is the only thing that is persisted. Setup validates the
//! toolchain and the systemd user session before it writes anything.
use crate::cli_sandbox_setup::{
    RemoveArgs, SetupArgs, StatusArgs, confirm_to, require_confirmation_path,
};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use werk_worker::{
    Result, WorkerError,
    native_host_config::{self, HostConfig},
    runtime::{
        LinuxProcessTreeConfig, LinuxSession, NativeSandboxConfig, ProcessLimits, Sandbox,
        check_linux_toolchain,
    },
};

const CGROUP_CONTROLLERS: &str = "/sys/fs/cgroup/cgroup.controllers";

/// Limits `ww sandbox setup` writes when the host file has none: sized for real Cargo builds.
/// Same time, memory and CPU budget as the Windows setup; `processes` counts tasks including
/// threads here (cgroup `pids.max`), so it is higher than the Windows process count.
pub(crate) fn linux_coding_limits() -> ProcessLimits {
    ProcessLimits {
        timeout_ms: 300_000,
        output_bytes: 1_048_576,
        memory_bytes: 8 * 1024 * 1024 * 1024,
        cpu_seconds: 600,
        processes: 512,
        browser_processes: 512,
        ..ProcessLimits::default()
    }
}

fn limits_line(limits: &ProcessLimits) -> String {
    format!(
        "{} s timeout, {} GiB memory for the whole tree, {} s CPU, {} tasks (processes and threads)",
        limits.timeout_ms / 1000,
        limits.memory_bytes >> 30,
        limits.cpu_seconds,
        limits.processes
    )
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn config_path() -> Result<PathBuf> {
    native_host_config::default_path().ok_or_else(|| {
        WorkerError::new(
            "invalid_sandbox_config",
            "Neither XDG_CONFIG_HOME nor HOME is set; cannot locate the host configuration",
        )
    })
}

/// Toolchain that rustup would use by default, read from its files only (rustup itself is
/// never executed): `settings.toml` names `default_toolchain`, which is a directory (or a
/// directory prefix such as `stable`) below `toolchains/`. Without a setting, a single
/// installed toolchain is the proposal.
fn default_toolchain(
    rustup_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Option<PathBuf> {
    let rustup = rustup_home
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| home.map(|home| PathBuf::from(home).join(".rustup")))?;
    let toolchains = rustup.join("toolchains");
    let default = std::fs::read_to_string(rustup.join("settings.toml"))
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let (key, value) = line.split_once('=')?;
                (key.trim() == "default_toolchain")
                    .then(|| value.trim().trim_matches('"').to_owned())
            })
        });
    let mut found: Vec<PathBuf> = std::fs::read_dir(&toolchains)
        .ok()?
        .flatten()
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.path())
        .collect();
    found.sort();
    if let Some(name) = default {
        let exact = toolchains.join(&name);
        if exact.is_dir() {
            return Some(exact);
        }
        let prefix = format!("{name}-");
        return found.into_iter().find(|path| {
            path.file_name()
                .is_some_and(|file| file.to_string_lossy().starts_with(&prefix))
        });
    }
    (found.len() == 1).then(|| found.remove(0))
}

/// What setup must do about the folder of the host file. The file is only trusted when its
/// folder is not writable by group or others; Ubuntu's usual umask 002 leaves folders that
/// the TUI created as 0775.
#[derive(Debug, PartialEq, Eq)]
enum FolderFix {
    Fine,
    /// Remove group/other write from a folder this user owns.
    Tighten {
        from: u32,
        to: u32,
    },
    /// Not ours and not safe: refuse with this explanation.
    Refuse(String),
}

fn plan_folder_fix(folder: &Path, euid: u32) -> Result<FolderFix> {
    use std::os::unix::fs::MetadataExt;
    let metadata = match std::fs::metadata(folder) {
        Ok(metadata) => metadata,
        // Created private (0700) by the save.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(FolderFix::Fine),
        Err(error) => return Err(error.into()),
    };
    let mode = metadata.mode() & 0o777;
    if mode & 0o022 == 0 {
        return Ok(FolderFix::Fine);
    }
    if metadata.uid() == euid {
        return Ok(FolderFix::Tighten {
            from: mode,
            to: mode & !0o022,
        });
    }
    Ok(FolderFix::Refuse(format!(
        "{} is writable by group or others and is not owned by you, so its files would not be trusted. Ask its owner to fix it (chmod go-w), or set XDG_CONFIG_HOME to a folder you own",
        folder.display()
    )))
}

fn apply_folder_fix(folder: &Path, fix: &FolderFix) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    match fix {
        FolderFix::Fine => Ok(()),
        FolderFix::Tighten { to, .. } => {
            std::fs::set_permissions(folder, std::fs::Permissions::from_mode(*to))?;
            Ok(())
        }
        FolderFix::Refuse(message) => {
            Err(WorkerError::new("invalid_sandbox_config", message.clone()))
        }
    }
}

fn fix_text(folder: &Path, fix: &FolderFix) -> Option<String> {
    match fix {
        FolderFix::Fine => None,
        FolderFix::Tighten { from, to } => Some(format!(
            "Folder permissions: {} is {from:04o} (group/other can write); it will be changed to {to:04o} so the host file is trusted",
            folder.display()
        )),
        FolderFix::Refuse(message) => Some(message.clone()),
    }
}

struct SetupPlan {
    config_path: PathBuf,
    toolchain: PathBuf,
    from_argument: bool,
    session: LinuxSession,
    fix: FolderFix,
    existing: Option<HostConfig>,
    existing_unreadable: bool,
}

fn build_plan(args: &SetupArgs) -> Result<SetupPlan> {
    if !args.toolchain_dirs.is_empty() {
        return Err(WorkerError::new(
            "invalid_arguments",
            "--toolchain-dir applies to the macOS process-tree sandbox only",
        ));
    }
    let config_path = config_path()?;
    let (requested, from_argument) = match &args.toolchain {
        Some(path) => (path.clone(), true),
        None => (
            default_toolchain(
                std::env::var_os("RUSTUP_HOME"),
                std::env::var_os("HOME"),
            )
            .ok_or_else(|| {
                WorkerError::new(
                    "invalid_arguments",
                    "No default Rust toolchain found in $RUSTUP_HOME or ~/.rustup; pass --toolchain <dir>",
                )
            })?,
            false,
        ),
    };
    let toolchain = check_linux_toolchain(&requested)?;
    let session = LinuxSession::check(&LinuxProcessTreeConfig {
        toolchain: toolchain.clone(),
        ..Default::default()
    })?;
    let folder = config_path.parent().unwrap_or(Path::new("."));
    let fix = plan_folder_fix(folder, euid())?;
    let (existing, existing_unreadable) = if config_path.symlink_metadata().is_ok() {
        match native_host_config::load(&config_path) {
            Ok(config) => (Some(config), false),
            // Not trusted yet only because of the folder that setup is about to fix.
            Err(_) if matches!(fix, FolderFix::Tighten { .. }) => (None, true),
            Err(error) => return Err(error),
        }
    } else {
        (None, false)
    };
    Ok(SetupPlan {
        config_path,
        toolchain,
        from_argument,
        session,
        fix,
        existing,
        existing_unreadable,
    })
}

/// A saved `process_limits` entry is never touched by setup.
fn keeps_limits(plan: &SetupPlan) -> bool {
    plan.existing
        .as_ref()
        .is_some_and(|config| config.process_limits.is_some())
}

fn plan_json(plan: &SetupPlan, dry_run: bool) -> Value {
    let folder = plan.config_path.parent().unwrap_or(Path::new("."));
    json!({
        "platform":"linux", "action":"setup", "dry_run":dry_run,
        "profile":"bubblewrap-tree",
        "config_path":plan.config_path,
        "toolchain":plan.toolchain,
        "toolchain_source":if plan.from_argument {"argument"} else {"rustup default"},
        "session":{"user_id":plan.session.uid, "runtime_dir":plan.session.runtime_dir,
            "scope_launcher":plan.session.systemd_run, "delegated_controllers":plan.session.controllers},
        "folder_fix":match &plan.fix {
            FolderFix::Tighten{from,to} => json!({"path":folder,"mode_before":format!("{from:04o}"),"mode_after":format!("{to:04o}")}),
            _ => Value::Null,
        },
        // `null` = unknown: the existing host file cannot be read before the folder is fixed.
        "keeps_process_limits":if plan.existing_unreadable {Value::Null} else {json!(keeps_limits(plan))},
        "process_limits":{
            "written_by_setup":if plan.existing_unreadable {Value::Null} else {json!(!keeps_limits(plan))},
            "applies_only_if_none_saved":plan.existing_unreadable,
            "limits":match &plan.existing.as_ref().and_then(|c| c.process_limits.clone()) {
                Some(existing) => json!(existing),
                None => json!(linux_coding_limits()),
            }},
        "existing_file_unreadable_until_folder_fixed":plan.existing_unreadable,
        "persisted":[plan.config_path],
    })
}

fn plan_text(plan: &SetupPlan, dry_run: bool) -> String {
    let folder = plan.config_path.parent().unwrap_or(Path::new("."));
    let mut text = format!(
        "Linux process-tree sandbox (bubblewrap in a per-job systemd scope)\n  Toolchain: {} ({})\n  Host file: {}\n  systemd user session: ok (delegated controllers: {})\n",
        plan.toolchain.display(),
        if plan.from_argument {
            "from --toolchain"
        } else {
            "rustup default"
        },
        plan.config_path.display(),
        plan.session.controllers,
    );
    if let Some(line) = fix_text(folder, &plan.fix) {
        text.push_str(&format!("  {line}\n"));
    }
    let coding = limits_line(&linux_coding_limits());
    if plan.existing_unreadable {
        let verb = if dry_run { "would save" } else { "saves" };
        text.push_str(&format!(
            "  The existing host file is read after the folder permissions are fixed: saved process limits in it are kept; if it has none, setup {verb} {coding}.\n"
        ));
    } else if keeps_limits(plan) {
        text.push_str("  Saved process limits are kept untouched.\n");
    } else if dry_run {
        text.push_str(&format!(
            "  Process limits that setup would save (none saved yet): {coding}.\n"
        ));
    } else {
        text.push_str(&format!(
            "  Process limits to save (none saved yet): {coding}.\n"
        ));
    }
    text.push_str(&format!(
        "  The toolchain is mounted read-only at /opt/toolchain; nothing is installed. Only {} is written.\n",
        plan.config_path.display()
    ));
    if dry_run {
        text.push_str("Dry run: nothing was changed.\n");
    }
    text
}

pub async fn setup(args: &SetupArgs, _plain: bool) -> Result<()> {
    let plan = build_plan(args)?;
    let folder = plan
        .config_path
        .parent()
        .unwrap_or(Path::new("."))
        .to_owned();
    if let FolderFix::Refuse(message) = &plan.fix {
        return Err(WorkerError::new("invalid_sandbox_config", message.clone()));
    }
    if args.dry_run {
        if args.json {
            println!("{}", serde_json::to_string_pretty(&plan_json(&plan, true))?);
        } else {
            print!("{}", plan_text(&plan, true));
        }
        return Ok(());
    }
    print!("{}", plan_text(&plan, false));
    // A toolchain named on the command line is explicit consent; a proposal needs --yes.
    if !plan.from_argument && !args.yes {
        return Err(WorkerError::new(
            "invalid_arguments",
            "This is a proposal. Re-run with --yes to save it, or name the toolchain with --toolchain <dir>.",
        ));
    }
    apply_folder_fix(&folder, &plan.fix)?;
    let mut config = match &plan.existing {
        Some(config) => config.clone(),
        None if plan.existing_unreadable => native_host_config::load(&plan.config_path)?,
        None => HostConfig::default(),
    };
    if config.process_limits.is_none() {
        config.process_limits = Some(linux_coding_limits());
    }
    config.linux_process_tree = Some(LinuxProcessTreeConfig {
        toolchain: plan.toolchain.clone(),
        ..Default::default()
    });
    native_host_config::save(&plan.config_path, &config)?;
    // Read it back through the trust check, then run the real probe.
    let saved = native_host_config::load(&plan.config_path)?;
    println!("Saved {}.", plan.config_path.display());
    let sandbox = Sandbox {
        native: NativeSandboxConfig {
            linux_process_tree: saved.linux_process_tree,
            ..Default::default()
        },
        limits: saved.process_limits.unwrap_or_default(),
        ..Default::default()
    };
    match sandbox.doctor().await {
        Ok(report) if report["capabilities"]["process"]["available"] == true => {
            println!("Self-check: ok (cargo --version ran inside the process-tree sandbox).");
        }
        Ok(report) => println!(
            "Self-check failed: {}. The profile is saved; see `ww sandbox doctor`.",
            report["capabilities"]["process"]["error"]["message"]
                .as_str()
                .unwrap_or("process tools are not available")
        ),
        Err(error) => println!("Self-check failed: {}.", error.message),
    }
    println!("Remove it again with `ww sandbox remove`.");
    Ok(())
}

pub async fn remove(args: &RemoveArgs, _plain: bool) -> Result<()> {
    let path = config_path()?;
    let present = path.symlink_metadata().is_ok();
    let config = if present {
        Some(native_host_config::load(&path)?)
    } else {
        None
    };
    let tree = config.as_ref().and_then(|c| c.linux_process_tree.clone());
    let coding = linux_coding_limits();
    let has_limits = config.as_ref().is_some_and(|c| c.process_limits.is_some());
    let limits_from_setup = config
        .as_ref()
        .and_then(|c| c.process_limits.as_ref())
        .is_some_and(|limits| native_host_config::same_limits(limits, &coding));
    let keeps_limits = has_limits && !limits_from_setup;
    let keeps_other = config
        .as_ref()
        .is_some_and(|c| c.windows_process_tree.is_some());
    let deletes_file = tree.is_some() && !keeps_limits && !keeps_other;
    let say = |text: &str| {
        // With --json stdout carries only the JSON document.
        if args.json {
            eprint!("{text}");
        } else {
            print!("{text}");
        }
    };
    let notes = "Nothing else is persisted: job scopes are transient systemd units that end with their job, and the toolchain directory itself is never touched.";
    if args.json && args.dry_run {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "platform":"linux","action":"remove","dry_run":true,
                "config_path":path,"profile_configured":tree.is_some(),
                "toolchain":tree.as_ref().map(|t| &t.toolchain),
                "keeps_process_limits":keeps_limits,"removes_process_limits":limits_from_setup,
                "deletes_file":deletes_file,
                "note":notes}))?
        );
        return Ok(());
    }
    let Some(tree) = tree else {
        say(&format!(
            "The Linux process-tree profile is not configured; nothing to remove.\n{notes}\n"
        ));
        if args.json {
            println!("{}", json!({"removed":false}));
        }
        return Ok(());
    };
    let mut text = format!(
        "Remove the Linux process-tree profile (toolchain {}) from {}.\n",
        tree.toolchain.display(),
        path.display()
    );
    if limits_from_setup {
        text.push_str(
            "The process limits are exactly the ones setup wrote and are removed with it.\n",
        );
    } else if keeps_limits {
        text.push_str("Saved process limits differ from the ones setup writes and are kept.\n");
    }
    text.push_str(if deletes_file {
        "The file is deleted, and its folder when it is empty.\n"
    } else {
        "The file stays because other settings remain in it.\n"
    });
    text.push_str(notes);
    text.push('\n');
    say(&text);
    if args.dry_run {
        say("Dry run: nothing was changed.\n");
        return Ok(());
    }
    if !args.yes {
        require_confirmation_path(false)?;
        if !confirm_to("Remove it?", false)? {
            say("Cancelled; nothing was changed.\n");
            return Ok(());
        }
    }
    native_host_config::remove_linux_process_tree(&path, &coding)?;
    if args.json {
        println!(
            "{}",
            json!({"removed":true,"config_path":path,"file_deleted":deletes_file})
        );
    } else {
        say("Removed.\n");
    }
    Ok(())
}

fn status_json() -> Value {
    let path = config_path().ok();
    let loaded = path
        .as_ref()
        .filter(|p| p.symlink_metadata().is_ok())
        .map(|p| native_host_config::load(p));
    let (config, config_error) = match loaded {
        Some(Ok(config)) => (Some(config), None),
        Some(Err(error)) => (None, Some(error.message)),
        None => (None, None),
    };
    let tree = config.as_ref().and_then(|c| c.linux_process_tree.clone());
    let toolchain = tree.as_ref().map(|t| check_linux_toolchain(&t.toolchain));
    let session = LinuxSession::check(&tree.clone().unwrap_or_default());
    json!({
        "platform":"linux",
        "profile":"bubblewrap-tree",
        "configured":tree.is_some(),
        "config_path":path,
        "config_present":path.as_ref().is_some_and(|p| p.symlink_metadata().is_ok()),
        "config_error":config_error,
        "toolchain":tree.as_ref().map(|t| &t.toolchain),
        "toolchain_ok":toolchain.as_ref().map(Result::is_ok),
        "toolchain_error":toolchain.as_ref().and_then(|r| r.as_ref().err()).map(|e| e.message.clone()),
        "cgroup_v2":Path::new(CGROUP_CONTROLLERS).is_file(),
        "session_ok":session.is_ok(),
        "session":session.as_ref().ok().map(|s| json!({"user_id":s.uid,"runtime_dir":s.runtime_dir,
            "scope_launcher":s.systemd_run,"delegated_controllers":s.controllers})),
        "session_error":session.as_ref().err().map(|e| e.message.clone()),
        "persisted":"only the host file above; job scopes are transient",
    })
}

fn status_text(status: &Value) -> String {
    let yes = |key: &str| status[key] == true;
    let mut text = String::from("Linux process-tree sandbox\n");
    text.push_str(&format!(
        "  Profile: {}\n",
        if yes("configured") {
            "selected (bubblewrap in a per-job systemd scope)"
        } else {
            "not selected (default bubblewrap profile); set it up with `ww sandbox setup`"
        }
    ));
    text.push_str(&format!(
        "  Host file: {} ({})\n",
        status["config_path"].as_str().unwrap_or("unknown"),
        if yes("config_present") {
            "present"
        } else {
            "absent"
        }
    ));
    if let Some(error) = status["config_error"].as_str() {
        text.push_str(&format!("  Host file problem: {error}\n"));
    }
    if let Some(toolchain) = status["toolchain"].as_str() {
        text.push_str(&format!("  Toolchain: {toolchain} - "));
        match status["toolchain_error"].as_str() {
            Some(error) => text.push_str(&format!("PROBLEM: {error}\n")),
            None => text.push_str("ok\n"),
        }
    }
    text.push_str(&format!(
        "  cgroup v2: {}\n",
        if yes("cgroup_v2") {
            "mounted"
        } else {
            "NOT mounted"
        }
    ));
    match status["session_error"].as_str() {
        Some(error) => text.push_str(&format!("  systemd user session: PROBLEM: {error}\n")),
        None => text.push_str(&format!(
            "  systemd user session: ok (delegated controllers: {})\n",
            status["session"]["delegated_controllers"]
                .as_str()
                .unwrap_or("")
        )),
    }
    text.push_str(
        "  Nothing else is persisted; job scopes are transient and end with their job.\n",
    );
    text
}

pub async fn status(args: &StatusArgs, _plain: bool) -> Result<()> {
    let status = status_json();
    if args.json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        print!("{}", status_text(&status));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path, bits: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
    }

    #[test]
    fn a_group_writable_folder_of_ours_is_tightened() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("werkworker");
        std::fs::create_dir(&folder).unwrap();
        mode(&folder, 0o775);
        let fix = plan_folder_fix(&folder, euid()).unwrap();
        assert_eq!(
            fix,
            FolderFix::Tighten {
                from: 0o775,
                to: 0o755
            }
        );
        assert!(fix_text(&folder, &fix).unwrap().contains("0775"));
        apply_folder_fix(&folder, &fix).unwrap();
        let after = std::fs::metadata(&folder).unwrap().permissions().mode() & 0o777;
        assert_eq!(after, 0o755);
        assert_eq!(plan_folder_fix(&folder, euid()).unwrap(), FolderFix::Fine);
        // Other-writable too.
        mode(&folder, 0o757);
        assert_eq!(
            plan_folder_fix(&folder, euid()).unwrap(),
            FolderFix::Tighten {
                from: 0o757,
                to: 0o755
            }
        );
    }

    #[test]
    fn a_missing_folder_is_fine_and_a_foreign_writable_one_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            plan_folder_fix(&dir.path().join("absent"), euid()).unwrap(),
            FolderFix::Fine
        );
        let folder = dir.path().join("werkworker");
        std::fs::create_dir(&folder).unwrap();
        mode(&folder, 0o775);
        // Pretend to be another user: the folder is not ours, so it is never changed.
        let fix = plan_folder_fix(&folder, euid().wrapping_add(5)).unwrap();
        assert!(matches!(fix, FolderFix::Refuse(_)), "{fix:?}");
        let error = apply_folder_fix(&folder, &fix).unwrap_err();
        assert_eq!(error.code, "invalid_sandbox_config");
        let after = std::fs::metadata(&folder).unwrap().permissions().mode() & 0o777;
        assert_eq!(after, 0o775);
        // Not writable by others: nothing to refuse even when foreign.
        mode(&folder, 0o755);
        assert_eq!(
            plan_folder_fix(&folder, euid().wrapping_add(5)).unwrap(),
            FolderFix::Fine
        );
    }

    #[test]
    fn the_default_toolchain_comes_from_rustup_files_only() {
        let home = tempfile::tempdir().unwrap();
        let rustup = home.path().join(".rustup");
        let toolchains = rustup.join("toolchains");
        std::fs::create_dir_all(toolchains.join("stable-x86_64-unknown-linux-gnu")).unwrap();
        std::fs::create_dir_all(toolchains.join("1.72.0-x86_64-unknown-linux-gnu")).unwrap();
        let home_os = Some(home.path().as_os_str().to_owned());
        // Two toolchains and no setting: no guess.
        assert_eq!(default_toolchain(None, home_os.clone()), None);
        std::fs::write(
            rustup.join("settings.toml"),
            "version = \"12\"\ndefault_toolchain = \"stable-x86_64-unknown-linux-gnu\"\n",
        )
        .unwrap();
        assert_eq!(
            default_toolchain(None, home_os.clone()),
            Some(toolchains.join("stable-x86_64-unknown-linux-gnu"))
        );
        // A channel name resolves by its prefix.
        std::fs::write(
            rustup.join("settings.toml"),
            "default_toolchain = \"1.72.0\"\n",
        )
        .unwrap();
        assert_eq!(
            default_toolchain(None, home_os.clone()),
            Some(toolchains.join("1.72.0-x86_64-unknown-linux-gnu"))
        );
        // RUSTUP_HOME wins over HOME.
        assert_eq!(
            default_toolchain(Some(home.path().join("elsewhere").into()), home_os),
            None
        );
    }

    #[test]
    fn coding_limits_fit_cargo_and_survive_a_save_round_trip() {
        let limits = linux_coding_limits();
        assert_eq!(
            (
                limits.timeout_ms,
                limits.memory_bytes,
                limits.cpu_seconds,
                limits.processes
            ),
            (300_000, 8 << 30, 600, 512)
        );
        assert!(limits_line(&limits).contains("512 tasks"));
        // What setup writes is recognised again after it went through the file.
        let reloaded: ProcessLimits =
            serde_json::from_str(&serde_json::to_string(&limits).unwrap()).unwrap();
        assert!(native_host_config::same_limits(&reloaded, &limits));
        let edited = ProcessLimits {
            processes: 513,
            ..limits
        };
        assert!(!native_host_config::same_limits(&edited, &reloaded));
    }

    #[test]
    fn status_text_reports_problems_plainly() {
        let status = json!({"configured":true,"config_path":"/h/.config/werkworker/native-sandbox.json",
            "config_present":true,"toolchain":"/t","toolchain_error":"bin/cargo is missing",
            "cgroup_v2":true,"session_error":"the user bus is not running"});
        let text = status_text(&status);
        assert!(text.contains("selected"), "{text}");
        assert!(text.contains("PROBLEM: bin/cargo is missing"), "{text}");
        assert!(
            text.contains("systemd user session: PROBLEM: the user bus"),
            "{text}"
        );
        let none = status_text(&json!({"configured":false,"cgroup_v2":false,
            "session":{"delegated_controllers":"memory pids"}}));
        assert!(none.contains("not selected"), "{none}");
        assert!(none.contains("NOT mounted"), "{none}");
        assert!(
            none.contains("delegated controllers: memory pids"),
            "{none}"
        );
    }

    fn dummy_plan(existing: Option<HostConfig>, existing_unreadable: bool) -> SetupPlan {
        SetupPlan {
            config_path: PathBuf::from("/h/.config/werkworker/native-sandbox.json"),
            toolchain: PathBuf::from("/t"),
            from_argument: true,
            session: LinuxSession {
                uid: 1000,
                runtime_dir: PathBuf::from("/run/user/1000"),
                systemd_run: PathBuf::from("/usr/bin/systemd-run"),
                controllers: "memory pids".to_owned(),
                oom_policy_continue: false,
            },
            fix: FolderFix::Fine,
            existing,
            existing_unreadable,
        }
    }

    #[test]
    fn the_preview_speaks_in_the_future_tense() {
        let plan = dummy_plan(None, false);
        let text = plan_text(&plan, false);
        assert!(
            text.contains("Process limits to save (none saved yet): "),
            "{text}"
        );
        assert!(!text.contains("limits written"), "{text}");
        let dry = plan_text(&plan, true);
        assert!(
            dry.contains("Process limits that setup would save (none saved yet): "),
            "{dry}"
        );
        assert!(dry.contains("Dry run: nothing was changed."), "{dry}");
        let json = plan_json(&plan, false);
        assert_eq!(json["keeps_process_limits"], false);
        assert_eq!(json["process_limits"]["written_by_setup"], true);
        assert_eq!(json["process_limits"]["applies_only_if_none_saved"], false);
    }

    #[test]
    fn saved_limits_are_announced_as_kept() {
        let config = HostConfig {
            process_limits: Some(ProcessLimits {
                processes: 7,
                ..linux_coding_limits()
            }),
            ..Default::default()
        };
        let plan = dummy_plan(Some(config), false);
        let text = plan_text(&plan, false);
        assert!(
            text.contains("Saved process limits are kept untouched."),
            "{text}"
        );
        assert!(!text.contains("to save"), "{text}");
        let json = plan_json(&plan, true);
        assert_eq!(json["keeps_process_limits"], true);
        assert_eq!(json["process_limits"]["written_by_setup"], false);
        assert_eq!(json["process_limits"]["limits"]["processes"], 7);
    }

    #[test]
    fn an_unreadable_host_file_leaves_the_limits_open() {
        let plan = dummy_plan(None, true);
        let text = plan_text(&plan, false);
        assert!(
            text.contains("saved process limits in it are kept; if it has none, setup saves"),
            "{text}"
        );
        assert!(text.contains("512 tasks"), "{text}");
        assert!(!text.contains("none saved yet"), "{text}");
        let dry = plan_text(&plan, true);
        assert!(dry.contains("if it has none, setup would save"), "{dry}");
        let json = plan_json(&plan, true);
        assert!(json["keeps_process_limits"].is_null());
        assert!(json["process_limits"]["written_by_setup"].is_null());
        assert_eq!(json["process_limits"]["applies_only_if_none_saved"], true);
        assert_eq!(json["process_limits"]["limits"]["processes"], 512);
        assert_eq!(json["existing_file_unreadable_until_folder_fixed"], true);
    }
}
