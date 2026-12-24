//! `ww sandbox setup | remove | status` for the macOS process-tree profile (`seatbelt-tree`).
//!
//! The profile needs no installation: it is the entry `macos_process_tree` (toolchain and
//! developer directory) plus the two top-level acceptances `macos_path_based_workspace` and
//! `macos_system_task_access` in the trusted host file `native-sandbox.json` (design sections
//! 12 and 13). Jobs leave nothing behind when they end; a host that died can leave orphaned job
//! directories (and, in rare cases, processes) that `status` lists and `remove` ends and
//! deletes after confirmation. Setup validates the profile exactly as every launch does before
//! it writes anything, and writes only with `--yes`. It never runs `xcode-select -s` and
//! changes no system setting.
//!
//! Output is plain text like the Linux counterpart; no colour is defined here.
use crate::cli_sandbox_setup::{
    RemoveArgs, SetupArgs, StatusArgs, confirm_to, require_confirmation_path,
};
use serde_json::{Value, json};
use std::path::PathBuf;
use werk_worker::{
    Result, WorkerError,
    native_host_config::{self, HostConfig},
    runtime::{
        MacosProcessTreeConfig, MacosTreeOrphan, MacosTreeOrphanOutcome, MacosTreeProfileCheck,
        ProcessLimits, Sandbox, check_macos_tree_profile_scratch, list_macos_tree_orphans_in,
        macos_membership_available, remove_macos_tree_orphan_in,
    },
};

const PROFILE: &str = "seatbelt-tree";

/// Limits `ww sandbox setup` writes when the host file has none (design 6.4, D6): sized for
/// real Cargo builds. `processes` counts processes of the user, not threads, and is the budget
/// on top of what the user already runs. They apply only to tree runs (D12).
pub(crate) fn macos_coding_limits() -> ProcessLimits {
    ProcessLimits {
        timeout_ms: 300_000,
        output_bytes: 1_048_576,
        memory_bytes: 8 * 1024 * 1024 * 1024,
        cpu_seconds: 600,
        processes: 128,
        browser_processes: 512,
        ..ProcessLimits::default()
    }
}

fn limits_line(limits: &ProcessLimits) -> String {
    format!(
        "{} s timeout, {} GiB memory for the whole tree, {} s CPU, {} processes",
        limits.timeout_ms / 1000,
        limits.memory_bytes >> 30,
        limits.cpu_seconds,
        limits.processes
    )
}

const PATH_BASED_MEANING: &str = "macos_path_based_workspace = true: the workspace is bound by path, not by inode; Seatbelt cannot protect it against a hostile external rename of a workspace folder (use it only for workspaces without hostile local renamers)";
const TASK_ACCESS_MEANING: &str = "macos_system_task_access = true: the sandbox keeps an inherited system taskgated send right that the launcher verified; it permits user-space access to that one system service, not arbitrary Mach ports";

/// Validation of a profile with the given acceptances (path-based workspace, system task access).
type Validator = fn(&MacosProcessTreeConfig, bool, bool) -> Result<MacosTreeProfileCheck>;

/// The real validation (against a private scratch workspace, never the current folder).
fn real_validator(
    config: &MacosProcessTreeConfig,
    path_based_workspace: bool,
    system_task_access: bool,
) -> Result<MacosTreeProfileCheck> {
    check_macos_tree_profile_scratch(config, path_based_workspace, system_task_access)
}

/// Everything the commands read from the environment, so tests can point them at temp dirs.
struct Ctx {
    config_path: PathBuf,
    /// The user temporary directory that holds `werk_tree`.
    base: PathBuf,
    rustup_home: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
    /// What `xcode-select -p` prints (read only).
    active_developer_dir: Option<PathBuf>,
    validate: Validator,
}

impl Ctx {
    fn from_env() -> Result<Self> {
        let config_path = native_host_config::default_path().ok_or_else(|| {
            WorkerError::new(
                "invalid_sandbox_config",
                "No absolute XDG_CONFIG_HOME or HOME (relative values are ignored); cannot locate the host configuration",
            )
        })?;
        // The tree area of `ww sandbox` (and `ww tmp`): test builds may move it with
        // `WW_TEST_TREE_TEMP_DIR` (see `tree_base`).
        let base = crate::cli_cleanup::tree_base()?;
        Ok(Self {
            config_path,
            base,
            rustup_home: std::env::var_os("RUSTUP_HOME"),
            home: std::env::var_os("HOME"),
            active_developer_dir: active_developer_dir(),
            validate: real_validator,
        })
    }
}

/// The active developer directory exactly as `xcode-select -p` prints it. That command only
/// reads; `xcode-select -s` (which changes the system) is never run.
fn active_developer_dir() -> Option<PathBuf> {
    let output = std::process::Command::new("/usr/bin/xcode-select")
        .arg("-p")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim_end_matches('\n');
    (!text.is_empty()).then(|| PathBuf::from(text))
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

// What setup must do about the folder tree of the host file (the file is only trusted when
// nothing in the anchor tree is writable by group or others) is the one function of the
// trusted-file rule, shared with the Linux setup (design D-H8).
use native_host_config::{FolderFix, apply_folder_fix, fix_json, fix_text, plan_folder_fix};

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

// ---------------------------------------------------------------------------------------
// setup
// ---------------------------------------------------------------------------------------

struct SetupPlan {
    config_path: PathBuf,
    tree: MacosProcessTreeConfig,
    toolchain_from_argument: bool,
    developer_dir_from_argument: bool,
    check: MacosTreeProfileCheck,
    /// The validated canonical `--toolchain-dir` list; `None` keeps the saved list.
    toolchain_dirs: Option<Vec<PathBuf>>,
    fix: FolderFix,
    existing: Option<HostConfig>,
    existing_unreadable: bool,
}

const TOOLCHAIN_DIRS_MEANING: &str = "macos_toolchain_dirs: each directory (and everything below it) becomes readable and executable inside the process-tree sandbox; it widens the read/exec surface and is never implied";

fn build_plan(ctx: &Ctx, args: &SetupArgs) -> Result<SetupPlan> {
    let toolchain = match &args.toolchain {
        Some(path) => path.clone(),
        None => default_toolchain(ctx.rustup_home.clone(), ctx.home.clone()).ok_or_else(|| {
            WorkerError::new(
                "invalid_arguments",
                "No default Rust toolchain found in $RUSTUP_HOME or ~/.rustup; pass --toolchain <dir>",
            )
        })?,
    };
    let developer_dir = match &args.developer_dir {
        Some(path) => path.clone(),
        None => ctx.active_developer_dir.clone().ok_or_else(|| {
            WorkerError::new(
                "invalid_arguments",
                "`xcode-select -p` names no developer directory; install Xcode or the command line tools, or pass --developer-dir <dir>",
            )
        })?,
    };
    let tree = MacosProcessTreeConfig {
        toolchain,
        developer_dir,
        supervisor: None,
    };
    // Fail closed before anything is written: the same validation as every config load.
    let toolchain_dirs = if args.toolchain_dirs.is_empty() {
        None
    } else {
        let home = ctx.home.as_ref().map(PathBuf::from);
        Some(
            werk_worker::runtime::toolchain_dirs::validate_in(
                &args.toolchain_dirs,
                home.as_deref(),
            )
            .map_err(|error| WorkerError::new("invalid_arguments", error.message))?,
        )
    };
    if let Some(dirs) = &toolchain_dirs {
        // Compared canonically, like the directories themselves (the base may be a link).
        let base = std::fs::canonicalize(&ctx.base).unwrap_or_else(|_| ctx.base.clone());
        let area = base.join("werk_tree");
        werk_worker::runtime::toolchain_dirs::check_against_areas(dirs, &[&area])
            .map_err(|error| WorkerError::new("invalid_arguments", error.message))?;
    }
    // The same checks as every launch; a profile that would not start is never saved.
    let check = (ctx.validate)(&tree, true, true)?;
    // The anchor is the real one for the default host file, else the folder of the file given.
    let folder = werk_worker::user_dirs::anchor_for(&ctx.config_path);
    // Setup changes the mode of folders only. A host file that fails the rule is refused by the
    // plan itself, so a load error below can only be about the folders (design hard-3c C1).
    let fix = plan_folder_fix(&folder, &ctx.config_path, euid())?;
    let (existing, existing_unreadable) = if native_host_config::exists(&ctx.config_path)? {
        // A new --toolchain-dir list replaces the saved one, so a saved list that has become
        // invalid (a vanished directory) must not block it; only the new list is validated.
        let loaded = if toolchain_dirs.is_some() {
            native_host_config::load_unvalidated(&ctx.config_path)
        } else {
            native_host_config::load(&ctx.config_path)
        };
        match loaded {
            Ok(config) => (Some(config), false),
            // The host file passed its own check (a failing one is a `Refuse`); it is not
            // trusted yet only because of a folder that setup is about to tighten.
            Err(_) if fix.tightens_folders() => (None, true),
            Err(error) => return Err(error),
        }
    } else {
        (None, false)
    };
    Ok(SetupPlan {
        config_path: ctx.config_path.clone(),
        tree,
        toolchain_from_argument: args.toolchain.is_some(),
        developer_dir_from_argument: args.developer_dir.is_some(),
        check,
        toolchain_dirs,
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

/// The list the file will hold: the new one, else what is saved.
fn effective_toolchain_dirs(plan: &SetupPlan) -> Vec<PathBuf> {
    plan.toolchain_dirs.clone().unwrap_or_else(|| {
        plan.existing
            .as_ref()
            .map(|config| config.macos_toolchain_dirs.clone())
            .unwrap_or_default()
    })
}

/// The file setup would write; `None` while the existing file cannot be read yet (its folder
/// is fixed first).
fn resulting_config(plan: &SetupPlan) -> Option<HostConfig> {
    if plan.existing_unreadable {
        return None;
    }
    let mut config = plan.existing.clone().unwrap_or_default();
    if config.process_limits.is_none() {
        config.process_limits = Some(macos_coding_limits());
    }
    config.macos_process_tree = Some(plan.tree.clone());
    config.macos_path_based_workspace = true;
    config.macos_system_task_access = true;
    if let Some(dirs) = &plan.toolchain_dirs {
        config.macos_toolchain_dirs = dirs.clone();
    }
    Some(config)
}

fn plan_json(plan: &SetupPlan, dry_run: bool) -> Value {
    let folder = werk_worker::user_dirs::anchor_for(&plan.config_path);
    let folder = folder.as_path();
    json!({
        "platform":"macos", "action":"setup", "dry_run":dry_run,
        "profile":PROFILE,
        "config_path":plan.config_path,
        "toolchain":plan.tree.toolchain,
        "toolchain_source":if plan.toolchain_from_argument {"argument"} else {"rustup default"},
        "developer_dir":plan.tree.developer_dir,
        "developer_dir_source":if plan.developer_dir_from_argument {"argument"} else {"xcode-select -p"},
        "sdk_root":plan.check.sdk_root,
        "supervisor":plan.check.helper,
        "validation":"ok",
        "acceptances":{
            "macos_path_based_workspace":{"value":true,"meaning":PATH_BASED_MEANING},
            "macos_system_task_access":{"value":true,"meaning":TASK_ACCESS_MEANING},
            "apply_to":"every run that uses this host file, also single-process runs (same meaning)",
        },
        "toolchain_dirs":{
            "value":effective_toolchain_dirs(plan),
            "source":if plan.toolchain_dirs.is_some() {"argument (replaces the saved list)"} else {"saved list kept"},
            "meaning":TOOLCHAIN_DIRS_MEANING,
        },
        "folder_fix":fix_json(folder, &plan.fix),
        // `null` = unknown: the existing host file cannot be read before the folder is fixed.
        "keeps_process_limits":if plan.existing_unreadable {Value::Null} else {json!(keeps_limits(plan))},
        "process_limits":{
            "written_by_setup":if plan.existing_unreadable {Value::Null} else {json!(!keeps_limits(plan))},
            "applies_only_if_none_saved":plan.existing_unreadable,
            "applies_to":"process-tree runs only; single-process runs keep --process-limits or the built-in defaults",
            "limits":match &plan.existing.as_ref().and_then(|c| c.process_limits.clone()) {
                Some(existing) => json!(existing),
                None => json!(macos_coding_limits()),
            }},
        "existing_file_unreadable_until_folder_fixed":plan.existing_unreadable,
        // Exactly the content that would be written (null while it depends on the unreadable
        // existing file).
        "would_write":resulting_config(plan),
        "persisted":[plan.config_path],
        "never":["xcode-select -s", "launch agents", "system settings"],
    })
}

fn plan_text(plan: &SetupPlan, dry_run: bool) -> String {
    let folder = werk_worker::user_dirs::anchor_for(&plan.config_path);
    let folder = folder.as_path();
    let mut text = format!(
        "macOS process-tree sandbox (Seatbelt fingerprint; a whole program tree per run)\n  Toolchain: {} ({})\n  Developer directory: {} ({}; never changed by ww)\n  SDK: {}\n  Supervisor helper: {}\n  Host file: {}\n  Validation: ok (the same checks as every launch)\n",
        plan.tree.toolchain.display(),
        if plan.toolchain_from_argument {
            "from --toolchain"
        } else {
            "rustup default"
        },
        plan.tree.developer_dir.display(),
        if plan.developer_dir_from_argument {
            "from --developer-dir"
        } else {
            "xcode-select -p"
        },
        plan.check.sdk_root.display(),
        plan.check.helper.display(),
        plan.config_path.display(),
    );
    text.push_str("  Acceptances written to the host file (both are required):\n");
    text.push_str(&format!("    {PATH_BASED_MEANING}\n"));
    text.push_str(&format!("    {TASK_ACCESS_MEANING}\n"));
    text.push_str(
        "    They are top-level keys of the host file and also apply to single-process runs that use it.\n",
    );
    let dirs = effective_toolchain_dirs(plan);
    if !dirs.is_empty() {
        text.push_str(&format!(
            "  Toolchain directories ({}; read and exec inside the sandbox, nothing else):\n",
            if plan.toolchain_dirs.is_some() {
                "from --toolchain-dir, replaces the saved list"
            } else {
                "saved list kept"
            }
        ));
        for dir in &dirs {
            text.push_str(&format!("    {}\n", dir.display()));
        }
        text.push_str(&format!("    {TOOLCHAIN_DIRS_MEANING}\n"));
    }
    if let Some(line) = fix_text(folder, &plan.fix) {
        text.push_str(&format!("  {line}\n"));
    }
    let coding = limits_line(&macos_coding_limits());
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
    text.push_str(
        "  Saved process limits apply only to process-tree runs; single-process runs keep --process-limits or the built-in defaults.\n",
    );
    text.push_str(&format!(
        "  Nothing is installed and no system setting changes. Setup writes {} and changes the mode of the folders listed above (if any); nothing else.\n",
        plan.config_path.display()
    ));
    if dry_run {
        text.push_str("Dry run: nothing was changed.\n");
    }
    text
}

/// Write the host file (after fixing its folder). Returns what was saved, read back through
/// the trust check.
fn apply_setup(plan: &SetupPlan) -> Result<HostConfig> {
    let folder = werk_worker::user_dirs::anchor_for(&plan.config_path);
    if let FolderFix::Refuse(message) = &plan.fix {
        return Err(WorkerError::new("invalid_sandbox_config", message.clone()));
    }
    apply_folder_fix(&folder, &plan.fix)?;
    let mut config = match &plan.existing {
        Some(config) => config.clone(),
        None if plan.existing_unreadable => native_host_config::load(&plan.config_path)?,
        None => HostConfig::default(),
    };
    if config.process_limits.is_none() {
        config.process_limits = Some(macos_coding_limits());
    }
    config.macos_process_tree = Some(plan.tree.clone());
    config.macos_path_based_workspace = true;
    config.macos_system_task_access = true;
    if let Some(dirs) = &plan.toolchain_dirs {
        config.macos_toolchain_dirs = dirs.clone();
    }
    native_host_config::save(&plan.config_path, &config)?;
    native_host_config::load(&plan.config_path)
}

pub async fn setup(args: &SetupArgs, _plain: bool) -> Result<()> {
    let ctx = Ctx::from_env()?;
    let plan = build_plan(&ctx, args)?;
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
    if !args.yes {
        return Err(WorkerError::new(
            "invalid_arguments",
            "Nothing was written. Re-run with --yes to save this profile and both acceptances, or with --dry-run to preview it.",
        ));
    }
    let saved = apply_setup(&plan)?;
    println!("Saved {}.", plan.config_path.display());
    let sandbox = Sandbox {
        native: saved.native_sandbox(),
        limits: saved
            .limits_for(saved.macos_process_tree.is_some())
            .unwrap_or_default(),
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

// ---------------------------------------------------------------------------------------
// orphans (shared by status and remove)
// ---------------------------------------------------------------------------------------

fn orphan_line(orphan: &MacosTreeOrphan) -> String {
    let kind = if orphan.stray_private {
        "stray private directory"
    } else {
        "job directory"
    };
    let mut line = format!("{} ({kind}", orphan.path.display());
    if !orphan.stray_private && !orphan.fingerprint {
        line.push_str("; fingerprint files missing, processes cannot be matched");
    }
    line.push(')');
    if let Some(error) = &orphan.process_scan_error {
        line.push_str(&format!(": PROBLEM: processes cannot be searched: {error}"));
    } else if orphan.processes.is_empty() {
        line.push_str(": no process matches it");
    } else {
        let pids: Vec<String> = orphan
            .processes
            .iter()
            .map(|process| process.pid.to_string())
            .collect();
        line.push_str(&format!(
            ": {} process(es) still match its fingerprint (PID {})",
            orphan.processes.len(),
            pids.join(", ")
        ));
    }
    line
}

// ---------------------------------------------------------------------------------------
// remove
// ---------------------------------------------------------------------------------------

struct RemovePlan {
    config_path: PathBuf,
    config: Option<HostConfig>,
    orphans: Vec<MacosTreeOrphan>,
    orphans_error: Option<String>,
    keeps_limits: bool,
    limits_from_setup: bool,
    keeps_other: bool,
}

impl RemovePlan {
    fn tree(&self) -> Option<&MacosProcessTreeConfig> {
        self.config.as_ref()?.macos_process_tree.as_ref()
    }

    fn deletes_file(&self) -> bool {
        self.tree().is_some() && !self.keeps_limits && !self.keeps_other
    }

    fn has_work(&self) -> bool {
        self.tree().is_some() || !self.orphans.is_empty()
    }
}

fn plan_remove(ctx: &Ctx) -> Result<RemovePlan> {
    let present = native_host_config::exists(&ctx.config_path)?;
    let config = if present {
        // Unvalidated: a saved directory that vanished must not block its own removal.
        Some(native_host_config::load_unvalidated(&ctx.config_path)?)
    } else {
        None
    };
    let coding = macos_coding_limits();
    let has_limits = config.as_ref().is_some_and(|c| c.process_limits.is_some());
    let limits_from_setup = config
        .as_ref()
        .and_then(|c| c.process_limits.as_ref())
        .is_some_and(|limits| native_host_config::same_limits(limits, &coding));
    let keeps_other = config
        .as_ref()
        .is_some_and(|c| c.windows_process_tree.is_some() || c.linux_process_tree.is_some());
    let (orphans, orphans_error) = match list_macos_tree_orphans_in(&ctx.base) {
        Ok(orphans) => (orphans, None),
        Err(error) => (Vec::new(), Some(error.message)),
    };
    Ok(RemovePlan {
        config_path: ctx.config_path.clone(),
        config,
        orphans,
        orphans_error,
        keeps_limits: has_limits && !limits_from_setup,
        limits_from_setup,
        keeps_other,
    })
}

const REMOVE_NOTES: &str = "Nothing else is persisted: jobs leave nothing behind when they end, and the toolchain and developer directories themselves are never touched.";

fn remove_text(plan: &RemovePlan) -> String {
    let mut text = String::new();
    match plan.tree() {
        Some(tree) => {
            text.push_str(&format!(
                "Remove the macOS process-tree profile (toolchain {}, developer directory {}) from {}.\n",
                tree.toolchain.display(),
                tree.developer_dir.display(),
                plan.config_path.display()
            ));
            text.push_str(
                "The two acceptances macos_path_based_workspace and macos_system_task_access are set to false (removed from the file) with it.\n",
            );
            if let Some(dirs) = plan.config.as_ref().map(|c| &c.macos_toolchain_dirs)
                && !dirs.is_empty()
            {
                text.push_str(&format!(
                    "The {} saved toolchain director{} (macos_toolchain_dirs) are removed from the file with it; the directories themselves are never touched:\n",
                    dirs.len(),
                    if dirs.len() == 1 { "y" } else { "ies" }
                ));
                for dir in dirs {
                    text.push_str(&format!("  {}\n", dir.display()));
                }
            }
            if plan.limits_from_setup {
                text.push_str(
                    "The process limits are exactly the ones setup wrote and are removed with it.\n",
                );
            } else if plan.keeps_limits {
                text.push_str(
                    "Saved process limits differ from the ones setup writes and are kept.\n",
                );
            }
            text.push_str(if plan.deletes_file() {
                "The file is deleted, and its folder when it is empty.\n"
            } else {
                "The file stays because other settings remain in it.\n"
            });
        }
        None => {
            text.push_str("The macOS process-tree profile is not configured in the host file.\n")
        }
    }
    match (&plan.orphans_error, plan.orphans.is_empty()) {
        (Some(error), _) => text.push_str(&format!(
            "Orphaned job directories could not be listed: {error}\n"
        )),
        (None, true) => text.push_str("No orphaned job directories.\n"),
        (None, false) => {
            text.push_str(
                "Orphaned job directories (no live job holds their lock). Confirming ends the processes that still match their fingerprint (stop, re-check, kill; never a process group) and deletes each directory by its literal path:\n",
            );
            for orphan in &plan.orphans {
                text.push_str(&format!("  {}\n", orphan_line(orphan)));
            }
        }
    }
    text.push_str(REMOVE_NOTES);
    text.push('\n');
    text
}

fn remove_json(plan: &RemovePlan, dry_run: bool) -> Value {
    json!({
        "platform":"macos","action":"remove","dry_run":dry_run,
        "config_path":plan.config_path,
        "profile_configured":plan.tree().is_some(),
        "toolchain":plan.tree().map(|t| &t.toolchain),
        "developer_dir":plan.tree().map(|t| &t.developer_dir),
        "clears_acceptances":plan.tree().is_some(),
        "removes_toolchain_dirs":plan.config.as_ref().filter(|_| plan.tree().is_some()).map(|c| c.macos_toolchain_dirs.clone()).unwrap_or_default(),
        "keeps_process_limits":plan.keeps_limits,
        "removes_process_limits":plan.limits_from_setup && plan.tree().is_some(),
        "deletes_file":plan.deletes_file(),
        "orphans":plan.orphans,
        "orphans_error":plan.orphans_error,
        "note":REMOVE_NOTES,
    })
}

/// What `execute_remove` did. Nothing aborts it: every entry has its own outcome.
struct RemoveResult {
    profile_removed: bool,
    file_deleted: bool,
    /// Why the profile entry could not be removed.
    profile_error: Option<String>,
    orphans: Vec<MacosTreeOrphanOutcome>,
}

impl RemoveResult {
    fn failed(&self) -> bool {
        self.profile_error.is_some() || self.orphans.iter().any(|outcome| !outcome.removed)
    }
}

/// Orphans first, then the profile entry: when something fails the host file still names the
/// profile, so `ww sandbox remove` can be run again to finish. An error for one entry never
/// stops the others, and nothing is deleted for a name that is not a job entry (the listing
/// never offers one, and the removal refuses it by name).
fn execute_remove(ctx: &Ctx, plan: &RemovePlan) -> RemoveResult {
    let mut result = RemoveResult {
        profile_removed: false,
        file_deleted: false,
        profile_error: None,
        orphans: Vec::new(),
    };
    for orphan in &plan.orphans {
        // Each entry is re-checked at this moment: a lock taken since, or a process that no
        // longer matches, is respected.
        let outcome = match remove_macos_tree_orphan_in(&ctx.base, &orphan.path) {
            Ok(outcome) => outcome,
            Err(error) => MacosTreeOrphanOutcome {
                path: orphan.path.clone(),
                note: Some(error.message),
                ..Default::default()
            },
        };
        result.orphans.push(outcome);
    }
    if plan.tree().is_some() {
        match native_host_config::remove_macos_process_tree(
            &ctx.config_path,
            &macos_coding_limits(),
        ) {
            Ok(deleted) => {
                result.profile_removed = true;
                result.file_deleted = deleted;
            }
            Err(error) => result.profile_error = Some(error.message),
        }
    }
    result
}

fn outcome_line(outcome: &MacosTreeOrphanOutcome) -> String {
    let mut line = format!(
        "{}: {}",
        outcome.path.display(),
        if outcome.removed {
            "deleted"
        } else {
            "not deleted"
        }
    );
    if !outcome.ended.is_empty() {
        line.push_str(&format!(", {} process(es) ended", outcome.ended.len()));
    }
    if !outcome.remaining.is_empty() {
        line.push_str(&format!(
            ", {} process(es) still alive",
            outcome.remaining.len()
        ));
    }
    if let Some(note) = &outcome.note {
        line.push_str(&format!(" ({note})"));
    }
    line
}

pub async fn remove(args: &RemoveArgs, _plain: bool) -> Result<()> {
    remove_with(&Ctx::from_env()?, args)
}

fn remove_with(ctx: &Ctx, args: &RemoveArgs) -> Result<()> {
    let plan = plan_remove(ctx)?;
    let say = |text: &str| {
        // With --json stdout carries only the JSON document.
        if args.json {
            eprint!("{text}");
        } else {
            print!("{text}");
        }
    };
    if args.json && args.dry_run {
        println!(
            "{}",
            serde_json::to_string_pretty(&remove_json(&plan, true))?
        );
        return Ok(());
    }
    say(&remove_text(&plan));
    if !plan.has_work() {
        if args.json {
            println!("{}", json!({"removed":false}));
        }
        return Ok(());
    }
    if args.dry_run {
        say("Dry run: nothing was changed.\n");
        return Ok(());
    }
    if !args.yes {
        require_confirmation_path(false)?;
        if !confirm_to("Remove it?", args.json)? {
            say("Cancelled; nothing was changed.\n");
            return Ok(());
        }
    }
    let result = execute_remove(ctx, &plan);
    for outcome in &result.orphans {
        say(&format!("{}\n", outcome_line(outcome)));
    }
    if let Some(error) = &result.profile_error {
        say(&format!(
            "{}: the profile entry was NOT removed: {error}\n",
            plan.config_path.display()
        ));
    }
    if args.json {
        println!(
            "{}",
            json!({
                "removed":result.profile_removed || result.orphans.iter().any(|o| o.removed),
                "profile_removed":result.profile_removed,
                "config_path":plan.config_path,
                "file_deleted":result.file_deleted,
                "profile_error":result.profile_error,
                "orphans":result.orphans,
            })
        );
    } else if !result.failed() {
        say("Removed.\n");
    }
    if result.failed() {
        return Err(WorkerError::new(
            "cleanup_blocked",
            "Some entries were not removed; see the lines above (`ww sandbox status` lists what is left, and `ww sandbox remove` can be run again)",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// status
// ---------------------------------------------------------------------------------------

fn status_json(ctx: &Ctx) -> Value {
    let path = &ctx.config_path;
    // Only "not found" means no host file; a path that cannot be inspected is shown in
    // `config_error` as "cannot inspect <path>: <error>" and the status still succeeds.
    let inspected = native_host_config::exists(path);
    let present = matches!(inspected, Ok(true));
    let loaded = match &inspected {
        Ok(true) => Some(native_host_config::load(path)),
        Ok(false) => None,
        Err(error) => Some(Err(error.clone())),
    };
    let (config, config_error) = match loaded {
        Some(Ok(config)) => (Some(config), None),
        Some(Err(error)) => (None, Some(error.message)),
        None => (None, None),
    };
    let tree = config.as_ref().and_then(|c| c.macos_process_tree.clone());
    let validation = tree.as_ref().map(|tree| {
        let (path_based, task_access) = config.as_ref().map_or((false, false), |c| {
            (c.macos_path_based_workspace, c.macos_system_task_access)
        });
        // A missing acceptance is reported by the same check every launch makes.
        (ctx.validate)(tree, path_based, task_access)
    });
    let (orphans, orphans_error) = match list_macos_tree_orphans_in(&ctx.base) {
        Ok(orphans) => (orphans, None),
        Err(error) => (Vec::new(), Some(error.message)),
    };
    json!({
        "platform":"macos",
        "profile":PROFILE,
        "configured":tree.is_some(),
        "config_path":path,
        "config_present":present,
        "config_error":config_error,
        "toolchain":tree.as_ref().map(|t| &t.toolchain),
        "developer_dir":tree.as_ref().map(|t| &t.developer_dir),
        "toolchain_dirs":config.as_ref().map(|c| c.macos_toolchain_dirs.clone()).unwrap_or_default(),
        "acceptances":{
            "macos_path_based_workspace":config.as_ref().is_some_and(|c| c.macos_path_based_workspace),
            "macos_system_task_access":config.as_ref().is_some_and(|c| c.macos_system_task_access),
        },
        "validation_ok":validation.as_ref().map(Result::is_ok),
        "validation_error":validation.as_ref().and_then(|r| r.as_ref().err()).map(|e| json!({"code":e.code,"message":e.message})),
        "sdk_root":validation.as_ref().and_then(|r| r.as_ref().ok()).map(|c| &c.sdk_root),
        "supervisor":validation.as_ref().and_then(|r| r.as_ref().ok()).map(|c| &c.helper),
        "membership_available":macos_membership_available(),
        "process_limits_apply_to":"process-tree runs only",
        "job_area":ctx.base.join("werk_tree"),
        "orphans":orphans,
        "orphans_error":orphans_error,
        "persisted":"only the host file above; jobs leave nothing behind when they end",
    })
}

fn status_text(status: &Value) -> String {
    let yes = |key: &str| status[key] == true;
    let mut text = String::from("macOS process-tree sandbox\n");
    text.push_str(&format!(
        "  Profile: {}\n",
        if yes("configured") {
            "selected (Seatbelt fingerprint; a whole program tree per run)"
        } else {
            "not selected (default single-process profile); set it up with `ww sandbox setup`"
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
    if yes("configured") {
        if let Some(toolchain) = status["toolchain"].as_str() {
            text.push_str(&format!("  Toolchain: {toolchain}\n"));
        }
        if let Some(directory) = status["developer_dir"].as_str() {
            text.push_str(&format!("  Developer directory: {directory}\n"));
        }
        let dirs = status["toolchain_dirs"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if dirs.is_empty() {
            text.push_str("  Toolchain directories (macos_toolchain_dirs): none\n");
        } else {
            text.push_str(
                "  Toolchain directories (macos_toolchain_dirs; read and exec inside the sandbox):\n",
            );
            for dir in dirs {
                text.push_str(&format!("    {}\n", dir.as_str().unwrap_or("?")));
            }
        }
        let accepted = |key: &str| {
            if status["acceptances"][key] == true {
                "accepted"
            } else {
                "NOT accepted (the profile cannot start)"
            }
        };
        text.push_str(&format!(
            "  macos_path_based_workspace: {}\n  macos_system_task_access: {}\n",
            accepted("macos_path_based_workspace"),
            accepted("macos_system_task_access")
        ));
        match status["validation_error"]["message"].as_str() {
            Some(error) => text.push_str(&format!("  Validation: PROBLEM: {error}\n")),
            None => text.push_str("  Validation: ok\n"),
        }
        text.push_str("  Saved process limits apply to process-tree runs only.\n");
    }
    text.push_str(&format!(
        "  Job membership (sandbox_check): {}\n",
        if yes("membership_available") {
            "available"
        } else {
            "NOT available (the profile cannot start)"
        }
    ));
    if let Some(error) = status["orphans_error"].as_str() {
        text.push_str(&format!("  Orphaned job directories: PROBLEM: {error}\n"));
    } else {
        let orphans = status["orphans"].as_array().cloned().unwrap_or_default();
        if orphans.is_empty() {
            text.push_str("  Orphaned job directories: none\n");
        } else {
            text.push_str(&format!(
                "  Orphaned job directories: {} (remove them with `ww sandbox remove`)\n",
                orphans.len()
            ));
            for orphan in orphans {
                let processes = orphan["processes"].as_array().cloned().unwrap_or_default();
                let mut line = format!(
                    "    {}{}",
                    orphan["path"].as_str().unwrap_or("?"),
                    if orphan["stray_private"] == true {
                        " (stray private directory)"
                    } else {
                        ""
                    }
                );
                if let Some(error) = orphan["process_scan_error"].as_str() {
                    line.push_str(&format!(": PROBLEM: processes cannot be searched: {error}"));
                } else if processes.is_empty() {
                    line.push_str(": no process matches it");
                } else {
                    let pids: Vec<String> = processes
                        .iter()
                        .map(|p| p["pid"].as_i64().unwrap_or(0).to_string())
                        .collect();
                    line.push_str(&format!(
                        ": {} process(es) still match its fingerprint (PID {})",
                        processes.len(),
                        pids.join(", ")
                    ));
                }
                text.push_str(&line);
                text.push('\n');
            }
        }
    }
    text.push_str("  Nothing else is persisted; jobs leave nothing behind when they end.\n");
    text
}

pub async fn status(args: &StatusArgs, _plain: bool) -> Result<()> {
    let status = status_json(&Ctx::from_env()?);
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
    use std::os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        io::AsRawFd,
    };
    use std::path::Path;

    fn private(path: &Path) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    /// A temp dir that stands in for HOME / XDG_CONFIG_HOME and the user temp directory; the
    /// real configuration of the user is never read or written by these tests.
    struct Sandboxed {
        dir: tempfile::TempDir,
    }

    impl Sandboxed {
        fn new() -> Self {
            // A real directory path: /var is a link and the job area refuses links.
            let dir =
                tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
            private(dir.path());
            std::fs::create_dir(dir.path().join("tmp")).unwrap();
            private(&dir.path().join("tmp"));
            Self { dir }
        }

        fn config_dir(&self) -> PathBuf {
            self.dir.path().join("config/werkworker")
        }

        fn ctx(&self) -> Ctx {
            Ctx {
                config_path: self.config_dir().join("native-sandbox.json"),
                base: self.dir.path().join("tmp"),
                rustup_home: None,
                home: Some(self.dir.path().as_os_str().to_owned()),
                active_developer_dir: Some(PathBuf::from("/dev/dir")),
                validate: fake_validator,
            }
        }

        /// An orphan as a crashed host leaves it: both directories, a fingerprint and a lock
        /// nobody holds.
        fn orphan(&self) -> PathBuf {
            let area = self.dir.path().join("tmp/werk_tree");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&area)
                .unwrap();
            let id = uuid::Uuid::new_v4().simple().to_string();
            let root = area.join(&id);
            let private_dir = area.join(format!("{id}.private"));
            for dir in [&root, &private_dir] {
                std::fs::DirBuilder::new().mode(0o700).create(dir).unwrap();
            }
            for file in ["owner.lock", "canary", ".ww-fence"] {
                std::fs::write(root.join(file), b"").unwrap();
            }
            root
        }
    }

    fn fake_validator(
        config: &MacosProcessTreeConfig,
        path_based: bool,
        task_access: bool,
    ) -> Result<MacosTreeProfileCheck> {
        // The launch check refuses a missing acceptance.
        if !path_based || !task_access {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "An acceptance is missing",
            ));
        }
        Ok(MacosTreeProfileCheck {
            toolchain: config.toolchain.clone(),
            developer_dir: config.developer_dir.clone(),
            developer_root: config.developer_dir.join("root"),
            sdk_root: config.developer_dir.join("sdk"),
            helper: PathBuf::from("/helper/ww-macos-tree-supervisor"),
        })
    }

    fn setup_args(dry_run: bool, json: bool, yes: bool) -> SetupArgs {
        SetupArgs {
            full_toolchain: false,
            workspace: None,
            yes,
            dry_run,
            json,
            existing_folder: None,
            network: false,
            network_ports: None,
            ca_bundle: None,
            with_git: false,
            with_python: false,
            no_git: false,
            no_python: false,
            toolchain: Some(PathBuf::from("/tool/chain")),
            developer_dir: Some(PathBuf::from("/dev/dir")),
            toolchain_dirs: Vec::new(),
        }
    }

    fn remove_args(yes: bool, dry_run: bool, json: bool) -> RemoveArgs {
        RemoveArgs {
            runtime: None,
            keep_workspace: false,
            remove_workspace: false,
            yes,
            dry_run,
            json,
            keep_unrestorable_attachments: false,
        }
    }

    fn hold_lock(root: &Path) -> std::fs::File {
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.join("owner.lock"))
            .unwrap();
        assert_eq!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        lock
    }

    #[test]
    fn a_dry_run_in_text_and_json_writes_nothing_and_states_both_acceptances() {
        let env = Sandboxed::new();
        let ctx = env.ctx();
        let plan = build_plan(&ctx, &setup_args(true, false, false)).unwrap();
        let text = plan_text(&plan, true);
        assert!(text.contains("macos_path_based_workspace = true"), "{text}");
        assert!(text.contains("macos_system_task_access = true"), "{text}");
        assert!(text.contains("Dry run: nothing was changed."), "{text}");
        assert!(text.contains("single-process runs keep"), "{text}");
        let json = plan_json(&plan, true);
        assert_eq!(json["dry_run"], true);
        assert_eq!(json["profile"], "seatbelt-tree");
        assert_eq!(
            json["acceptances"]["macos_path_based_workspace"]["value"],
            true
        );
        assert_eq!(
            json["acceptances"]["macos_system_task_access"]["value"],
            true
        );
        assert_eq!(json["would_write"]["macos_path_based_workspace"], true);
        assert_eq!(json["would_write"]["macos_system_task_access"], true);
        assert_eq!(
            json["would_write"]["macos_process_tree"]["toolchain"],
            "/tool/chain"
        );
        assert_eq!(json["would_write"]["process_limits"]["processes"], 128);
        // Nothing exists: not the file, not its folder.
        assert!(!ctx.config_path.exists());
        assert!(!env.config_dir().exists());
        // The documented flow through the public pieces: dry run never reaches the writer.
        let again = build_plan(&ctx, &setup_args(true, true, false)).unwrap();
        assert_eq!(plan_json(&again, true), json);
        assert!(!env.config_dir().exists());
    }

    #[test]
    fn setup_with_yes_writes_a_private_file_with_both_acceptances() {
        let env = Sandboxed::new();
        let ctx = env.ctx();
        let plan = build_plan(&ctx, &setup_args(false, false, true)).unwrap();
        let expected = plan_json(&plan, false)["would_write"].clone();
        let saved = apply_setup(&plan).unwrap();
        assert_eq!(
            std::fs::metadata(&ctx.config_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(env.config_dir())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(saved.macos_path_based_workspace && saved.macos_system_task_access);
        let tree = saved.macos_process_tree.as_ref().unwrap();
        assert_eq!(tree.toolchain, Path::new("/tool/chain"));
        assert_eq!(tree.developer_dir, Path::new("/dev/dir"));
        assert!(tree.supervisor.is_none());
        assert!(native_host_config::same_limits(
            saved.process_limits.as_ref().unwrap(),
            &macos_coding_limits()
        ));
        // The dry run showed exactly what was written.
        assert_eq!(serde_json::to_value(&saved).unwrap(), expected);
        // A second setup keeps limits the user saved.
        let mut chosen = saved.clone();
        chosen.process_limits = Some(ProcessLimits {
            processes: 77,
            ..Default::default()
        });
        native_host_config::save(&ctx.config_path, &chosen).unwrap();
        let again = build_plan(&ctx, &setup_args(false, false, true)).unwrap();
        assert!(plan_text(&again, false).contains("Saved process limits are kept untouched."));
        assert_eq!(
            apply_setup(&again)
                .unwrap()
                .process_limits
                .unwrap()
                .processes,
            77
        );
    }

    #[test]
    fn a_profile_that_does_not_validate_is_never_written() {
        fn refusing(_: &MacosProcessTreeConfig, _: bool, _: bool) -> Result<MacosTreeProfileCheck> {
            Err(WorkerError::new("sandbox_unavailable", "no SDK"))
        }
        let env = Sandboxed::new();
        let mut ctx = env.ctx();
        ctx.validate = refusing;
        let error = build_plan(&ctx, &setup_args(false, false, true))
            .err()
            .expect("refused");
        assert_eq!(error.code, "sandbox_unavailable");
        assert!(!env.config_dir().exists());
    }

    #[test]
    fn defaults_come_from_rustup_files_and_xcode_select_output() {
        let env = Sandboxed::new();
        let rustup = env.dir.path().join(".rustup");
        std::fs::create_dir_all(rustup.join("toolchains/stable-aarch64-apple-darwin")).unwrap();
        std::fs::create_dir_all(rustup.join("toolchains/1.80.0-aarch64-apple-darwin")).unwrap();
        // Two toolchains and no setting: no guess.
        assert_eq!(default_toolchain(None, Some(env.dir.path().into())), None);
        std::fs::write(
            rustup.join("settings.toml"),
            "default_toolchain = \"stable-aarch64-apple-darwin\"\n",
        )
        .unwrap();
        let expected = rustup.join("toolchains/stable-aarch64-apple-darwin");
        assert_eq!(
            default_toolchain(None, Some(env.dir.path().into())),
            Some(expected.clone())
        );
        // A bare channel name is a prefix of the installed directory.
        std::fs::write(
            rustup.join("settings.toml"),
            "default_toolchain = \"stable\"\n",
        )
        .unwrap();
        assert_eq!(
            default_toolchain(None, Some(env.dir.path().into())),
            Some(expected.clone())
        );
        let mut ctx = env.ctx();
        ctx.rustup_home = Some(rustup.into_os_string());
        let args = SetupArgs {
            toolchain: None,
            developer_dir: None,
            ..setup_args(true, false, false)
        };
        let plan = build_plan(&ctx, &args).unwrap();
        assert_eq!(plan.tree.toolchain, expected);
        assert_eq!(plan.tree.developer_dir, Path::new("/dev/dir"));
        let text = plan_text(&plan, true);
        assert!(
            text.contains("rustup default") && text.contains("xcode-select -p"),
            "{text}"
        );
        // Without any developer directory the plan asks for one; it never guesses.
        ctx.active_developer_dir = None;
        assert_eq!(
            build_plan(&ctx, &args).err().unwrap().code,
            "invalid_arguments"
        );
    }

    #[test]
    fn the_developer_directory_is_only_ever_read() {
        let source = include_str!("cli_sandbox_macos.rs");
        let select = ["xcode", "-select"].concat();
        let change = [".arg(\"", "-s\")"].concat();
        assert!(source.contains(&select));
        assert!(!source.contains(&change));
        assert!(source.contains(".arg(\"-p\")"));
    }

    #[test]
    fn a_group_writable_folder_of_ours_is_tightened_and_a_foreign_one_refused() {
        let env = Sandboxed::new();
        let folder = env.dir.path().join("werkworker");
        std::fs::create_dir(&folder).unwrap();
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o775)).unwrap();
        let host = folder.join("native-sandbox.json");
        let fix = plan_folder_fix(&folder, &host, euid()).unwrap();
        let FolderFix::Tighten {
            folders,
            files_to_check,
        } = &fix
        else {
            panic!("{fix:?}");
        };
        assert!(files_to_check.is_empty());
        assert_eq!(
            (folders[0].mode_before, folders[0].mode_after),
            (0o775, 0o755)
        );
        assert!(fix_text(&folder, &fix).unwrap().contains("0775"));
        apply_folder_fix(&folder, &fix).unwrap();
        assert_eq!(
            std::fs::metadata(&folder).unwrap().permissions().mode() & 0o777,
            0o755
        );
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o775)).unwrap();
        let foreign = plan_folder_fix(&folder, &host, euid().wrapping_add(5)).unwrap();
        assert!(matches!(foreign, FolderFix::Refuse(_)));
        assert!(apply_folder_fix(&folder, &foreign).is_err());
        assert_eq!(
            std::fs::metadata(&folder).unwrap().permissions().mode() & 0o777,
            0o775
        );
        assert_eq!(
            plan_folder_fix(
                &env.dir.path().join("absent"),
                &env.dir.path().join("absent").join("native-sandbox.json"),
                euid()
            )
            .unwrap(),
            FolderFix::Fine
        );
    }

    /// Puts a path's mode back when the test ends, also when an assertion failed.
    struct ModeGuard(PathBuf, u32);
    impl Drop for ModeGuard {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
        }
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Sets the mode and returns the guard that puts the old one back.
    fn guarded_mode(path: &Path, bits: u32) -> ModeGuard {
        let before = std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
        ModeGuard(path.to_path_buf(), before)
    }

    /// hard-3c C1. A host file that another account could have written is never made trusted by
    /// setup: it is refused, and neither the file nor any folder changes. Catches: a plan that
    /// tightens files (HEAD refused the file; the first version of hard-3 trusted it).
    #[test]
    fn setup_refuses_a_loose_host_file_and_changes_nothing() {
        let env = Sandboxed::new();
        let ctx = env.ctx();
        let folder = env.config_dir();
        native_host_config::save(&ctx.config_path, &HostConfig::default()).unwrap();
        let _folder = guarded_mode(&folder, 0o775);
        let _file = guarded_mode(&ctx.config_path, 0o664);
        let error = build_plan(&ctx, &setup_args(false, false, true))
            .err()
            .expect("a loose host file is refused");
        assert_eq!(error.code, "invalid_sandbox_config");
        assert!(
            error.message.contains("Check its content"),
            "{}",
            error.message
        );
        // The plan itself refuses too, and applying it changes nothing.
        let fix = plan_folder_fix(&folder, &ctx.config_path, euid()).unwrap();
        assert!(matches!(&fix, FolderFix::Refuse(_)), "{fix:?}");
        assert_eq!(
            apply_folder_fix(&folder, &fix).unwrap_err().code,
            "invalid_sandbox_config"
        );
        assert_eq!(mode_of(&ctx.config_path), 0o664);
        assert_eq!(mode_of(&folder), 0o775);
    }

    /// hard-3c C1. Another loose file below the anchor is listed (text and JSON) and left as it
    /// is; the folders are tightened; the host file is saved.
    #[test]
    fn setup_tightens_folders_lists_other_loose_files_and_never_changes_a_file() {
        let env = Sandboxed::new();
        let ctx = env.ctx();
        let folder = env.config_dir();
        native_host_config::save(&ctx.config_path, &HostConfig::default()).unwrap();
        let other = folder.join("profiles").join("x.toml");
        std::fs::create_dir(folder.join("profiles")).unwrap();
        std::fs::write(&other, "x = 1\n").unwrap();
        let _profiles = guarded_mode(&folder.join("profiles"), 0o775);
        let _folder = guarded_mode(&folder, 0o775);
        let _other = guarded_mode(&other, 0o664);
        let plan = build_plan(&ctx, &setup_args(false, false, true)).unwrap();
        assert!(
            plan.existing_unreadable,
            "only the folders keep it unreadable"
        );
        let text = plan_text(&plan, true);
        assert!(
            text.contains("Files to check") && text.contains("x.toml"),
            "{text}"
        );
        assert!(text.contains("2 folders"), "{text}");
        let json = plan_json(&plan, true);
        assert_eq!(
            json["folder_fix"]["files_to_check"][0]["path"],
            json!(other)
        );
        assert_eq!(json["folder_fix"]["folders"].as_array().unwrap().len(), 2);
        apply_setup(&plan).unwrap();
        assert_eq!(mode_of(&other), 0o664, "setup must never change a file");
        assert_eq!(mode_of(&folder), 0o755);
        assert_eq!(mode_of(&folder.join("profiles")), 0o755);
    }

    /// hard-3c C10. A tree that cannot be inspected is an `invalid_sandbox_config` from setup,
    /// like every other failure to inspect the host file.
    #[test]
    fn setup_reports_a_tree_that_cannot_be_inspected_as_invalid_sandbox_config() {
        let env = Sandboxed::new();
        let blocker = env.dir.path().join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let ctx = Ctx {
            config_path: blocker.join("werkworker").join("native-sandbox.json"),
            ..env.ctx()
        };
        let error = build_plan(&ctx, &setup_args(false, false, true))
            .err()
            .expect("the tree cannot be inspected");
        assert_eq!(error.code, "invalid_sandbox_config");
        assert!(
            error.message.starts_with("cannot inspect "),
            "{}",
            error.message
        );
    }

    /// F-3: a host file path that cannot be inspected (here a folder below a regular file) is not
    /// "no file". Status shows `cannot inspect <path>: ...` in `config_error` and still succeeds; remove
    /// fails with the error. Catches: `symlink_metadata().is_ok()` as the test for presence.
    #[test]
    fn a_host_file_path_that_cannot_be_inspected_is_reported_not_taken_for_absent() {
        if !macos_membership_available() {
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            return; // root can search any folder
        }
        let env = Sandboxed::new();
        // A regular file in the place of a folder is "no file" (m-1), with no error.
        let blocker = env.dir.path().join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let below = Ctx {
            config_path: blocker.join("werkworker").join("native-sandbox.json"),
            ..env.ctx()
        };
        let status = status_json(&below);
        assert_eq!(status["config_present"], false);
        assert!(status["config_error"].is_null(), "{status}");
        // A folder without search permission cannot be inspected: not "no file".
        let closed = env.dir.path().join("closed");
        std::fs::create_dir(&closed).unwrap();
        let ctx = Ctx {
            config_path: closed.join("werkworker").join("native-sandbox.json"),
            ..env.ctx()
        };
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
        let status = status_json(&ctx);
        let error = plan_remove(&ctx).err();
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(status["config_present"], false);
        let reported = status["config_error"].as_str().unwrap();
        assert!(reported.starts_with("cannot inspect "), "{reported}");
        let error = error.expect("remove must fail");
        assert_eq!(error.code, "invalid_sandbox_config");
        assert!(
            error.message.starts_with("cannot inspect "),
            "{}",
            error.message
        );
    }

    #[test]
    fn status_lists_an_orphan_and_never_a_live_job() {
        if !macos_membership_available() {
            return;
        }
        let env = Sandboxed::new();
        let ctx = env.ctx();
        let orphan = env.orphan();
        let live = env.orphan();
        let _lock = hold_lock(&live);
        let status = status_json(&ctx);
        assert_eq!(status["configured"], false);
        assert_eq!(status["config_present"], false);
        let listed: Vec<&str> = status["orphans"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["path"].as_str().unwrap())
            .collect();
        assert_eq!(listed, vec![orphan.to_str().unwrap()]);
        assert_eq!(status["orphans"][0]["processes"], json!([]));
        let text = status_text(&status);
        assert!(text.contains("Orphaned job directories: 1"), "{text}");
        assert!(text.contains(orphan.to_str().unwrap()), "{text}");
        assert!(!text.contains(live.to_str().unwrap()), "{text}");
        assert!(text.contains("not selected"), "{text}");
    }

    #[test]
    fn status_reports_selection_acceptances_and_validation_of_a_saved_profile() {
        let env = Sandboxed::new();
        let ctx = env.ctx();
        let plan = build_plan(&ctx, &setup_args(false, false, true)).unwrap();
        apply_setup(&plan).unwrap();
        let status = status_json(&ctx);
        assert_eq!(status["configured"], true);
        assert_eq!(status["validation_ok"], true);
        assert_eq!(status["acceptances"]["macos_path_based_workspace"], true);
        let text = status_text(&status);
        assert!(text.contains("selected (Seatbelt fingerprint"), "{text}");
        assert!(
            text.contains("macos_system_task_access: accepted"),
            "{text}"
        );
        // A missing acceptance is reported through the launch check itself.
        let mut config = native_host_config::load(&ctx.config_path).unwrap();
        config.macos_system_task_access = false;
        native_host_config::save(&ctx.config_path, &config).unwrap();
        let status = status_json(&ctx);
        assert_eq!(status["validation_ok"], false);
        let text = status_text(&status);
        assert!(text.contains("NOT accepted"), "{text}");
        assert!(text.contains("PROBLEM"), "{text}");
    }

    #[test]
    fn remove_dry_run_deletes_nothing() {
        if !macos_membership_available() {
            return;
        }
        let env = Sandboxed::new();
        let ctx = env.ctx();
        apply_setup(&build_plan(&ctx, &setup_args(false, false, true)).unwrap()).unwrap();
        let orphan = env.orphan();
        let before = std::fs::read(&ctx.config_path).unwrap();
        for json in [false, true] {
            remove_with(&ctx, &remove_args(false, true, json)).unwrap();
            // --yes together with --dry-run still changes nothing.
            remove_with(&ctx, &remove_args(true, true, json)).unwrap();
        }
        assert_eq!(std::fs::read(&ctx.config_path).unwrap(), before);
        assert!(orphan.exists());
        let plan = plan_remove(&ctx).unwrap();
        let document = remove_json(&plan, true);
        assert_eq!(document["dry_run"], true);
        assert_eq!(document["deletes_file"], true);
        assert_eq!(document["clears_acceptances"], true);
        assert_eq!(document["orphans"].as_array().unwrap().len(), 1);
        let text = remove_text(&plan);
        assert!(text.contains("literal path"), "{text}");
        assert!(text.contains(orphan.to_str().unwrap()), "{text}");
    }

    #[test]
    fn remove_with_yes_deletes_only_orphans_by_literal_path() {
        if !macos_membership_available() {
            return;
        }
        let env = Sandboxed::new();
        let ctx = env.ctx();
        apply_setup(&build_plan(&ctx, &setup_args(false, false, true)).unwrap()).unwrap();
        let orphan = env.orphan();
        let orphan_private = PathBuf::from(format!("{}.private", orphan.display()));
        let live = env.orphan();
        let live_private = PathBuf::from(format!("{}.private", live.display()));
        let _lock = hold_lock(&live);
        // Neighbours that are not job entries are never touched.
        let area = env.dir.path().join("tmp/werk_tree");
        let stranger = area.join("not-a-job");
        std::fs::create_dir(&stranger).unwrap();
        std::fs::write(stranger.join("keep"), b"x").unwrap();
        // Old entries that are not job names (lockless and older than a minute) are foreign.
        let foo = area.join("foo");
        let foo_private = area.join("foo.private");
        let lone_private = area.join("bar.private");
        for dir in [&foo, &foo_private, &lone_private] {
            std::fs::create_dir(dir).unwrap();
            std::fs::write(dir.join("keep"), b"x").unwrap();
            std::fs::File::open(dir)
                .unwrap()
                .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600))
                .unwrap();
        }
        let outside = env.dir.path().join("tmp/werk_tree_sibling");
        std::fs::create_dir(&outside).unwrap();
        let listed = status_json(&ctx)["orphans"].to_string();
        assert!(
            !listed.contains("foo") && !listed.contains("bar"),
            "{listed}"
        );
        remove_with(&ctx, &remove_args(true, false, false)).unwrap();
        for dir in [&foo, &foo_private, &lone_private] {
            assert!(dir.join("keep").exists(), "{}", dir.display());
        }
        assert!(!orphan.exists() && !orphan_private.exists());
        assert!(
            live.exists() && live_private.exists(),
            "a held lock is never touched"
        );
        assert!(stranger.join("keep").exists() && outside.exists());
        assert!(area.exists(), "the shared job area stays");
        // The host file went with the profile: it held nothing else.
        assert!(!ctx.config_path.exists() && !env.config_dir().exists());
        // Nothing left to do now.
        remove_with(&ctx, &remove_args(true, false, true)).unwrap();
    }

    #[test]
    fn remove_keeps_other_settings_and_user_limits() {
        let env = Sandboxed::new();
        let ctx = env.ctx();
        let plan = build_plan(&ctx, &setup_args(false, false, true)).unwrap();
        let mut saved = apply_setup(&plan).unwrap();
        saved.process_limits = Some(ProcessLimits {
            processes: 77,
            ..Default::default()
        });
        native_host_config::save(&ctx.config_path, &saved).unwrap();
        let plan = plan_remove(&ctx).unwrap();
        assert!(!plan.deletes_file() && plan.keeps_limits);
        remove_with(&ctx, &remove_args(true, false, false)).unwrap();
        let kept = native_host_config::load(&ctx.config_path).unwrap();
        assert!(kept.macos_process_tree.is_none());
        assert!(!kept.macos_path_based_workspace && !kept.macos_system_task_access);
        assert_eq!(kept.process_limits.unwrap().processes, 77);
    }

    /// A directory that stands in for `/opt` (registered as an allowed root for this test
    /// process); the second value is its canonical path.
    fn fake_opt() -> (tempfile::TempDir, PathBuf) {
        let dir =
            tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        werk_worker::runtime::toolchain_dirs::allow_root_for_tests(&real);
        (dir, real)
    }

    fn args_with_dirs(dirs: &[&Path]) -> SetupArgs {
        SetupArgs {
            toolchain_dirs: dirs.iter().map(|dir| dir.to_path_buf()).collect(),
            ..setup_args(false, false, true)
        }
    }

    #[test]
    fn toolchain_dirs_round_trip_through_setup_status_and_remove() {
        let env = Sandboxed::new();
        let ctx = env.ctx();
        let (_opt, home) = fake_opt();
        let (brew, local) = (home.join("opt/brew"), home.join("opt/local"));
        std::fs::create_dir_all(&brew).unwrap();
        std::fs::create_dir_all(&local).unwrap();
        // The dry run names the directories and the widening, and writes nothing.
        let dry = SetupArgs {
            dry_run: true,
            yes: false,
            ..args_with_dirs(&[&local, &home.join("opt/../opt/brew")])
        };
        let plan = build_plan(&ctx, &dry).unwrap();
        let text = plan_text(&plan, true);
        assert!(text.contains(&brew.display().to_string()), "{text}");
        assert!(text.contains("widens the read/exec surface"), "{text}");
        let json = plan_json(&plan, true);
        assert_eq!(json["toolchain_dirs"]["value"], json!([brew, local]));
        assert_eq!(
            json["would_write"]["macos_toolchain_dirs"],
            json!([brew, local])
        );
        assert!(!env.config_dir().exists());
        // Saved canonical (links and `..` resolved), sorted.
        let saved =
            apply_setup(&build_plan(&ctx, &args_with_dirs(&[&local, &brew])).unwrap()).unwrap();
        assert_eq!(
            saved.macos_toolchain_dirs,
            vec![brew.clone(), local.clone()]
        );
        let status = status_json(&ctx);
        assert_eq!(status["toolchain_dirs"], json!([brew, local]));
        let status_text = status_text(&status);
        assert!(
            status_text.contains(&brew.display().to_string()),
            "{status_text}"
        );
        // Without the flag the saved list is kept; with it, replaced.
        let kept = build_plan(&ctx, &setup_args(false, false, true)).unwrap();
        assert!(plan_text(&kept, false).contains("saved list kept"));
        assert_eq!(apply_setup(&kept).unwrap().macos_toolchain_dirs.len(), 2);
        let replaced = apply_setup(&build_plan(&ctx, &args_with_dirs(&[&brew])).unwrap()).unwrap();
        assert_eq!(replaced.macos_toolchain_dirs, vec![brew.clone()]);
        // A directory that vanished makes the saved file unusable (fail closed) ...
        std::fs::remove_dir(&brew).unwrap();
        assert!(native_host_config::load(&ctx.config_path).is_err());
        assert!(
            status_json(&ctx)["config_error"]
                .as_str()
                .is_some_and(|e| e.contains("does not exist"))
        );
        // ... yet a new list replaces it: the invalid saved one must not block setup.
        let fresh = home.join("opt/fresh");
        std::fs::create_dir_all(&fresh).unwrap();
        assert!(build_plan(&ctx, &setup_args(false, false, true)).is_err());
        let healed = apply_setup(&build_plan(&ctx, &args_with_dirs(&[&fresh])).unwrap()).unwrap();
        assert_eq!(healed.macos_toolchain_dirs, vec![fresh.clone()]);
        std::fs::remove_dir(&fresh).unwrap();
        // ... but it can still be removed, and removal leaves nothing behind.
        let plan = plan_remove(&ctx).unwrap();
        assert!(remove_text(&plan).contains("macos_toolchain_dirs"));
        assert_eq!(
            remove_json(&plan, true)["removes_toolchain_dirs"],
            json!([fresh])
        );
        remove_with(&ctx, &remove_args(true, false, false)).unwrap();
        assert!(!ctx.config_path.exists() && !env.config_dir().exists());
        assert_eq!(status_json(&ctx)["toolchain_dirs"], json!([]));
    }

    #[test]
    fn setup_refuses_a_directory_in_the_job_area() {
        let env = Sandboxed::new();
        let (_opt, opt) = fake_opt();
        let mut ctx = env.ctx();
        ctx.base = opt.join("tmp");
        let area = ctx.base.join("werk_tree");
        std::fs::create_dir_all(area.join("x")).unwrap();
        for dir in [area.clone(), area.join("x")] {
            let error = build_plan(&ctx, &args_with_dirs(&[&dir]))
                .err()
                .expect("refused");
            assert!(
                error.message.contains("job directory area"),
                "{}",
                error.message
            );
        }
        assert!(!env.config_dir().exists());
    }

    #[test]
    fn setup_refuses_invalid_toolchain_dirs_before_writing_anything() {
        let env = Sandboxed::new();
        let ctx = env.ctx();
        let home = std::fs::canonicalize(env.dir.path()).unwrap();
        let ssh = home.join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(home.join("file"), "x").unwrap();
        let sixteen_plus_one: Vec<PathBuf> = (0..17)
            .map(|i| {
                let dir = home.join(format!("d{i}"));
                std::fs::create_dir(&dir).unwrap();
                dir
            })
            .collect();
        let (file, nope) = (home.join("file"), home.join("nope"));
        let too_many: Vec<&Path> = sixteen_plus_one.iter().map(PathBuf::as_path).collect();
        let cases: Vec<(Vec<&Path>, &str)> = vec![
            (vec![Path::new("relative")], "not an absolute"),
            (vec![Path::new("/")], "\"/\""),
            (vec![&home], "home directory"),
            (vec![&ssh], "inside the home directory"),
            (vec![Path::new("/usr")], "not below an allowed"),
            (vec![&file], "not a directory"),
            (vec![&nope], "does not exist"),
            (too_many, "at most 16"),
        ];
        for (dirs, expected) in cases {
            let error = build_plan(&ctx, &args_with_dirs(&dirs))
                .err()
                .expect("refused");
            assert_eq!(error.code, "invalid_arguments");
            assert!(
                error.message.contains(expected),
                "{dirs:?}: {}",
                error.message
            );
            assert!(!env.config_dir().exists());
        }
    }

    #[test]
    fn the_coding_limits_are_the_documented_defaults() {
        let limits = macos_coding_limits();
        assert_eq!(
            (limits.timeout_ms, limits.processes, limits.cpu_seconds),
            (300_000, 128, 600)
        );
        assert_eq!(limits.memory_bytes, 8 << 30);
        assert!(limits_line(&limits).contains("128 processes"));
    }
}
