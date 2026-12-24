//! `ww uninstall`: remove stored data, the installed binaries and (Windows) the PATH entry
//! the installer added. Host CLI maintenance, never an agent tool.
//!
//! The plan is computed first from injected facts (`Env`), so it can be tested on a fake
//! install directory and a fake PATH string without touching the real ones. Nothing is
//! deleted when the plan refuses: a Windows tree provisioning that still exists (its
//! removal needs `ww-windows-provision`, which this command would delete), anything
//! inside a git repository, anything under `target/`.
// The delayed-delete script is only used for the Windows install.
#![cfg_attr(not(windows), allow(dead_code))]
use crate::cli_data::{self, DataKind, Locations, Selector, guard_repository};
use clap::Args;
use serde::Serialize;
use std::{
    fs,
    io::{IsTerminal, Read},
    path::{Path, PathBuf},
};
use werk_worker::{Result, WorkerError, user_dirs};

#[derive(Clone, Args)]
pub struct UninstallArgs {
    /// Show everything that would be removed or scheduled; change nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// Windows: also remove the install directory from the user PATH (the installer adds it
    /// only when asked to).
    #[arg(long)]
    pub remove_path: bool,
    /// Keep sessions, settings and the other stored data (see `ww data list`).
    #[arg(long)]
    pub keep_data: bool,
    /// Do not ask for confirmation.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

/// Marker text every werkWorker binary embeds (the CLI `about` string).
const MARKER: &[u8] = b"werkWorker general-purpose local agent engine";
const MAX_SCAN: u64 = 256 * 1024 * 1024;

pub struct Env {
    /// Where the installer put the binaries: `WERK_WORKER_INSTALL_DIR`, else the default
    /// location (see [`user_dirs::install_dir_from`]).
    pub install_dir: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub windows: bool,
    /// The running executable.
    pub current_exe: Option<PathBuf>,
    /// The variables the folders above ignored because they are relative; the uninstall
    /// refuses while there is one (design D-H3).
    pub ignored: Vec<user_dirs::Ignored>,
}

impl Env {
    pub fn from_env() -> Self {
        let install_dir = user_dirs::install_dir();
        let home = user_dirs::home();
        let mut ignored = install_dir.ignored;
        user_dirs::merge_ignored(&mut ignored, &home.ignored);
        Self {
            install_dir: install_dir.path,
            home: home.path,
            windows: cfg!(windows),
            current_exe: std::env::current_exe().ok(),
            ignored,
        }
    }
}

fn binary_names(windows: bool) -> &'static [&'static str] {
    if windows {
        &[
            "werk-worker.exe",
            "ww.exe",
            "ww-windows-provision.exe",
            "ww-windows-runner.exe",
        ]
    } else {
        // The macOS process-tree helper is only in the macOS archive; a missing file is skipped.
        &["ww", "werk-worker", MACOS_TREE_HELPER]
    }
}

/// The macOS process-tree helper installed next to `ww`.
const MACOS_TREE_HELPER: &str = "ww-macos-tree-supervisor";

/// Helpers carry no marker text and are only touched together with a verified main binary.
fn is_helper(name: &str) -> bool {
    name.contains("windows-") || name == MACOS_TREE_HELPER
}

/// True when the regular file at `path` contains the werkWorker marker text.
fn is_werkworker_binary(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > MAX_SCAN {
        return false;
    }
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut carry: Vec<u8> = Vec::new();
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let Ok(read) = file.read(&mut buffer) else {
            return false;
        };
        if read == 0 {
            return false;
        }
        carry.extend_from_slice(&buffer[..read]);
        if carry.windows(MARKER.len()).any(|window| window == MARKER) {
            return true;
        }
        let keep = MARKER.len() - 1;
        if carry.len() > keep {
            carry.drain(..carry.len() - keep);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryAction {
    /// Deleted directly.
    Remove,
    /// The running executable on Windows: deleted by a helper after this process exits.
    ScheduleDelete,
    Skip(String),
}

#[derive(Clone, Debug, Serialize)]
pub struct Binary {
    pub path: PathBuf,
    pub action: BinaryAction,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PathEdit {
    pub before: String,
    pub after: String,
}

/// The installed werkWorker binaries and what will happen to each.
pub fn plan_binaries(env: &Env, dir: &Path) -> Result<Vec<Binary>> {
    let current = env
        .current_exe
        .as_ref()
        .and_then(|exe| fs::canonicalize(exe).ok());
    let mut main_verified = false;
    let mut found = Vec::new();
    for name in binary_names(env.windows) {
        let path = dir.join(name);
        if fs::symlink_metadata(&path).is_err() {
            continue;
        }
        guard_repository(&path, env.home.as_deref())?;
        let helper = is_helper(name);
        let verified = !helper && is_werkworker_binary(&path);
        main_verified |= verified;
        found.push((path, helper, verified));
    }
    Ok(found
        .into_iter()
        .map(|(path, helper, verified)| {
            let action = if !(verified || helper && main_verified) {
                BinaryAction::Skip(if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
                    "does not look like a werkWorker binary".into()
                } else {
                    "not a regular file".into()
                })
            } else if env.windows
                && current
                    .as_ref()
                    .is_some_and(|exe| fs::canonicalize(&path).ok().as_ref() == Some(exe))
            {
                BinaryAction::ScheduleDelete
            } else {
                BinaryAction::Remove
            };
            Binary { path, action }
        })
        .collect())
}

/// `path` with every entry equal to `dir` removed (case-insensitive, trailing separators
/// ignored); `None` when it contains no such entry. Other entries keep their spelling.
pub fn remove_path_entry(path: &str, dir: &Path) -> Option<String> {
    let norm = |text: &str| text.trim().trim_end_matches(['\\', '/']).to_lowercase();
    let target = norm(&dir.to_string_lossy());
    let parts: Vec<&str> = path.split(';').collect();
    let kept: Vec<&str> = parts
        .iter()
        .copied()
        .filter(|part| norm(part) != target)
        .collect();
    (kept.len() != parts.len()).then(|| kept.join(";"))
}

/// Batch script that deletes `files` (retrying while the process that runs them is still
/// shutting down), removes `dirs` if they are empty, then deletes itself.
pub fn delayed_delete_script(files: &[PathBuf], dirs: &[PathBuf]) -> String {
    let quote = |path: &Path| path.to_string_lossy().replace('%', "%%");
    let mut script = String::from("@echo off\r\nsetlocal\r\n");
    for (index, file) in files.iter().enumerate() {
        let file = quote(file);
        script.push_str(&format!(
            "set n=0\r\n:w{index}\r\ndel /f /q \"{file}\" >nul 2>&1\r\nif exist \"{file}\" if %n% lss 60 (set /a n+=1 & ping -n 2 127.0.0.1 >nul & goto w{index})\r\n"
        ));
    }
    for dir in dirs {
        script.push_str(&format!("rmdir \"{}\" >nul 2>&1\r\n", quote(dir)));
    }
    script.push_str("(goto) 2>nul & del /f /q \"%~f0\"\r\n");
    script
}

#[derive(Serialize)]
pub struct Plan {
    pub install_dir: Option<PathBuf>,
    pub binaries: Vec<Binary>,
    pub data: bool,
    pub path_edit: Option<PathEdit>,
    pub notes: Vec<String>,
}

/// Compute what `ww uninstall` would do; refuses (`Err`) before anything is changed.
pub fn plan(
    env: &Env,
    loc: &Locations,
    args: &UninstallArgs,
    user_path: Option<&str>,
) -> Result<Plan> {
    // A relative variable is ignored, so the folders below would be another place than the one
    // the user set: refuse before anything is looked at or changed (design D-H3).
    user_dirs::refuse_ignored(&env.ignored)?;
    if !args.keep_data {
        user_dirs::refuse_named(
            loc.ignored
                .iter()
                .map(|entry| (entry.variable.as_str(), entry.value.clone())),
        )?;
    }
    match cli_data::provisioning_exists(loc) {
        Ok(false) => {}
        Ok(true) => {
            return Err(WorkerError::new(
                "uninstall_provisioned",
                "A Windows process-tree provisioning still exists; run `ww sandbox remove` first",
            ));
        }
        // The host file is present but unusable: ww cannot tell, so it refuses (design D-H5).
        Err(cannot_tell) => return Err(WorkerError::new("uninstall_provisioned", cannot_tell)),
    }
    for dir in [
        loc.store.as_deref().and_then(Path::parent),
        loc.config_dir.as_deref(),
        loc.tools.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if !args.keep_data {
            guard_repository(dir, env.home.as_deref())?;
        }
    }
    let dir = env.install_dir.clone();
    let mut notes = Vec::new();
    let binaries = match &dir {
        Some(dir) => {
            guard_repository(dir, env.home.as_deref())?;
            plan_binaries(env, dir)?
        }
        None => {
            notes.push("No install directory could be determined.".into());
            vec![]
        }
    };
    let path_edit = if args.remove_path {
        match (&dir, user_path) {
            (Some(dir), Some(path)) if env.windows => {
                remove_path_entry(path, dir).map(|after| PathEdit {
                    before: path.to_owned(),
                    after,
                })
            }
            (_, _) if !env.windows => {
                notes.push(
                    "--remove-path: the installer only edits PATH on Windows; nothing to do here."
                        .into(),
                );
                None
            }
            _ => None,
        }
    } else {
        None
    };
    if args.remove_path && env.windows && path_edit.is_none() {
        notes.push("--remove-path: the install directory is not in the user PATH.".into());
    }
    Ok(Plan {
        install_dir: dir,
        binaries,
        data: !args.keep_data,
        path_edit,
        notes,
    })
}

#[cfg(windows)]
mod user_env {
    use std::{io, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::ERROR_FILE_NOT_FOUND,
        System::Registry::*,
        UI::WindowsAndMessaging::{
            HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
        },
    };

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    /// The user's `Path` value and its registry type (REG_SZ or REG_EXPAND_SZ).
    pub fn read_path() -> io::Result<Option<(String, u32)>> {
        unsafe {
            let mut key = null_mut();
            let status = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide("Environment").as_ptr(),
                0,
                KEY_QUERY_VALUE,
                &mut key,
            );
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let name = wide("Path");
            let (mut kind, mut len) = (0u32, 0u32);
            let status = RegQueryValueExW(
                key,
                name.as_ptr(),
                null_mut(),
                &mut kind,
                null_mut(),
                &mut len,
            );
            if status == ERROR_FILE_NOT_FOUND {
                RegCloseKey(key);
                return Ok(None);
            }
            if status != 0 {
                RegCloseKey(key);
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let mut buffer = vec![0u16; len as usize / 2 + 1];
            let mut size = (buffer.len() * 2) as u32;
            let status = RegQueryValueExW(
                key,
                name.as_ptr(),
                null_mut(),
                &mut kind,
                buffer.as_mut_ptr().cast(),
                &mut size,
            );
            RegCloseKey(key);
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let text = &buffer[..(size as usize / 2).min(buffer.len())];
            let end = text.iter().position(|c| *c == 0).unwrap_or(text.len());
            Ok(Some((String::from_utf16_lossy(&text[..end]), kind)))
        }
    }

    pub fn write_path(value: &str, kind: u32) -> io::Result<()> {
        unsafe {
            let mut key = null_mut();
            let status = RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide("Environment").as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut key,
            );
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let data = wide(value);
            let status = RegSetValueExW(
                key,
                wide("Path").as_ptr(),
                0,
                kind,
                data.as_ptr().cast(),
                (data.len() * 2) as u32,
            );
            RegCloseKey(key);
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            // Tell running programs (Explorer) that the environment changed.
            let mut result = 0usize;
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                wide("Environment").as_ptr() as isize,
                SMTO_ABORTIFHUNG,
                2000,
                &mut result,
            );
        }
        Ok(())
    }
}

/// The user PATH value read from the registry (Windows) together with its value type.
#[cfg(windows)]
fn read_user_path() -> Option<(String, u32)> {
    user_env::read_path().ok().flatten()
}
#[cfg(not(windows))]
fn read_user_path() -> Option<(String, u32)> {
    None
}

/// Schedule deletion of `files` after this process exits. Returns what was scheduled.
#[cfg(windows)]
fn schedule_delete(files: &[PathBuf], dirs: &[PathBuf]) -> Result<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
    let script = std::env::temp_dir().join(format!("ww-uninstall-{}.cmd", std::process::id()));
    fs::write(&script, delayed_delete_script(files, dirs))?;
    let spawned = std::process::Command::new(&script)
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    match spawned {
        Ok(_) => Ok(format!(
            "A helper script ({}) deletes {} after this program exits (it retries for about a minute, then removes itself).",
            script.display(),
            files
                .iter()
                .map(|f| f.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        )),
        Err(error) => {
            let _ = fs::remove_file(&script);
            // Fallback: the OS deletes the files at the next restart. The registry entry
            // behind this lives under HKLM and normally needs administrator rights.
            use windows_sys::Win32::Storage::FileSystem::{
                MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW,
            };
            let mut outcome = Vec::new();
            for file in files {
                let wide: Vec<u16> = std::os::windows::ffi::OsStrExt::encode_wide(file.as_os_str())
                    .chain(Some(0))
                    .collect();
                let ok = unsafe {
                    MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT)
                } != 0;
                outcome.push(format!(
                    "{}: {}",
                    file.display(),
                    if ok {
                        "delete at next restart scheduled".to_owned()
                    } else {
                        format!(
                            "could not be scheduled ({})",
                            std::io::Error::last_os_error()
                        )
                    }
                ));
            }
            Err(WorkerError::new(
                "uninstall_failed",
                format!(
                    "The helper script could not start ({error}). Fallback: {}. Delete the files by hand once this program has exited.",
                    outcome.join("; ")
                ),
            ))
        }
    }
}
#[cfg(not(windows))]
fn schedule_delete(_files: &[PathBuf], _dirs: &[PathBuf]) -> Result<String> {
    Err(WorkerError::new(
        "uninstall_failed",
        "Delayed deletion is only needed and supported on Windows",
    ))
}

/// macOS and Linux: after the data purge the review store goes too (a purge never clears
/// it). The dry run lists the open findings; while a sandboxed command is running (a locked
/// run file) nothing is removed and the failure joins the others.
#[cfg(unix)]
fn review_store_step(loc: &Locations, dry: bool, failures: &mut Vec<String>) {
    use werk_worker::runtime::{review_guard::Settings, review_ops, review_render};
    let Some(dir) = loc.review_store_dir() else {
        return;
    };
    let verb = if dry { "Would remove" } else { "Removed" };
    match review_ops::remove_store(&Settings::at(&dir), dry) {
        Ok(removal) => {
            for leftover in &removal.leftovers {
                println!(
                    "{verb} {} (review store folder an interrupted uninstall left)",
                    leftover.display()
                );
            }
            if !removal.existed {
                return;
            }
            for file in &removal.damaged {
                println!(
                    "Damaged review store (no lock file): {}",
                    review_render::escape_display(file)
                );
            }
            for finding in &removal.findings {
                match finding.earlier {
                    // Not at its path with its identity: relative paths, never full ones.
                    Some(root) => println!(
                        "Open finding in the earlier folder {} ({}:{}): {}",
                        review_render::escape_display(&finding.workspace),
                        root.dev,
                        root.ino,
                        review_render::escape_display(&finding.path)
                    ),
                    None => println!(
                        "Open finding {}",
                        review_render::display_full(&finding.workspace, &finding.path)
                    ),
                }
            }
            for run in &removal.runs {
                println!(
                    "Run file {} ({}{})",
                    run.name,
                    run.state,
                    run.workspace
                        .as_deref()
                        .map(|w| format!(" in {}", review_render::escape_display(w)))
                        .unwrap_or_default()
                );
            }
            for claim in &removal.claims {
                println!("Claim file {claim}");
            }
            for temp in &removal.temps {
                println!(
                    "Interrupted write {} (removed by the next launch)",
                    review_render::escape_display(temp)
                );
            }
            for unknown in &removal.unknown {
                println!(
                    "Unknown file {} (not a file of the review store)",
                    review_render::escape_display(unknown)
                );
            }
            for (workspace, count) in &removal.acknowledged {
                println!(
                    "Record with only acknowledged keys in {} ({count})",
                    review_render::escape_display(workspace)
                );
            }
            for (workspace, count) in &removal.kept {
                println!(
                    "Record with only owned entries in {} ({count})",
                    review_render::escape_display(workspace)
                );
            }
            println!("{verb} {} (review store)", dir.display());
        }
        Err(error) if dry => println!(
            "Would not remove {} (review store): {}",
            dir.display(),
            error.message
        ),
        Err(error) => failures.push(error.message),
    }
}

fn confirm(args: &UninstallArgs, plan: &Plan) -> Result<bool> {
    if args.yes || args.dry_run {
        return Ok(true);
    }
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err(WorkerError::new(
            "confirmation_required",
            "Uninstalling requires --yes outside an interactive terminal; --dry-run shows the plan",
        ));
    }
    println!(
        "This removes {} binaries{}{}.",
        plan.binaries
            .iter()
            .filter(|b| !matches!(b.action, BinaryAction::Skip(_)))
            .count(),
        if plan.data { ", all stored data" } else { "" },
        if plan.path_edit.is_some() {
            " and the PATH entry"
        } else {
            ""
        },
    );
    println!("Type yes to continue:");
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line.trim().eq_ignore_ascii_case("yes"))
}

pub async fn run(args: &UninstallArgs, store: Option<PathBuf>) -> Result<()> {
    let env = Env::from_env();
    let loc = Locations::from_env(store);
    let user_path = read_user_path();
    let plan = plan(
        &env,
        &loc,
        args,
        user_path.as_ref().map(|(p, _)| p.as_str()),
    )?;
    execute(&env, &loc, args, &plan, user_path.map(|(_, kind)| kind)).await
}

/// What `ww uninstall` prints for the data part, and the failures it adds. Every entry is shown
/// with what really happened to it (`Removed`, `Would remove`, `Kept`, `Protected`, `Failed`,
/// with the reason), and every skipped line is shown. The failures are the errors of the purge
/// plus, in a real run, one failure when a `network-hosts` entry was not removed or the kind was
/// skipped: that list holds approvals for every project, and they may still be in effect. Only
/// that kind carries authority; leftovers of other kinds are shown but do not fail the run. The
/// decision uses the entry's kind and disposition, never message text.
fn render_data_report(report: &cli_data::PurgeReport, dry: bool) -> (Vec<String>, Vec<String>) {
    use cli_data::Disposition;
    let mut lines = Vec::new();
    for entry in &report.entries {
        let what = format!("{} ({})", entry.item.path.display(), entry.item.kind.name());
        let reason = entry.reason();
        let with_reason = |label: &str| {
            if reason.is_empty() {
                format!("{label} {what}")
            } else {
                format!("{label} {what}: {reason}")
            }
        };
        lines.push(match entry.disposition() {
            Disposition::Removed => format!("Removed {what}"),
            Disposition::WouldRemove => format!("Would remove {what}"),
            Disposition::Kept => with_reason("Kept"),
            Disposition::Protected => with_reason("Protected"),
            Disposition::Failed => with_reason("Failed"),
        });
    }
    for line in &report.skipped {
        lines.push(format!("Skipped {line}"));
    }
    let mut failures = report.errors.clone();
    if !dry {
        let hosts_left = report.entries.iter().any(|entry| {
            entry.item.kind == DataKind::NetworkHosts
                && !matches!(
                    entry.disposition(),
                    Disposition::Removed | Disposition::WouldRemove
                )
        }) || report.skipped_kinds.contains(&DataKind::NetworkHosts);
        if hosts_left {
            failures.push(
                "the global network approvals (network-hosts) may still be in effect; \
                 `ww data list --kind network-hosts` shows what is left"
                    .to_owned(),
            );
        }
    }
    (lines, failures)
}

async fn execute(
    env: &Env,
    loc: &Locations,
    args: &UninstallArgs,
    plan: &Plan,
    path_kind: Option<u32>,
) -> Result<()> {
    let dry = args.dry_run;
    if !confirm(args, plan)? {
        println!("Cancelled; nothing was changed.");
        return Ok(());
    }
    let mut failures = Vec::new();
    if plan.data {
        // Refuses while a host owns the store (store_owned), before any binary is touched.
        let selector = Selector {
            id: None,
            all: true,
            expired: false,
            orphaned: false,
        };
        let report = cli_data::run_purge(loc, DataKind::All, &selector, true, dry).await?;
        let (lines, data_failures) = render_data_report(&report, dry);
        for line in &lines {
            println!("{line}");
        }
        failures.extend(data_failures);
        if report.entries.is_empty() {
            println!("No stored data found.");
        }
        #[cfg(unix)]
        review_store_step(loc, dry, &mut failures);
    } else {
        println!("Stored data kept (--keep-data); `ww data list` shows where it is.");
    }
    let mut scheduled = Vec::new();
    let mut emptied = false;
    for binary in &plan.binaries {
        match &binary.action {
            BinaryAction::Skip(reason) => {
                println!("Skipped {}: {reason}", binary.path.display())
            }
            BinaryAction::ScheduleDelete => scheduled.push(binary.path.clone()),
            BinaryAction::Remove if dry => println!("Would remove {}", binary.path.display()),
            BinaryAction::Remove => match fs::remove_file(&binary.path) {
                Ok(()) => {
                    emptied = true;
                    println!("Removed {}", binary.path.display());
                }
                Err(error) => failures.push(format!("{}: {error}", binary.path.display())),
            },
        }
    }
    let mut dirs = Vec::new();
    if let Some(dir) = &plan.install_dir {
        dirs.push(dir.clone());
        // Default layout Programs\werkWorker\bin: drop the product folder too once empty.
        if let Some(parent) = dir.parent()
            && parent.file_name().is_some_and(|n| n == "werkWorker")
        {
            dirs.push(parent.to_path_buf());
        }
    }
    if !scheduled.is_empty() {
        if dry {
            for file in &scheduled {
                println!(
                    "Would schedule deletion of {} (running program) after it exits",
                    file.display()
                );
            }
        } else {
            match schedule_delete(&scheduled, &dirs) {
                Ok(message) => println!("{message}"),
                Err(error) => failures.push(error.message),
            }
        }
    } else if emptied && !dry {
        for dir in &dirs {
            // Only succeeds when the directory is empty.
            let _ = fs::remove_dir(dir);
        }
    }
    if let Some(edit) = &plan.path_edit {
        if dry {
            println!(
                "Would remove {} from the user PATH:\n  before: {}\n  after:  {}",
                plan.install_dir
                    .as_ref()
                    .map_or(String::new(), |d| d.display().to_string()),
                edit.before,
                edit.after
            );
        } else {
            match write_user_path(&edit.after, path_kind) {
                Ok(()) => println!(
                    "Removed the install directory from the user PATH. Open a new terminal."
                ),
                Err(error) => failures.push(format!("PATH: {error}")),
            }
        }
    }
    for note in &plan.notes {
        println!("{note}");
    }
    let _ = env;
    if !dry && !failures.is_empty() {
        return Err(WorkerError::new(
            "uninstall_failed",
            format!("Some parts could not be removed: {}", failures.join("; ")),
        ));
    }
    if dry {
        println!("Dry run: nothing was changed.");
    } else {
        println!(
            "Done. Saved program versions (`ww cache list --kind backup`) and temporary files (`ww tmp list`) have their own commands; LPAC profiles are removed with `ww sandbox remove-workspace-profiles`."
        );
    }
    Ok(())
}

#[cfg(windows)]
fn write_user_path(value: &str, kind: Option<u32>) -> std::io::Result<()> {
    use windows_sys::Win32::System::Registry::REG_EXPAND_SZ;
    user_env::write_path(value, kind.unwrap_or(REG_EXPAND_SZ))
}
#[cfg(not(windows))]
fn write_user_path(_value: &str, _kind: Option<u32>) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_binary(path: &Path) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut bytes = vec![0u8; 3 * (1 << 20) + 17];
        bytes.extend_from_slice(MARKER);
        bytes.extend_from_slice(b"tail");
        fs::write(path, bytes).unwrap();
    }
    fn env(windows: bool, dir: Option<PathBuf>, exe: Option<PathBuf>) -> Env {
        Env {
            install_dir: dir,
            home: None,
            windows,
            current_exe: exe,
            ignored: Vec::new(),
        }
    }

    fn args(keep_data: bool) -> UninstallArgs {
        UninstallArgs {
            dry_run: true,
            remove_path: false,
            keep_data,
            yes: true,
        }
    }

    /// The install folder itself follows `user_dirs::install_dir_from` (its tests hold the
    /// matrix); the plan shows exactly that folder.
    #[test]
    fn the_plan_uses_the_resolved_install_folder() {
        let fixture = tempfile::tempdir().unwrap();
        let bin = fixture.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        let e = env(false, Some(bin.clone()), None);
        let planned = plan(&e, &Locations::default(), &args(true), None).unwrap();
        assert_eq!(planned.install_dir, Some(bin));
        let planned = plan(
            &env(false, None, None),
            &Locations::default(),
            &args(true),
            None,
        )
        .unwrap();
        assert_eq!(planned.install_dir, None);
    }

    #[test]
    fn the_plan_refuses_an_ignored_variable_and_names_it() {
        let ignored = |variable: &'static str| {
            let mut e = env(false, None, None);
            e.ignored = vec![user_dirs::Ignored {
                variable,
                value: "rel".into(),
                reason: user_dirs::Reason::Relative,
            }];
            e
        };
        let error = plan(
            &ignored("WERK_WORKER_INSTALL_DIR"),
            &Locations::default(),
            &args(true),
            None,
        )
        .err()
        .unwrap();
        assert_eq!(error.code, "cleanup_path");
        assert!(
            error.message.contains("WERK_WORKER_INSTALL_DIR"),
            "{}",
            error.message
        );
        // A variable of a stored-data folder matters unless the data is kept.
        let loc = Locations {
            ignored: vec![cli_data::IgnoredVariable {
                variable: "XDG_DATA_HOME".into(),
                value: "rel".into(),
                using: None,
            }],
            ..Default::default()
        };
        let none = env(false, None, None);
        let error = plan(&none, &loc, &args(false), None).err().unwrap();
        assert_eq!(error.code, "cleanup_path");
        assert!(error.message.contains("XDG_DATA_HOME"), "{}", error.message);
        assert!(plan(&none, &loc, &args(true), None).is_ok());
    }

    #[test]
    fn plan_removes_only_verified_werkworker_binaries() {
        let fixture = tempfile::tempdir().unwrap();
        let bin = fixture.path().join("bin");
        fake_binary(&bin.join("ww"));
        fs::write(bin.join("werk-worker"), b"some other program").unwrap();
        let plan = plan_binaries(&env(false, Some(bin.clone()), None), &bin).unwrap();
        let by_name = |name: &str| {
            plan.iter()
                .find(|b| b.path.file_name().unwrap() == name)
                .unwrap()
                .action
                .clone()
        };
        assert_eq!(by_name("ww"), BinaryAction::Remove);
        assert!(matches!(by_name("werk-worker"), BinaryAction::Skip(_)));
    }

    #[test]
    fn windows_helpers_follow_the_main_binaries_and_running_exe_is_scheduled() {
        let fixture = tempfile::tempdir().unwrap();
        let bin = fixture.path().join("bin");
        for name in binary_names(true) {
            if name.contains("windows-") {
                fs::create_dir_all(&bin).unwrap();
                fs::write(bin.join(name), b"helper").unwrap();
            } else {
                fake_binary(&bin.join(name));
            }
        }
        let running = fs::canonicalize(bin.join("ww.exe")).unwrap();
        let plan = plan_binaries(&env(true, Some(bin.clone()), Some(running)), &bin).unwrap();
        assert_eq!(plan.len(), 4);
        for binary in &plan {
            let name = binary
                .path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let expected = if name == "ww.exe" {
                BinaryAction::ScheduleDelete
            } else {
                BinaryAction::Remove
            };
            assert_eq!(binary.action, expected, "{name}");
        }
        // Helpers without a verified main binary are not touched.
        let lone = fixture.path().join("lone");
        fs::create_dir_all(&lone).unwrap();
        fs::write(lone.join("ww-windows-runner.exe"), b"helper").unwrap();
        let plan = plan_binaries(&env(true, Some(lone.clone()), None), &lone).unwrap();
        assert!(matches!(plan[0].action, BinaryAction::Skip(_)));
    }

    #[test]
    fn the_macos_helper_goes_with_the_main_binaries_and_never_alone() {
        let fixture = tempfile::tempdir().unwrap();
        let bin = fixture.path().join("bin");
        fake_binary(&bin.join("ww"));
        fake_binary(&bin.join("werk-worker"));
        fs::write(bin.join(MACOS_TREE_HELPER), b"helper").unwrap();
        let plan = plan_binaries(&env(false, Some(bin.clone()), None), &bin).unwrap();
        assert_eq!(plan.len(), 3);
        assert!(
            plan.iter()
                .all(|binary| binary.action == BinaryAction::Remove)
        );
        assert!(
            plan.iter()
                .any(|binary| binary.path.ends_with(MACOS_TREE_HELPER))
        );
        // Without a verified main binary the helper is not touched; a missing one is not listed.
        let lone = fixture.path().join("lone");
        fs::create_dir_all(&lone).unwrap();
        fs::write(lone.join(MACOS_TREE_HELPER), b"helper").unwrap();
        let plan = plan_binaries(&env(false, Some(lone.clone()), None), &lone).unwrap();
        assert!(matches!(plan[0].action, BinaryAction::Skip(_)));
        let linux_like = fixture.path().join("linux");
        fake_binary(&linux_like.join("ww"));
        let plan = plan_binaries(&env(false, Some(linux_like.clone()), None), &linux_like).unwrap();
        assert_eq!(plan.len(), 1);
    }

    #[test]
    fn plan_refuses_repositories_and_target() {
        let fixture = tempfile::tempdir().unwrap();
        let repo_bin = fixture.path().join("repo/bin");
        fs::create_dir_all(fixture.path().join("repo/.git")).unwrap();
        fake_binary(&repo_bin.join("ww"));
        let error = plan_binaries(&env(false, Some(repo_bin.clone()), None), &repo_bin)
            .err()
            .unwrap();
        assert_eq!(error.code, "data_protected_path");
        let target_bin = fixture.path().join("x/target/release");
        fake_binary(&target_bin.join("ww"));
        assert!(plan_binaries(&env(false, Some(target_bin.clone()), None), &target_bin).is_err());
    }

    #[test]
    fn path_entry_is_removed_case_insensitively_and_others_keep_their_spelling() {
        let dir = Path::new(r"C:\Users\x\AppData\Local\Programs\werkWorker\bin");
        let path = r"C:\Windows;c:\users\X\appdata\local\programs\werkworker\bin\;D:\Tools\;";
        assert_eq!(
            remove_path_entry(path, dir).unwrap(),
            r"C:\Windows;D:\Tools\;"
        );
        assert_eq!(remove_path_entry(r"C:\Windows;D:\Tools", dir), None);
        // Duplicates all go; an unrelated prefix match stays.
        let doubled = format!("{};{};{}x", dir.display(), dir.display(), dir.display());
        assert_eq!(
            remove_path_entry(&doubled, dir).unwrap(),
            format!("{}x", dir.display())
        );
    }

    #[test]
    fn delayed_delete_script_retries_removes_dirs_and_itself() {
        let script = delayed_delete_script(
            &[PathBuf::from(r"C:\a b\ww.exe")],
            &[PathBuf::from(r"C:\a b")],
        );
        assert!(script.contains("del /f /q \"C:\\a b\\ww.exe\""));
        assert!(script.contains("goto w0"));
        assert!(script.contains("rmdir \"C:\\a b\""));
        assert!(script.trim_end().ends_with("del /f /q \"%~f0\""));
        assert!(script.contains("\r\n"));
        let percent = delayed_delete_script(&[PathBuf::from("C:\\50%\\ww.exe")], &[]);
        assert!(percent.contains("50%%"));
    }

    /// Review net-5 M-4: what `ww uninstall` prints for the data part is what the purge did,
    /// and a global approval that was not removed ends the run with an error.
    mod data_report {
        use super::*;
        use crate::cli_data::{Item, Outcome, PurgeReport};

        fn outcome(kind: DataKind, name: &str, action: &str) -> Outcome {
            Outcome {
                item: Item::for_test(kind, PathBuf::from(name)),
                action: action.to_owned(),
            }
        }

        fn report(entries: Vec<Outcome>) -> PurgeReport {
            PurgeReport {
                entries,
                ..Default::default()
            }
        }

        const HINT: &str = "ww data list --kind network-hosts";

        #[test]
        fn removed_and_would_remove_lines_say_what_the_purge_did() {
            let entries = || {
                vec![
                    outcome(DataKind::NetworkHosts, "network-hosts.json", "removed"),
                    outcome(DataKind::Stray, "a.tmp", "would remove"),
                ]
            };
            let (lines, failures) = render_data_report(&report(entries()), false);
            assert_eq!(
                lines,
                [
                    "Removed network-hosts.json (network-hosts)",
                    "Would remove a.tmp (stray)"
                ]
            );
            assert!(failures.is_empty(), "{failures:?}");
        }

        #[test]
        fn a_protected_list_and_a_kept_lock_are_shown_and_fail_a_real_run_only() {
            let entries = || {
                vec![
                    outcome(
                        DataKind::NetworkHosts,
                        "network-hosts.json",
                        "protected: it is a link",
                    ),
                    outcome(
                        DataKind::NetworkHosts,
                        "network-hosts.lock",
                        "kept: the host list exists",
                    ),
                ]
            };
            let (lines, failures) = render_data_report(&report(entries()), false);
            assert_eq!(
                lines,
                [
                    "Protected network-hosts.json (network-hosts): it is a link",
                    "Kept network-hosts.lock (network-hosts): the host list exists"
                ]
            );
            assert_eq!(
                failures.len(),
                1,
                "one summary, not one per entry: {failures:?}"
            );
            assert!(failures[0].contains(HINT), "{failures:?}");
            assert!(
                failures[0].contains("may still be in effect"),
                "{failures:?}"
            );
            // A dry run reports and fails nothing.
            let (lines, failures) = render_data_report(&report(entries()), true);
            assert_eq!(lines.len(), 2);
            assert!(failures.is_empty(), "{failures:?}");
        }

        #[test]
        fn a_failed_delete_of_the_list_fails_with_the_reason_shown() {
            let failed = outcome(DataKind::NetworkHosts, "network-hosts.json", "failed: busy");
            let (lines, failures) = render_data_report(&report(vec![failed]), false);
            assert_eq!(lines, ["Failed network-hosts.json (network-hosts): busy"]);
            assert!(failures.iter().any(|f| f.contains(HINT)), "{failures:?}");
        }

        #[test]
        fn a_skipped_network_hosts_kind_is_shown_and_fails_a_real_run() {
            let skipped = |kind: DataKind, line: &str| PurgeReport {
                skipped: vec![line.to_owned()],
                skipped_kinds: vec![kind],
                ..Default::default()
            };
            let hosts = skipped(
                DataKind::NetworkHosts,
                "network-hosts: in use: another process is changing the host list",
            );
            let (lines, failures) = render_data_report(&hosts, false);
            assert_eq!(
                lines,
                ["Skipped network-hosts: in use: another process is changing the host list"]
            );
            assert!(failures.iter().any(|f| f.contains(HINT)), "{failures:?}");
            assert!(render_data_report(&hosts, true).1.is_empty());
            // Another kind that was skipped is shown and fails nothing here.
            let other = skipped(DataKind::SandboxCargoCache, "sandbox-cargo-cache: busy");
            let (lines, failures) = render_data_report(&other, false);
            assert_eq!(lines, ["Skipped sandbox-cargo-cache: busy"]);
            assert!(failures.is_empty(), "{failures:?}");
        }

        #[test]
        fn a_protected_entry_of_another_kind_is_shown_without_a_failure() {
            let entries = vec![outcome(
                DataKind::Stray,
                "left.tmp",
                "protected: it is a link",
            )];
            let (lines, failures) = render_data_report(&report(entries), false);
            assert_eq!(lines, ["Protected left.tmp (stray): it is a link"]);
            assert!(failures.is_empty(), "{failures:?}");
        }

        /// The real purge of a symlinked list (a stow-style setup): the list is protected and
        /// stays, the rendering says so and the run fails; nothing says "Removed".
        #[cfg(unix)]
        #[tokio::test]
        async fn a_symlinked_list_is_reported_as_protected_and_fails_the_uninstall() {
            use crate::cli_data::{Locations, Selector};
            use std::time::Duration;
            use werk_worker::net_proxy::{allowlist::grant_for, user_hosts};
            let dir = tempfile::tempdir().unwrap();
            let folder = fs::canonicalize(dir.path()).unwrap().join("cfg/werkworker");
            let list = folder.join(user_hosts::FILE_NAME);
            let mut grant = grant_for("github.com");
            grant.preapproved = true;
            user_hosts::add(&list, &[grant]).unwrap();
            let target = folder.join("target.json");
            fs::rename(&list, &target).unwrap();
            std::os::unix::fs::symlink(&target, &list).unwrap();
            let loc = Locations {
                config_dir: Some(folder.clone()),
                network_hosts: Some(list.clone()),
                network_hosts_wait: Some(Duration::from_millis(300)),
                ..Default::default()
            };
            let selector = Selector {
                id: None,
                all: true,
                expired: false,
                orphaned: false,
            };
            let report = cli_data::run_purge(&loc, DataKind::All, &selector, true, false)
                .await
                .unwrap();
            let (lines, failures) = render_data_report(&report, false);
            assert!(fs::symlink_metadata(&list).is_ok() && target.exists());
            let shown = lines.join("\n");
            assert!(shown.contains("Protected"), "{shown}");
            assert!(
                !lines
                    .iter()
                    .any(|l| l.starts_with("Removed") && l.contains("network-hosts.json")),
                "{shown}"
            );
            assert!(failures.iter().any(|f| f.contains(HINT)), "{failures:?}");
        }
    }
}
