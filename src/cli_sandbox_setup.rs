//! `ww sandbox setup | remove | status`: guided setup, removal and status of the Windows
//! process-tree sandbox.
//!
//! The elevated step is a single launch of `ww-windows-provision.exe` through
//! `ShellExecuteExW` with the `runas` verb. Everything else (detection, preview, the trusted
//! host configuration, the self-check) runs as the normal user.
// Detection, confirmation and tree-copy helpers serve the Windows provisioning only.
#![cfg_attr(not(windows), allow(dead_code))]
use clap::Args;
use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};
use werk_worker::{Result, WorkerError};

#[derive(Clone, Debug, Args)]
pub struct SetupArgs {
    /// Copy the complete Rust toolchain (docs, sources, other targets, debug symbols) instead
    /// of only what building and testing for the host target needs.
    #[arg(long)]
    pub full_toolchain: bool,
    /// New directory for the sandbox workspace (default: %USERPROFILE%\werkworker-workspace).
    /// It must not exist yet; the sandbox account gets write access there and nowhere else.
    #[arg(long)]
    pub workspace: Option<PathBuf>,
    /// Do not ask for confirmation (the administrator prompt still appears).
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Print the preview and a request summary without changing anything or asking for
    /// elevation.
    #[arg(long)]
    pub dry_run: bool,
    /// With --dry-run: print the complete provisioning request as JSON.
    #[arg(long, requires = "dry_run")]
    pub json: bool,
    /// After the setup, attach this existing project folder (a second administrator prompt).
    #[arg(long, value_name = "DIR")]
    pub existing_folder: Option<PathBuf>,
    /// Allow network for approved hosts (git, pip) through a local proxy. Adds loopback-only
    /// permit filters for the sandbox account on a fixed port range and a loopback exemption
    /// for its app container; unknown hosts stay blocked. Approve hosts afterwards with
    /// `ww sandbox net allow --global <host>` (every project) or `--net-allow <host>` on
    /// `ww run` / `ww tui` (this run only).
    #[arg(long)]
    pub network: bool,
    /// Loopback port range of the proxy, `START-END`, at most 16 ports inside 1024-65535
    /// (default 47820-47829).
    #[arg(long, value_name = "START-END", requires = "network")]
    pub network_ports: Option<String>,
    /// PEM bundle of the certificate authorities the sandbox trusts for approved hosts
    /// (default: the bundle of Git for Windows in Program Files).
    #[arg(long, value_name = "FILE", requires = "network")]
    pub ca_bundle: Option<PathBuf>,
    /// With --network: copy Git for Windows into the sandbox (default: when found in Program
    /// Files). This flag makes a missing Git an error.
    #[arg(long, requires = "network", conflicts_with = "no_git")]
    pub with_git: bool,
    /// With --network: copy Python (pip) into the sandbox (default: when a Python 3 install is
    /// found). This flag makes a missing Python an error.
    #[arg(long, requires = "network", conflicts_with = "no_python")]
    pub with_python: bool,
    /// With --network: do not copy Git.
    #[arg(long, requires = "network")]
    pub no_git: bool,
    /// With --network: do not copy Python.
    #[arg(long, requires = "network")]
    pub no_python: bool,
    /// Linux and macOS: Rust toolchain directory (with bin/cargo and bin/rustc) the
    /// process-tree sandbox may read (mounted read-only on Linux). Without it the rustup
    /// default toolchain is proposed and saved only with --yes. Not used on Windows.
    #[arg(long, value_name = "DIR")]
    pub toolchain: Option<PathBuf>,
    /// macOS: developer directory (the one `xcode-select -p` prints) whose SDK and linker the
    /// process-tree sandbox may read. Without it the active one is proposed and saved only
    /// with --yes. `xcode-select -s` is never run. Not used on Windows or Linux.
    #[arg(long, value_name = "DIR")]
    pub developer_dir: Option<PathBuf>,
    /// macOS: an extra directory the process-tree sandbox may read and execute from, for
    /// example `--toolchain-dir /opt/homebrew`. Repeatable, at most 16; it replaces the saved
    /// list (without the flag the saved list is kept). It widens what a sandboxed run can
    /// read and exec, so it is never implied. Not used on Windows or Linux.
    #[arg(long = "toolchain-dir", value_name = "DIR")]
    pub toolchain_dirs: Vec<PathBuf>,
}

#[derive(Clone, Debug, Args)]
pub struct RemoveArgs {
    /// Remove a leftover runtime folder that has no saved settings entry (see `ww sandbox status`).
    #[arg(long, value_name = "DIR")]
    pub runtime: Option<PathBuf>,
    /// Keep the workspace without asking (it is kept by default; you are asked separately).
    #[arg(long, conflicts_with = "remove_workspace")]
    pub keep_workspace: bool,
    /// Also delete the workspace, without the separate question. `--yes` alone keeps it.
    #[arg(long)]
    pub remove_workspace: bool,
    /// Do not ask for confirmation (the administrator prompt still appears).
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Show what would be removed without changing anything or asking for elevation.
    #[arg(long)]
    pub dry_run: bool,
    /// Print the elevated tool's full JSON report instead of the summary.
    #[arg(long)]
    pub json: bool,
    /// Remove the sandbox even if an attached project folder cannot be detached (it keeps its
    /// sandbox permissions and the report names it). Without this flag removal is refused.
    #[arg(long)]
    pub keep_unrestorable_attachments: bool,
}

#[derive(Clone, Debug, Args)]
pub struct AttachArgs {
    /// Existing project folder to use as a sandbox workspace. Only folders you own on a local
    /// NTFS drive; permissions are added to the existing ones and undone by `detach`.
    pub folder: PathBuf,
    /// Text file with more protected paths (one per line: `write <path>` or `secret <name>`),
    /// added to the built-in table: werkWorker's own folders, repository data, editor, hook, CI
    /// and tool settings (for example .git, .vscode, .github/workflows, .cargo/config.toml,
    /// .npmrc), and secret files (.env*, *.pem, *.key). The full list and the classes are in
    /// docs/security.md#protected-paths.
    #[arg(long, value_name = "FILE")]
    pub deny_file: Option<PathBuf>,
    /// Do not ask for confirmation (also confirms folders with more than 100,000 files and
    /// folders; the administrator prompt still appears).
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Show the plan without changing anything or asking for elevation.
    #[arg(long)]
    pub dry_run: bool,
    /// Print the elevated tool's full JSON report instead of the summary.
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Debug, Args)]
pub struct DetachArgs {
    /// Attached project folder whose original permissions are restored. The folder and its
    /// files are never deleted.
    pub folder: PathBuf,
    /// Do not ask for confirmation (the administrator prompt still appears).
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Show the plan without changing anything or asking for elevation.
    #[arg(long)]
    pub dry_run: bool,
    /// Print the elevated tool's full JSON report instead of the summary.
    #[arg(long)]
    pub json: bool,
}

#[derive(Clone, Debug, Args)]
pub struct ReviewArgs {
    /// Mark one finding as reviewed by its full path as listed (for scripts, or a path you type
    /// yourself: never paste a listed path, the sandbox chose it). The finding is cleared; an
    /// object you own also gets the sandbox deny, so the sandbox cannot change it afterwards.
    #[arg(long, value_name = "PATH")]
    pub accept: Option<PathBuf>,
    /// Mark exactly one finding as reviewed by the id the listing shows (the way to prefer: an
    /// id holds no name the sandbox chose). On macOS and Linux it also drops one pending check
    /// (only when its folder is gone from its path or its run file is broken).
    #[arg(long, value_name = "ID", conflicts_with = "accept")]
    pub accept_id: Option<String>,
}

#[derive(Clone, Debug, Args)]
pub struct StatusArgs {
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

// ---------------------------------------------------------------------------------------
// Toolchain detection (pure functions over a directory layout; testable with fake trees)
// ---------------------------------------------------------------------------------------

/// The narrow toolchain subsets that are copied into the sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Toolchain {
    pub sysroot: PathBuf,
    pub msvc_version: String,
    pub msvc_bin: PathBuf,
    pub msvc_lib: PathBuf,
    pub sdk_version: String,
    pub sdk_um: PathBuf,
    pub sdk_ucrt: PathBuf,
}

impl Toolchain {
    /// Order matters: `{toolchain0}` .. `{toolchain4}` in the request environment.
    pub fn sources(&self) -> Vec<PathBuf> {
        vec![
            self.sysroot.clone(),
            self.msvc_bin.clone(),
            self.msvc_lib.clone(),
            self.sdk_um.clone(),
            self.sdk_ucrt.clone(),
        ]
    }
}

fn missing(what: &str, hint: &str) -> WorkerError {
    WorkerError::new("sandbox_toolchain_missing", format!("{what}. {hint}"))
}

/// Numeric dotted version, `None` for anything else (`10.0.26100.0`, `14.51.36231`).
fn parse_version(name: &str) -> Option<Vec<u64>> {
    let parts: Option<Vec<u64>> = name.split('.').map(|p| p.parse().ok()).collect();
    parts.filter(|p| p.len() >= 2)
}

/// Newest numeric-version subdirectory of `dir` that contains all `required` relative paths.
fn newest_version(dir: &Path, required: &[&str]) -> Option<(String, PathBuf)> {
    let mut candidates: Vec<(Vec<u64>, String, PathBuf)> = std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            let version = parse_version(&name)?;
            let ordinary = std::fs::symlink_metadata(&path)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false);
            (ordinary && required.iter().all(|r| path.join(r).exists()))
                .then_some((version, name, path))
        })
        .collect();
    candidates.sort();
    candidates.pop().map(|(_, name, path)| (name, path))
}

/// Pure detection over directories. `sysroot` is the real toolchain directory printed by
/// `rustc --print sysroot`, `vs_install` the Visual Studio installation path from vswhere and
/// `kits10` the `Windows Kits\10` directory.
pub fn detect_toolchain(sysroot: &Path, vs_install: &Path, kits10: &Path) -> Result<Toolchain> {
    for required in ["bin/rustc.exe", "bin/cargo.exe", "lib/rustlib"] {
        if !sysroot.join(required).exists() {
            return Err(missing(
                &format!(
                    "The Rust directory {} is not a complete toolchain (missing {required})",
                    sysroot.display()
                ),
                "Install a native MSVC toolchain with rustup (stable-x86_64-pc-windows-msvc).",
            ));
        }
    }
    let (msvc_version, msvc) = newest_version(
        &vs_install.join("VC").join("Tools").join("MSVC"),
        &["bin/Hostx64/x64/link.exe", "lib/x64"],
    )
    .ok_or_else(|| {
        missing(
            &format!(
                "No MSVC toolset with a linker was found under {}",
                vs_install.display()
            ),
            "Install the Visual Studio Build Tools workload 'Desktop development with C++'.",
        )
    })?;
    let (sdk_version, sdk) = newest_version(&kits10.join("Lib"), &["um/x64", "ucrt/x64"])
        .ok_or_else(|| {
            missing(
                &format!(
                    "No Windows SDK libraries were found under {}",
                    kits10.join("Lib").display()
                ),
                "Install a Windows 10 or 11 SDK with the Visual Studio installer.",
            )
        })?;
    Ok(Toolchain {
        sysroot: sysroot.to_path_buf(),
        msvc_version,
        msvc_bin: msvc.join("bin").join("Hostx64").join("x64"),
        msvc_lib: msvc.join("lib").join("x64"),
        sdk_version,
        sdk_um: sdk.join("um").join("x64"),
        sdk_ucrt: sdk.join("ucrt").join("x64"),
    })
}

/// The only target the sandbox builds for.
pub const HOST_TRIPLE: &str = "x86_64-pc-windows-msvc";

/// Parts of a Rust sysroot that building and testing for [`HOST_TRIPLE`] never reads: docs and
/// man pages, the standard library sources, the standard libraries of other targets, rust-analyzer's
/// helper and debug symbols. `cargo build` and `cargo test` (including doc tests) were verified
/// to work without them. Relative paths below the sysroot, or `*.ext` file-name suffixes.
pub fn sysroot_excludes(sysroot: &Path) -> Vec<String> {
    let mut excludes: Vec<String> = [
        "share",
        "libexec",
        "lib/rustlib/src",
        "lib/rustlib/rustc-src",
    ]
    .map(str::to_owned)
    .to_vec();
    if let Ok(targets) = std::fs::read_dir(sysroot.join("lib").join("rustlib")) {
        for entry in targets.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
            if is_dir
                && !name.eq_ignore_ascii_case(HOST_TRIPLE)
                && !["etc", "src", "rustc-src"].contains(&name.to_ascii_lowercase().as_str())
            {
                excludes.push(format!("lib/rustlib/{name}"));
            }
        }
    }
    excludes.push("*.pdb".into());
    excludes.sort();
    excludes
}

/// `runtime-*` folders below `%LOCALAPPDATA%\werkWorker\sandbox` other than `keep`: leftovers
/// of a removed or failed setup that still occupy disk space.
pub fn orphan_runtimes(local_app_data: &Path, keep: Option<&Path>) -> Vec<PathBuf> {
    let base = local_app_data.join("werkWorker").join("sandbox");
    let mut found: Vec<PathBuf> = std::fs::read_dir(base)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            e.file_name().to_string_lossy().starts_with("runtime-")
                && e.file_type().is_ok_and(|t| t.is_dir())
        })
        .map(|e| e.path())
        .filter(|p| keep.is_none_or(|k| k != p))
        .collect();
    found.sort();
    found
}

fn run_capture(program: &Path, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|text| !text.is_empty())
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Detect the toolchain of this machine: `rustc --print sysroot`, vswhere, `Windows Kits\10`.
pub fn detect_installed_toolchain() -> Result<Toolchain> {
    let sysroot = run_capture(Path::new("rustc"), &["--print", "sysroot"])
        .map(PathBuf::from)
        .ok_or_else(|| {
            missing(
                "rustc was not found or did not report its directory",
                "Install Rust with rustup (https://rustup.rs) and make sure `rustc` works.",
            )
        })?;
    let x86 =
        env_path("ProgramFiles(x86)").unwrap_or_else(|| PathBuf::from(r"C:\Program Files (x86)"));
    let vswhere = x86
        .join("Microsoft Visual Studio")
        .join("Installer")
        .join("vswhere.exe");
    let vs = run_capture(
        &vswhere,
        &["-latest", "-products", "*", "-property", "installationPath"],
    )
    .map(PathBuf::from)
    .ok_or_else(|| {
        missing(
            "Visual Studio or the Build Tools were not found (vswhere reported no installation)",
            "Install the Visual Studio Build Tools workload 'Desktop development with C++'.",
        )
    })?;
    detect_toolchain(&sysroot, &vs, &x86.join("Windows Kits").join("10"))
}

// ---------------------------------------------------------------------------------------
// Sizes and times
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeStats {
    pub bytes: u64,
    pub files: u64,
    pub newest: Option<SystemTime>,
}

fn is_link(metadata: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_type().is_symlink() || metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

/// Size, file count and newest modification time below `root`; links are counted as
/// entries but never followed.
pub fn tree_stats(root: &Path) -> TreeStats {
    let mut stats = TreeStats::default();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            if let Ok(modified) = metadata.modified() {
                stats.newest = stats.newest.max(Some(modified));
            }
            if is_link(&metadata) {
                continue;
            }
            if metadata.is_dir() {
                pending.push(entry.path());
            } else {
                stats.files += 1;
                stats.bytes += metadata.len();
            }
        }
    }
    stats
}

/// `2026-11-22 17:31 UTC`, without a date library.
pub fn format_utc(time: SystemTime) -> String {
    let seconds = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rest) = ((seconds / 86_400) as i64, seconds % 86_400);
    // Civil-from-days (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        rest / 3600,
        rest % 3600 / 60
    )
}

fn human(bytes: u64) -> String {
    crate::cli_sandbox::human_bytes(bytes)
}

pub fn human_size(bytes: u64) -> String {
    human(bytes)
}

#[cfg(not(windows))]
fn not_supported() -> WorkerError {
    WorkerError::new(
        "sandbox_setup_unsupported",
        "The guided process sandbox setup is not supported yet on this system. It currently exists for Windows (account sandbox), Linux and macOS (`ww sandbox setup`, process-tree profile).",
    )
}

/// `[y/N]` question; anything but an explicit yes is No.
/// With `json`, the question goes to stderr so stdout carries only the JSON document.
fn ask_default_no(question: &str, json: bool) -> Result<bool> {
    ask_default_no_with(
        channel(json, &mut std::io::stdout(), &mut std::io::stderr()),
        &mut std::io::stdin().lock(),
        question,
    )
}

fn ask_default_no_with(
    out: &mut dyn std::io::Write,
    input: &mut dyn std::io::BufRead,
    question: &str,
) -> Result<bool> {
    write!(out, "{question} [y/N] ")?;
    out.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Where the human-readable text of a command goes: stdout, or stderr when `json` says stdout
/// carries only the JSON document.
fn channel<'a>(
    json: bool,
    out: &'a mut dyn std::io::Write,
    err: &'a mut dyn std::io::Write,
) -> &'a mut dyn std::io::Write {
    if json { err } else { out }
}

/// Prints `text` (no newline added) on the channel [`channel`] picks.
fn emit(json: bool, text: &str) {
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let target = channel(json, &mut out, &mut err);
    let _ = target.write_all(text.as_bytes());
    let _ = target.flush();
}

fn no_terminal_error() -> WorkerError {
    WorkerError::new(
        "invalid_arguments",
        "No terminal to ask for confirmation; pass --yes to continue without asking.",
    )
}

/// Whether the command can be confirmed at all: with `--yes`, or at a terminal. Checked
/// before the preview is printed, so a script gets the error instead of a preview and then
/// the error.
pub(crate) fn require_confirmation_path(yes: bool) -> Result<()> {
    confirmation_path(yes, std::io::IsTerminal::is_terminal(&std::io::stdin()))
}

fn confirmation_path(yes: bool, terminal: bool) -> Result<()> {
    if yes || terminal {
        Ok(())
    } else {
        Err(no_terminal_error())
    }
}

pub(crate) fn confirm(question: &str) -> Result<bool> {
    confirm_to(question, false)
}

/// [`confirm`]; with `json` the question goes to stderr (stdout carries only the JSON).
pub(crate) fn confirm_to(question: &str, json: bool) -> Result<bool> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        return Err(no_terminal_error());
    }
    confirm_with(
        channel(json, &mut std::io::stdout(), &mut std::io::stderr()),
        &mut std::io::stdin().lock(),
        question,
    )
}

fn confirm_with(
    out: &mut dyn std::io::Write,
    input: &mut dyn std::io::BufRead,
    question: &str,
) -> Result<bool> {
    write!(out, "{question} Type 'yes' to continue: ")?;
    out.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    Ok(answer.trim().eq_ignore_ascii_case("yes"))
}

// ---------------------------------------------------------------------------------------
// Non-Windows stubs
// ---------------------------------------------------------------------------------------

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub async fn setup(_: &SetupArgs, _plain: bool) -> Result<()> {
    Err(not_supported())
}
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub async fn remove(_: &RemoveArgs, _plain: bool) -> Result<()> {
    Err(not_supported())
}
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub async fn status(_: &StatusArgs, _plain: bool) -> Result<()> {
    Err(not_supported())
}
/// Linux has the process-tree profile (a toolchain entry in the host file), see
/// `cli_sandbox_linux`.
#[cfg(target_os = "linux")]
pub use crate::cli_sandbox_linux::{remove, setup, status};
/// macOS has the process-tree profile (`seatbelt-tree`), see `cli_sandbox_macos`.
#[cfg(target_os = "macos")]
pub use crate::cli_sandbox_macos::{remove, setup, status};
/// `ww sandbox review` on macOS and Linux reads the review store, see `cli_sandbox_review`.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use crate::cli_sandbox_review::review;
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub async fn review(_: &ReviewArgs, _plain: bool) -> Result<()> {
    Err(not_supported())
}
#[cfg(not(windows))]
pub async fn attach(_: &AttachArgs, _plain: bool) -> Result<()> {
    Err(not_supported())
}
#[cfg(not(windows))]
pub async fn detach(_: &DetachArgs, _plain: bool) -> Result<()> {
    Err(not_supported())
}
/// The TUI step is Windows-only.
#[cfg(not(windows))]
pub async fn tui_summary() -> Option<String> {
    None
}

#[cfg(windows)]
pub use windows::{attach, detach, remove, review, setup, status, tui_summary};

/// Full-screen wizards only for people at a terminal who did not ask for text output.
pub fn wants_tui(plain: bool, scripted: bool) -> bool {
    use std::io::IsTerminal;
    !plain && !scripted && std::io::stdout().is_terminal() && std::io::stdin().is_terminal()
}

#[cfg(windows)]
pub(crate) mod windows {
    use super::*;
    use serde_json::Value;
    use std::collections::BTreeMap;
    use werk_worker::{
        native_host_config::{self, HostConfig},
        runtime::{
            NativeSandboxConfig, ProcessLimits, Sandbox, WindowsProcessTreeConfig,
            windows_provision::{
                AttachmentHealth, AttachmentInfo, CONFIRM_OBJECTS, DenyList, DenyTarget,
                LINKER_ENVIRONMENT_KEY, ProvisionManifest, ProvisionRequest, ProxyPorts,
                deny_file_refusal, journal_less_reason, list_attachments, network, plan_attachment,
                removal_routes,
            },
        },
    };

    const PROVISIONER: &str = "ww-windows-provision.exe";
    const RUNNER: &str = "ww-windows-runner.exe";

    // -----------------------------------------------------------------------------------
    // Plan and preview
    // -----------------------------------------------------------------------------------

    #[derive(Clone)]
    pub struct PlanInputs {
        /// Explicit runtime folder (must not exist); default `runtime-N` below LocalAppData.
        pub runtime: Option<PathBuf>,
        /// Copy the whole sysroot instead of leaving out what building and testing never reads.
        pub full_toolchain: bool,
        pub local_app_data: PathBuf,
        pub user_profile: PathBuf,
        pub workspace: Option<PathBuf>,
        pub host_sid: String,
        pub executable_dir: PathBuf,
        pub config_path: PathBuf,
        /// Opt-in network through the local allowlist proxy.
        pub network: Option<NetworkChoice>,
    }

    /// The network option of a setup: a loopback port range and the CA bundle to trust.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct NetworkChoice {
        pub ports: ProxyPorts,
        /// `None`: use the Git for Windows bundle found in Program Files.
        pub ca_bundle: Option<PathBuf>,
        pub git: Extra,
        pub python: Extra,
    }

    /// Whether a tool is copied into the sandbox: when found (`Auto`), required, or never.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
    pub enum Extra {
        #[default]
        Auto,
        Required,
        Skip,
    }

    /// Default proxy ports: below the dynamic range of Windows (49152-65535), where outgoing
    /// connections take their source ports, and away from the ports of common developer tools
    /// (dev servers, databases, debuggers, Docker, Kubernetes, Jupyter, VPN clients all sit well
    /// below 40000 or in the 5000-9999 and 10000-30000 clusters). Ten ports keep the filters narrow.
    pub const DEFAULT_PROXY_PORTS: ProxyPorts = ProxyPorts {
        start: 47820,
        end: 47829,
    };
    /// First port of the Windows dynamic range; a proxy range may not reach it.
    pub const DYNAMIC_RANGE_START: u16 = 49152;

    impl NetworkChoice {
        pub fn from_args(args: &SetupArgs) -> Result<Option<Self>> {
            if !args.network {
                return Ok(None);
            }
            Ok(Some(Self {
                ports: args
                    .network_ports
                    .as_deref()
                    .map_or(Ok(DEFAULT_PROXY_PORTS), parse_ports)?,
                ca_bundle: args.ca_bundle.clone(),
                git: extra_of(args.with_git, args.no_git),
                python: extra_of(args.with_python, args.no_python),
            }))
        }
    }

    fn extra_of(with: bool, without: bool) -> Extra {
        if with {
            Extra::Required
        } else if without {
            Extra::Skip
        } else {
            Extra::Auto
        }
    }

    /// Ports of the range on which something already listens (setup warns about them; the
    /// startup probe fails for a foreign service). Binds loopback briefly and drops again.
    pub fn busy_ports(ports: &ProxyPorts) -> Vec<u16> {
        (ports.start..=ports.end)
            .filter(|port| {
                std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, *port)).is_err()
                    || matches!(
                        std::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, *port)),
                        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse
                    )
            })
            .collect()
    }

    /// A tool tree that is copied into the sandbox (Git for Windows, Python).
    #[derive(Clone, Debug)]
    pub struct ExtraTool {
        pub label: &'static str,
        pub source: PathBuf,
        pub excludes: Vec<String>,
        /// Directories (below the copy) that join `PATH`, as `\bin`-style suffixes.
        pub path: Vec<String>,
        pub stats: TreeStats,
    }

    /// Git for Windows below a Program Files folder (needs `cmd\git.exe`).
    pub fn git_candidates(program_files: &[PathBuf]) -> Vec<PathBuf> {
        program_files
            .iter()
            .map(|root| root.join("Git"))
            .filter(|git| git.join(r"cmd\git.exe").is_file())
            .collect()
    }

    /// Python 3 installs (newest first): `Programs\Python\Python3*` of the user and `Python3*`
    /// in Program Files, each with `python.exe` and a `Lib` folder.
    pub fn python_candidates(local_app_data: &Path, program_files: &[PathBuf]) -> Vec<PathBuf> {
        let mut bases = vec![local_app_data.join(r"Programs\Python")];
        bases.extend(program_files.iter().cloned());
        let mut found: Vec<(u64, PathBuf)> = bases
            .iter()
            .flat_map(|base| std::fs::read_dir(base).into_iter().flatten().flatten())
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                let digits = name.strip_prefix("Python3")?;
                let minor: u64 = digits.parse().ok()?;
                let dir = entry.path();
                (dir.join("python.exe").is_file() && dir.join("Lib").is_dir())
                    .then_some((minor, dir))
            })
            .collect();
        found.sort_by_key(|a| std::cmp::Reverse(a.0));
        found.into_iter().map(|(_, dir)| dir).collect()
    }

    fn program_files_dirs() -> Vec<PathBuf> {
        ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"]
            .iter()
            .filter_map(|name| env_path(name))
            .collect()
    }

    /// What Git needs for HTTPS clones: the launcher, its helpers, the C runtime and the shell
    /// tools. Documentation, headers, libraries and shared data are left out.
    pub fn git_tool(root: &Path) -> ExtraTool {
        // Newer releases use `ucrt64`, older ones `mingw64`.
        let sub = if root.join("ucrt64").is_dir() {
            "ucrt64"
        } else {
            "mingw64"
        };
        ExtraTool {
            label: "Git for Windows",
            source: root.to_path_buf(),
            excludes: [
                format!("{sub}/include"),
                format!("{sub}/lib"),
                format!("{sub}/share/doc"),
                format!("{sub}/share/licenses"),
                format!("{sub}/share/man"),
                format!("{sub}/share/locale"),
                "usr/share".into(),
                "tmp".into(),
            ]
            .to_vec(),
            path: vec![r"\cmd".into(), format!(r"\{sub}\bin"), r"\usr\bin".into()],
            stats: TreeStats::default(),
        }
    }

    /// Python with pip. Documentation, headers, Tk, tools, console stubs and the test suite are
    /// left out, and so is everything in `site-packages` except pip and its companions (the
    /// user's own packages are not part of a sandbox).
    pub fn python_tool(root: &Path) -> ExtraTool {
        let mut excludes: Vec<String> = [
            "Doc",
            "include",
            "libs",
            "share",
            "tcl",
            "Tools",
            "Scripts",
            "Lib/test",
            "Lib/idlelib",
            "Lib/turtledemo",
            "*.pdb",
        ]
        .iter()
        .map(|p| (*p).to_owned())
        .collect();
        let keep = |name: &str| {
            let lower = name.to_ascii_lowercase();
            [
                "pip",
                "setuptools",
                "pkg_resources",
                "wheel",
                "_distutils_hack",
                "distutils-precedence",
            ]
            .iter()
            .any(|k| lower.starts_with(k))
        };
        for entry in std::fs::read_dir(root.join(r"Lib\site-packages"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !keep(&name) {
                excludes.push(format!("Lib/site-packages/{name}"));
            }
        }
        ExtraTool {
            label: "Python",
            source: root.to_path_buf(),
            excludes,
            path: vec![String::new()],
            stats: TreeStats::default(),
        }
    }

    /// First reparse point (junction, symlink) the copy would meet; the provisioner refuses
    /// those, so setup must not start an elevated step that is bound to fail.
    pub fn first_reparse_point(root: &Path, excludes: &[String]) -> Option<PathBuf> {
        use std::os::windows::fs::MetadataExt;
        let mut pending = vec![(root.to_path_buf(), PathBuf::new())];
        while let Some((dir, relative)) = pending.pop() {
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let below = relative.join(entry.file_name());
                if werk_worker::runtime::windows_provision::is_excluded_path(&below, excludes) {
                    continue;
                }
                let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                if meta.file_attributes() & 0x400 != 0 {
                    return Some(entry.path());
                }
                if meta.is_dir() {
                    pending.push((entry.path(), below));
                }
            }
        }
        None
    }

    /// Resolves the tools the plan copies. `Auto` takes what is found, `Required` fails when
    /// nothing is found, `Skip` takes nothing.
    fn extra_tools(
        choice: &NetworkChoice,
        local_app_data: &Path,
        program_files: &[PathBuf],
        stats: &impl Fn(&Path, &[String]) -> TreeStats,
    ) -> Result<Vec<ExtraTool>> {
        let mut tools = Vec::new();
        let missing = |what: &str, hint: &str| {
            WorkerError::new(
                "sandbox_toolchain_missing",
                format!("{what} was not found. {hint}"),
            )
        };
        if choice.git != Extra::Skip {
            match git_candidates(program_files).first() {
                Some(root) => tools.push(git_tool(root)),
                None if choice.git == Extra::Required => {
                    return Err(missing(
                        "Git for Windows",
                        "Install it for all users or leave out --with-git.",
                    ));
                }
                None => {}
            }
        }
        if choice.python != Extra::Skip {
            match python_candidates(local_app_data, program_files).first() {
                Some(root) => tools.push(python_tool(root)),
                None if choice.python == Extra::Required => {
                    return Err(missing(
                        "Python 3",
                        "Install it or leave out --with-python.",
                    ));
                }
                None => {}
            }
        }
        for tool in &mut tools {
            if let Some(bad) = first_reparse_point(&tool.source, &tool.excludes) {
                return Err(WorkerError::new(
                    "sandbox_toolchain_missing",
                    format!(
                        "{} contains a link ({}) that cannot be copied into the sandbox; use --no-{} or a plain install.",
                        tool.label,
                        bad.display(),
                        if tool.label == "Python" {
                            "python"
                        } else {
                            "git"
                        }
                    ),
                ));
            }
            tool.stats = stats(&tool.source, &tool.excludes);
        }
        Ok(tools)
    }

    /// `47820-47829` (or a single port) as a validated range.
    pub fn parse_ports(text: &str) -> Result<ProxyPorts> {
        let bad = || {
            WorkerError::new(
                "invalid_arguments",
                "Give the proxy ports as START-END, for example 47820-47829 (at most 16 ports, 1024-49151: below the dynamic port range of Windows).",
            )
        };
        let (start, end) = text
            .trim()
            .split_once('-')
            .unwrap_or((text.trim(), text.trim()));
        let ports = ProxyPorts {
            start: start.trim().parse().map_err(|_| bad())?,
            end: end.trim().parse().map_err(|_| bad())?,
        };
        ports
            .validate()
            .map_err(|e| WorkerError::new("invalid_arguments", e.message))?;
        if ports.end >= DYNAMIC_RANGE_START {
            return Err(bad());
        }
        Ok(ports)
    }

    /// Where Git for Windows keeps its CA bundle below a Program Files folder.
    pub fn ca_candidates(program_files: &[PathBuf]) -> Vec<PathBuf> {
        program_files
            .iter()
            .flat_map(|root| {
                [
                    root.join(r"Git\mingw64\etc\ssl\certs\ca-bundle.crt"),
                    root.join(r"Git\usr\ssl\certs\ca-bundle.crt"),
                ]
            })
            .collect()
    }

    /// Only machine-wide locations (writable by administrators only) are found automatically;
    /// a bundle anywhere else has to be named with `--ca-bundle`.
    pub fn detect_ca_bundle() -> Option<PathBuf> {
        let roots: Vec<PathBuf> = ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"]
            .iter()
            .filter_map(|name| env_path(name))
            .collect();
        ca_candidates(&roots).into_iter().find(|p| p.is_file())
    }

    #[derive(Clone)]
    pub struct SetupPlan {
        /// `(sha256, certificate count)` of the CA bundle that will be copied, if any.
        pub network_ca: Option<(String, usize)>,
        /// Git and Python copied for the network option (empty without it).
        pub extras: Vec<ExtraTool>,
        /// Ports of the proxy range on which something already listens.
        pub network_busy: Vec<u16>,
        pub request: ProvisionRequest,
        pub toolchain: Toolchain,
        pub copy: TreeStats,
        pub config_path: PathBuf,
        pub limits: ProcessLimits,
        pub provisioner: PathBuf,
        /// Directory that must exist before the elevated step (created after confirmation).
        pub parent: PathBuf,
    }

    pub fn default_limits() -> ProcessLimits {
        ProcessLimits {
            timeout_ms: 300_000,
            output_bytes: 1_048_576,
            memory_bytes: 8 * 1024 * 1024 * 1024,
            cpu_seconds: 600,
            processes: 64,
            browser_processes: 512,
            ..ProcessLimits::default()
        }
    }

    fn plain_drive_path(path: &Path) -> bool {
        let text = path.to_string_lossy();
        let bytes = text.as_bytes();
        bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
            && !text.contains(['"', ';'])
    }

    /// Choose new paths and assemble the request. Touches nothing except reading the
    /// file system (`stats` measures the copy size).
    pub fn build_plan(
        inputs: &PlanInputs,
        toolchain: Toolchain,
        stats: impl Fn(&Path, &[String]) -> TreeStats,
    ) -> Result<SetupPlan> {
        let default_parent = inputs.local_app_data.join("werkWorker").join("sandbox");
        let root = match &inputs.runtime {
            Some(root) => {
                if root.symlink_metadata().is_ok() {
                    return Err(WorkerError::new(
                        "invalid_arguments",
                        format!(
                            "The runtime folder {} already exists; choose a new one.",
                            root.display()
                        ),
                    ));
                }
                root.clone()
            }
            None => (1..1000)
                .map(|n| default_parent.join(format!("runtime-{n}")))
                .find(|p| p.symlink_metadata().is_err())
                .ok_or_else(|| {
                    WorkerError::new("invalid_arguments", "Too many runtime directories")
                })?,
        };
        let parent = root.parent().map_or(default_parent, Path::to_path_buf);
        let workspace = inputs
            .workspace
            .clone()
            .unwrap_or_else(|| inputs.user_profile.join("werkworker-workspace"));
        for (what, path) in [("Runtime", &root), ("Workspace", &workspace)] {
            if !plain_drive_path(path) {
                return Err(WorkerError::new(
                    "invalid_arguments",
                    format!(
                        "{what} path {} must be an absolute local path like C:\\folder",
                        path.display()
                    ),
                ));
            }
        }
        if workspace.symlink_metadata().is_ok() {
            return Err(WorkerError::new(
                "sandbox_workspace_exists",
                format!(
                    "The workspace {} already exists. Choose a new directory with --workspace; an existing folder is never adopted.",
                    workspace.display()
                ),
            ));
        }
        if workspace.starts_with(&root) || root.starts_with(&workspace) {
            return Err(WorkerError::new(
                "invalid_arguments",
                "Workspace and runtime directory must not be nested",
            ));
        }
        if workspace.parent().is_none_or(|p| !p.is_dir()) {
            return Err(WorkerError::new(
                "invalid_arguments",
                format!(
                    "The parent of {} must be an existing directory.",
                    workspace.display()
                ),
            ));
        }
        let runner = inputs.executable_dir.join(RUNNER);
        let provisioner = inputs.executable_dir.join(PROVISIONER);
        for file in [&runner, &provisioner] {
            if !file.is_file() {
                return Err(WorkerError::new(
                    "sandbox_toolchain_missing",
                    format!(
                        "{} was not found next to ww.exe. Install the complete Windows package or build all binaries (cargo build --bins).",
                        file.display()
                    ),
                ));
            }
        }
        let mut sources = toolchain.sources();
        // Leave out what building and testing never reads (docs, sources, other targets, pdb).
        let mut excludes = BTreeMap::new();
        if !inputs.full_toolchain {
            excludes.insert(0, sysroot_excludes(&toolchain.sysroot));
        }
        // Network option: Git and Python join the copied trees (indices 5 and up) and `PATH`.
        let extras = match &inputs.network {
            Some(choice) => extra_tools(
                choice,
                &inputs.local_app_data,
                &program_files_dirs(),
                &stats,
            )?,
            None => Vec::new(),
        };
        let mut path = r"{toolchain0}\bin;{toolchain1}".to_owned();
        let mut extra_stats = TreeStats::default();
        for tool in &extras {
            let index = sources.len();
            sources.push(tool.source.clone());
            excludes.insert(index, tool.excludes.clone());
            for suffix in &tool.path {
                path.push_str(&format!(r";{{toolchain{index}}}{suffix}"));
            }
            extra_stats = TreeStats {
                bytes: extra_stats.bytes + tool.stats.bytes,
                files: extra_stats.files + tool.stats.files,
                newest: extra_stats.newest.max(tool.stats.newest),
            };
        }
        let copy = sources
            .iter()
            .take(5)
            .enumerate()
            .map(|(index, s)| stats(s, excludes.get(&index).map_or(&[][..], Vec::as_slice)))
            .fold(TreeStats::default(), |a, b| TreeStats {
                bytes: a.bytes + b.bytes,
                files: a.files + b.files,
                newest: a.newest.max(b.newest),
            });
        let copy = TreeStats {
            bytes: copy.bytes + extra_stats.bytes,
            files: copy.files + extra_stats.files,
            newest: copy.newest.max(extra_stats.newest),
        };
        // Optional network: the CA bundle is the trust anchor of everything the sandbox fetches,
        // so it is validated here and its hash is shown before anything is changed.
        let (network_proxy_ports, network_ca_bundle, network_ca) = match &inputs.network {
            None => (None, None, None),
            Some(choice) => {
                choice
                    .ports
                    .validate()
                    .map_err(|e| WorkerError::new("invalid_arguments", e.message))?;
                if choice.ports.end >= DYNAMIC_RANGE_START {
                    return Err(WorkerError::new(
                        "invalid_arguments",
                        "The proxy ports must lie below 49152, the dynamic port range of Windows.",
                    ));
                }
                let ca = choice
                    .ca_bundle
                    .clone()
                    .map(|p| std::path::absolute(&p).unwrap_or(p))
                    .or_else(detect_ca_bundle)
                    .ok_or_else(werk_worker::runtime::net_failure::setup_ca_not_found)?;
                if !plain_drive_path(&ca) {
                    return Err(WorkerError::new(
                        "invalid_arguments",
                        format!(
                            "The CA bundle path {} must be an absolute local path like C:\\folder\\ca-bundle.crt",
                            ca.display()
                        ),
                    ));
                }
                let (bytes, sha) = network::read_ca_bundle(&ca)
                    .map_err(|e| WorkerError::new("invalid_arguments", e.message))?;
                let certs = String::from_utf8_lossy(&bytes)
                    .matches("-----BEGIN CERTIFICATE-----")
                    .count();
                (Some(choice.ports), Some(ca), Some((sha, certs)))
            }
        };
        let environment: BTreeMap<String, String> = [
            ("PATH", path.as_str()),
            ("RUSTC", r"{toolchain0}\bin\rustc.exe"),
            ("CARGO_HOME", r"{temp}\cargo"),
            ("LIB", "{toolchain2};{toolchain3};{toolchain4}"),
            (LINKER_ENVIRONMENT_KEY, r"{toolchain1}\link.exe"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect();
        Ok(SetupPlan {
            request: ProvisionRequest {
                provisioning_root: root,
                workspace,
                runner_source: runner,
                host_sid: inputs.host_sid.clone(),
                toolchain_sources: sources,
                installed_toolchain_indices: Vec::new(),
                toolchain_environment: environment,
                toolchain_excludes: excludes,
                network_proxy_ports,
                network_ca_bundle,
            },
            network_ca,
            network_busy: inputs
                .network
                .as_ref()
                .map(|c| busy_ports(&c.ports))
                .unwrap_or_default(),
            extras,
            toolchain,
            copy,
            config_path: inputs.config_path.clone(),
            limits: default_limits(),
            provisioner,
            parent,
        })
    }

    /// The text shown before anything is changed.
    /// Short description of the provisioning request: the trees it copies and how many paths
    /// each leaves out. The full request is `--dry-run --json`.
    pub fn request_summary(request: &ProvisionRequest) -> String {
        let mut out = format!(
            "Request summary ({} toolchain trees; the full request is printed with --json):\n",
            request.toolchain_sources.len()
        );
        for (index, source) in request.toolchain_sources.iter().enumerate() {
            let excludes = request.toolchain_excludes.get(&index).map_or(0, Vec::len);
            let name = source.file_name().map_or_else(
                || source.display().to_string(),
                |n| n.to_string_lossy().into_owned(),
            );
            let reuse = if request.installed_toolchain_indices.contains(&index) {
                ", reused in place"
            } else {
                ""
            };
            out.push_str(&format!(
                "  {index}: {name} ({}){reuse}, {excludes} excluded path{}\n",
                source.display(),
                if excludes == 1 { "" } else { "s" }
            ));
        }
        if let Some(ports) = &request.network_proxy_ports {
            out.push_str(&format!(
                "  network proxy ports {}-{}\n",
                ports.start, ports.end
            ));
        }
        out
    }

    pub fn preview(plan: &SetupPlan) -> String {
        let t = &plan.toolchain;
        let r = &plan.request;
        let mut out = String::new();
        out.push_str("werkWorker process sandbox setup\n");
        out.push_str(
            "\nDetected toolchain (read-only copies are made; the originals stay untouched)\n",
        );
        out.push_str(&format!("  Rust          {}\n", t.sysroot.display()));
        out.push_str(&format!(
            "  MSVC {:<8} {}\n",
            t.msvc_version,
            t.msvc_bin.display()
        ));
        out.push_str(&format!("                {}\n", t.msvc_lib.display()));
        out.push_str(&format!(
            "  Windows SDK   {} (um\\x64, ucrt\\x64)\n",
            t.sdk_version
        ));
        out.push_str(&format!(
            "  Copy size     {} in {} files\n",
            human(plan.copy.bytes),
            plan.copy.files
        ));
        out.push_str("\nWill be created (one administrator prompt, UAC)\n");
        out.push_str("  Local account    wwbox_<random>, no interactive sign-in, random password kept encrypted\n");
        out.push_str("  Local group      wwrite_<same random>, empty\n");
        out.push_str(
            "  User profile     C:\\Users\\wwbox_<random> (private temp and cargo home)\n",
        );
        out.push_str("  Network filters  7 persistent Windows Filtering Platform blocks, for that account only\n");
        if let (Some(ports), Some(ca)) = (&r.network_proxy_ports, &r.network_ca_bundle) {
            out.push_str(&format!(
                "  Network option   loopback ports {}-{} for the local proxy: 6 more persistent filters that PERMIT\n                   that account to reach 127.0.0.1 and ::1 on those ports only, plus a loopback exemption\n                   for its app container. Programs reach only hosts you approve, by exact name, through\n                   the proxy (git, pip). Everything else stays blocked.\n",
                ports.start, ports.end
            ));
            if !plan.network_busy.is_empty() {
                out.push_str(&format!(
                    "  WARNING          something already listens on port(s) {}; the sandbox's startup\n                   check will fail while it does. Pick another range with --network-ports.\n",
                    plan.network_busy
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            for tool in &plan.extras {
                out.push_str(&format!(
                    "  {:<16} {} (copy, {} in {} files; programs find it on PATH)\n",
                    tool.label,
                    tool.source.display(),
                    human(tool.stats.bytes),
                    tool.stats.files
                ));
            }
            if plan.extras.is_empty() {
                out.push_str("  Git / Python     none found to copy; install them or the sandbox has neither.\n");
            }
            if let Some((sha, certs)) = &plan.network_ca {
                out.push_str(&format!(
                    "  CA bundle        {} ({certs} certificates, sha256 {sha}) copied read-only;\n                   it is what the sandbox trusts for approved hosts. Check it is the one you expect.\n",
                    ca.display()
                ));
            }
        }
        out.push_str(&format!(
            "  Runtime folder   {}\n",
            r.provisioning_root.display()
        ));
        out.push_str(&format!(
            "  Workspace        {} (new; the only place programs can write besides their temp)\n",
            r.workspace.display()
        ));
        out.push_str(&format!(
            "  Settings file    {}\n",
            plan.config_path.display()
        ));
        out.push_str(
            "\nNot changed: your own folders, the firewall profile, services, other users.\n",
        );
        out.push_str(&format!(
            "Limits: {} processes, {} memory, {} CPU time, {} per command.\n",
            plan.limits.processes,
            human(plan.limits.memory_bytes),
            crate::cli_sandbox::human_ms(plan.limits.cpu_seconds * 1000),
            crate::cli_sandbox::human_ms(plan.limits.timeout_ms)
        ));
        out.push_str("Remove everything again with: ww sandbox remove\n");
        out
    }

    // -----------------------------------------------------------------------------------
    // Elevated launch with a report pipe
    // -----------------------------------------------------------------------------------

    pub mod elevate {
        use super::*;
        use std::{
            io::Read,
            os::windows::{ffi::OsStrExt, io::FromRawHandle},
            ptr::{null, null_mut},
        };
        use windows_sys::Win32::{
            Foundation::*,
            Security::{Authorization::*, SECURITY_ATTRIBUTES},
            Storage::FileSystem::*,
            System::{Com::*, Pipes::*, Threading::*},
            UI::{Shell::*, WindowsAndMessaging::SW_HIDE},
        };

        pub struct Outcome {
            pub exit_code: u32,
            pub output: String,
        }

        fn wide(text: &std::ffi::OsStr) -> Vec<u16> {
            text.encode_wide().chain([0]).collect()
        }

        fn quote(argument: &str) -> String {
            format!("\"{argument}\"")
        }

        fn validate(argument: &str) -> Result<()> {
            if argument.contains(['"', '\0', '\r', '\n']) {
                return Err(WorkerError::new(
                    "invalid_arguments",
                    "Unsafe elevated argument",
                ));
            }
            Ok(())
        }

        struct PipeServer {
            handle: HANDLE,
            name: String,
        }

        fn create_pipe() -> Result<PipeServer> {
            let name = format!(r"\\.\pipe\ww-provision-{}", uuid::Uuid::new_v4().simple());
            let user = native_host_config::current_sid_string()?;
            let sddl: Vec<u16> = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user})")
                .encode_utf16()
                .chain([0])
                .collect();
            let mut descriptor = null_mut();
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            } == 0
            {
                return Err(WorkerError::new(
                    "internal",
                    "Cannot build the report pipe access list",
                ));
            }
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let handle = unsafe {
                CreateNamedPipeW(
                    wide(name.as_ref()).as_ptr(),
                    PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                    PIPE_TYPE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    1,
                    0,
                    65_536,
                    0,
                    &attributes,
                )
            };
            unsafe {
                LocalFree(descriptor);
            }
            if handle == INVALID_HANDLE_VALUE {
                return Err(WorkerError::new(
                    "internal",
                    format!(
                        "Cannot create the report pipe: {}",
                        std::io::Error::last_os_error()
                    ),
                ));
            }
            Ok(PipeServer { handle, name })
        }

        /// Run `program args...` elevated (UAC, verb `runas`) exactly once and wait for it.
        /// Returns the exit code and the text the program reported through the pipe.
        /// `on_text` receives the program's report as it arrives (complete lines).
        pub fn run(
            program: &Path,
            args: &[String],
            on_text: &mut dyn FnMut(&str),
        ) -> Result<Outcome> {
            for argument in args.iter().map(String::as_str).chain(program.to_str()) {
                validate(argument)?;
            }
            let pipe = create_pipe()?;
            let server_handle = pipe.handle as usize;
            let (sender, receiver) = std::sync::mpsc::channel::<String>();
            let reader = std::thread::spawn(move || {
                let handle = server_handle as HANDLE;
                let connected = unsafe { ConnectNamedPipe(handle, null_mut()) } != 0
                    || unsafe { GetLastError() } == ERROR_PIPE_CONNECTED;
                if !connected {
                    unsafe {
                        CloseHandle(handle);
                    }
                    return;
                }
                let mut file = unsafe { std::fs::File::from_raw_handle(handle as _) };
                let (mut pending, mut buffer, mut total) = (Vec::new(), [0u8; 4096], 0usize);
                while let Ok(n) = file.read(&mut buffer) {
                    if n == 0 || total > 1 << 20 {
                        break;
                    }
                    total += n;
                    pending.extend_from_slice(&buffer[..n]);
                    // Forward complete lines only, so a multi-byte character is never split.
                    if let Some(end) = pending.iter().rposition(|b| *b == b'\n') {
                        let line: Vec<u8> = pending.drain(..=end).collect();
                        let _ = sender.send(String::from_utf8_lossy(&line).into_owned());
                    }
                }
                if !pending.is_empty() {
                    let _ = sender.send(String::from_utf8_lossy(&pending).into_owned());
                }
            });
            let mut parameters = args.iter().map(|a| quote(a)).collect::<Vec<_>>();
            parameters.push("--report-pipe".into());
            parameters.push(quote(&pipe.name));
            let parameters = wide(parameters.join(" ").as_ref());
            let file = wide(program.as_os_str());
            let directory = wide(program.parent().unwrap_or(Path::new(".")).as_os_str());
            let verb = wide("runas".as_ref());
            let launch = std::thread::spawn(move || -> std::result::Result<u32, u32> {
                unsafe {
                    // Single-threaded apartment, as the shell expects; ignore "already initialized".
                    CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
                    let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
                    info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
                    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
                    info.lpVerb = verb.as_ptr();
                    info.lpFile = file.as_ptr();
                    info.lpParameters = parameters.as_ptr();
                    info.lpDirectory = directory.as_ptr();
                    info.nShow = SW_HIDE;
                    if ShellExecuteExW(&mut info) == 0 {
                        return Err(GetLastError());
                    }
                    WaitForSingleObject(info.hProcess, INFINITE);
                    let mut code = 1;
                    GetExitCodeProcess(info.hProcess, &mut code);
                    CloseHandle(info.hProcess);
                    Ok(code)
                }
            });
            let started = std::time::Instant::now();
            let (mut output, mut tick_shown) = (String::new(), false);
            let mut forward = |text: &str, tick_shown: &mut bool, output: &mut String| {
                if *tick_shown {
                    eprint!("\r{:50}\r", "");
                    *tick_shown = false;
                }
                on_text(text);
                output.push_str(text);
            };
            loop {
                match receiver.recv_timeout(std::time::Duration::from_millis(500)) {
                    Ok(text) => forward(&text, &mut tick_shown, &mut output),
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        if launch.is_finished() {
                            break;
                        }
                        let seconds = started.elapsed().as_secs();
                        eprint!("\r  ... elapsed {}:{:02}", seconds / 60, seconds % 60);
                        tick_shown = true;
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
            let launched = launch.join().unwrap_or(Err(0));
            // Unblock the reader if the program never connected (e.g. UAC cancelled).
            let _ = std::fs::OpenOptions::new().write(true).open(&pipe.name);
            for text in receiver.iter() {
                forward(&text, &mut tick_shown, &mut output);
            }
            let _ = reader.join();
            if tick_shown {
                eprint!("\r{:50}\r", "");
            }
            match launched {
                Ok(exit_code) => Ok(Outcome { exit_code, output }),
                Err(ERROR_CANCELLED) => Err(WorkerError::new(
                    "sandbox_setup_cancelled",
                    "The administrator prompt was declined. Nothing was changed.",
                )),
                Err(code) => Err(WorkerError::new(
                    "admin_required",
                    format!("The administrator step could not be started (Windows error {code})."),
                )),
            }
        }
    }

    /// Drops the pretty-printed JSON report (a line `{` up to the line `}`, or one compact
    /// line starting with `{`) from streamed text; progress lines pass through.
    #[derive(Default)]
    pub struct JsonHider {
        inside: bool,
    }

    impl JsonHider {
        pub fn filter(&mut self, text: &str) -> String {
            self.split(text).0
        }

        /// The progress lines and the JSON lines of `text`, separately.
        pub fn split(&mut self, text: &str) -> (String, String) {
            let (mut progress, mut json) = (String::new(), String::new());
            for line in text.split_inclusive('\n') {
                let trimmed = line.trim_end();
                if self.inside {
                    self.inside = trimmed != "}";
                    json.push_str(line);
                } else if trimmed == "{" {
                    self.inside = true;
                    json.push_str(line);
                } else if trimmed.starts_with('{') {
                    json.push_str(line);
                } else {
                    progress.push_str(line);
                }
            }
            (progress, json)
        }
    }

    /// The first JSON value that starts a line of the tool's output (progress lines may
    /// precede it).
    pub fn report_json(output: &str) -> Option<Value> {
        let start = output
            .split_inclusive('\n')
            .scan(0usize, |offset, line| {
                let at = *offset;
                *offset += line.len();
                Some((at, line))
            })
            .find(|(_, line)| line.starts_with('{'))?
            .0;
        serde_json::Deserializer::from_str(&output[start..])
            .into_iter::<Value>()
            .next()?
            .ok()
    }

    /// The elevated sandbox action whose administrator prompt can be declined.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum ElevatedAction {
        Remove,
        Attach,
        Detach,
    }

    /// The elevation helper reports a declined prompt as `sandbox_setup_cancelled`; this names
    /// the action that was actually cancelled so the next step is the right command. A declined
    /// prompt never started the administrator step, so nothing was changed in any case.
    pub(crate) fn cancelled_for(error: WorkerError, action: ElevatedAction) -> WorkerError {
        if error.code != "sandbox_setup_cancelled" {
            return error;
        }
        match action {
            ElevatedAction::Remove => WorkerError::new(
                "sandbox_remove_cancelled",
                "The administrator prompt was declined. Nothing was removed.",
            ),
            ElevatedAction::Attach => WorkerError::new(
                "sandbox_attach_cancelled",
                "The administrator prompt was declined. Nothing was attached.",
            ),
            ElevatedAction::Detach => WorkerError::new(
                "sandbox_detach_cancelled",
                "The administrator prompt was declined. Nothing was detached.",
            ),
        }
    }

    /// Runs the elevated program on its own thread, printing its report live. Ctrl-C stops
    /// waiting only: the administrator step keeps running on its own.
    ///
    /// The tool ends with its JSON report. Unless `raw`, that block is not streamed: the caller
    /// prints a readable summary of it, so nothing appears twice.
    /// With `json` (the user asked for `--json`) the progress lines go to stderr and only the JSON
    /// document to stdout.
    async fn run_elevated(
        program: PathBuf,
        args: Vec<String>,
        raw: bool,
        json: bool,
    ) -> Result<elevate::Outcome> {
        let (done, result) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let mut hider = JsonHider::default();
            let mut show = |text: &str| {
                if json {
                    let (progress, document) = hider.split(text);
                    emit(true, &progress);
                    emit(false, &document);
                } else if raw {
                    print!("{text}");
                } else {
                    print!("{}", hider.filter(text));
                }
                let _ = std::io::Write::flush(&mut std::io::stdout());
            };
            let _ = done.send(elevate::run(&program, &args, &mut show));
        });
        tokio::select! {
            outcome = result => outcome
                .map_err(|e| WorkerError::new("internal", e.to_string()))?,
            _ = tokio::signal::ctrl_c() => Err(WorkerError::new(
                "sandbox_wait_interrupted",
                "Stopped waiting. The administrator step keeps running on its own; check the result in a minute with `ww sandbox status`.",
            )),
        }
    }

    // -----------------------------------------------------------------------------------
    // Request file, held while the elevated process reads it
    // -----------------------------------------------------------------------------------

    pub(crate) struct RequestFile {
        pub(crate) path: PathBuf,
        handle: Option<std::fs::File>,
    }
    impl RequestFile {
        /// Protected file; the open handle denies write and delete to everyone else until the
        /// elevated program has read the request.
        pub(crate) fn create(request: &ProvisionRequest) -> Result<Self> {
            use std::io::Write;
            let path = std::env::temp_dir().join(format!(
                "ww-provision-request-{}.json",
                uuid::Uuid::new_v4().simple()
            ));
            let mut file = native_host_config::create_protected_file(&path, true)?;
            let bytes = serde_json::to_vec_pretty(request)?;
            file.write_all(&bytes)?;
            file.flush()?;
            Ok(Self {
                path,
                handle: Some(file),
            })
        }
    }
    impl Drop for RequestFile {
        fn drop(&mut self) {
            self.handle.take();
            let _ = std::fs::remove_file(&self.path);
        }
    }

    // -----------------------------------------------------------------------------------
    // setup
    // -----------------------------------------------------------------------------------

    fn config_path() -> Result<PathBuf> {
        native_host_config::default_path().ok_or_else(|| {
            WorkerError::new(
                "invalid_sandbox_config",
                "APPDATA is not set or not absolute; cannot locate the host configuration",
            )
        })
    }

    fn manifest_of(config: &HostConfig) -> Option<PathBuf> {
        config
            .windows_process_tree
            .as_ref()
            .map(|t| t.provisioning.clone())
    }

    fn read_manifest(path: &Path) -> Option<ProvisionManifest> {
        let bytes = std::fs::read(path).ok().filter(|b| b.len() <= 1 << 20)?;
        serde_json::from_slice(&bytes).ok()
    }

    /// Like `tree_stats`, but without what the provisioning copy leaves out.
    pub fn tree_stats_excluding(root: &Path, excludes: &[String]) -> TreeStats {
        use werk_worker::runtime::windows_provision::is_excluded_path;
        let mut stats = TreeStats::default();
        let mut pending = vec![(root.to_path_buf(), PathBuf::new())];
        while let Some((dir, relative)) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let below = relative.join(entry.file_name());
                if is_excluded_path(&below, excludes) {
                    continue;
                }
                let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
                    continue;
                };
                if let Ok(modified) = metadata.modified() {
                    stats.newest = stats.newest.max(Some(modified));
                }
                if is_link(&metadata) {
                    continue;
                }
                if metadata.is_dir() {
                    pending.push((entry.path(), below));
                } else {
                    stats.files += 1;
                    stats.bytes += metadata.len();
                }
            }
        }
        stats
    }

    /// Refuse a second setup while a usable manifest is recorded.
    pub fn ensure_not_provisioned() -> Result<()> {
        let config_path = config_path()?;
        if native_host_config::exists(&config_path)? {
            let existing = native_host_config::load(&config_path)?;
            if let Some(manifest) = manifest_of(&existing).filter(|m| m.exists()) {
                return Err(WorkerError::new(
                    "sandbox_already_provisioned",
                    format!(
                        "A process sandbox is already set up ({}). Check it with `ww sandbox status`.",
                        manifest.display()
                    ),
                ));
            }
        }
        // Never create a second copy silently: leftover runtime folders still hold the first.
        let orphans = werk_worker::user_dirs::local_app_data()
            .path
            .map(|base| orphan_runtimes(&base, None))
            .unwrap_or_default();
        if !orphans.is_empty() {
            return Err(WorkerError::new(
                "sandbox_already_provisioned",
                format!(
                    "Leftover runtime folders from an earlier setup still occupy disk space ({}). Check them with `ww sandbox status`; remove each one with `ww sandbox remove --runtime \"<folder>\"` before setting up again.",
                    orphans
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            ));
        }
        Ok(())
    }

    /// Inputs from the environment of the normal user.
    pub fn base_inputs(
        workspace: Option<PathBuf>,
        runtime: Option<PathBuf>,
        full_toolchain: bool,
    ) -> Result<PlanInputs> {
        let absolute = |p: PathBuf| std::path::absolute(&p).unwrap_or(p);
        Ok(PlanInputs {
            full_toolchain,
            runtime: runtime.map(absolute),
            local_app_data: werk_worker::user_dirs::local_app_data()
                .path
                .ok_or_else(|| WorkerError::new("invalid_arguments", "LOCALAPPDATA is not set"))?,
            user_profile: werk_worker::user_dirs::home()
                .path
                .ok_or_else(|| WorkerError::new("invalid_arguments", "USERPROFILE is not set"))?,
            workspace: workspace.map(absolute),
            host_sid: native_host_config::current_sid_string()?,
            executable_dir: std::env::current_exe()?
                .parent()
                .map(Path::to_path_buf)
                .ok_or_else(|| WorkerError::new("internal", "Cannot locate ww.exe"))?,
            config_path: config_path()?,
            network: None,
        })
    }

    /// Save the trusted host configuration after a successful administrator step.
    pub fn finish_setup(plan: &SetupPlan) -> Result<PathBuf> {
        let manifest = plan.request.provisioning_root.join("provisioning.json");
        native_host_config::save(
            &plan.config_path,
            &HostConfig {
                windows_process_tree: Some(WindowsProcessTreeConfig {
                    provisioning: manifest.clone(),
                }),
                process_limits: Some(plan.limits.clone()),
                ..Default::default()
            },
        )?;
        Ok(manifest)
    }

    /// Doctor summary for the new profile: text and whether process tools are available.
    pub async fn doctor_text(manifest: &Path, limits: &ProcessLimits) -> (String, bool) {
        let sandbox = Sandbox {
            native: NativeSandboxConfig {
                windows_process_tree: Some(WindowsProcessTreeConfig {
                    provisioning: manifest.to_path_buf(),
                }),
                ..Default::default()
            },
            limits: limits.clone(),
            ..Sandbox::default()
        };
        crate::cli_sandbox::summary(&sandbox, false, crate::cli_sandbox_net::ListUse::NoSession)
            .await
    }

    pub async fn setup(args: &SetupArgs, plain: bool) -> Result<()> {
        if args.toolchain.is_some() {
            return Err(WorkerError::new(
                "invalid_arguments",
                "--toolchain applies to the Linux process-tree sandbox only",
            ));
        }
        if !args.toolchain_dirs.is_empty() {
            return Err(WorkerError::new(
                "invalid_arguments",
                "--toolchain-dir applies to the macOS process-tree sandbox only",
            ));
        }
        ensure_not_provisioned()?;
        let network = NetworkChoice::from_args(args)?;
        if wants_tui(
            plain,
            args.dry_run || args.yes || args.existing_folder.is_some(),
        ) {
            crate::cli_sandbox_tui::set_plain(plain);
            return crate::cli_sandbox_tui::run_setup(
                args.workspace.clone(),
                args.full_toolchain,
                network,
            )
            .await;
        }
        if !args.dry_run {
            require_confirmation_path(args.yes)?;
        }
        let config_path = config_path()?;
        let toolchain = detect_installed_toolchain()?;
        let mut inputs = base_inputs(args.workspace.clone(), None, args.full_toolchain)?;
        inputs.network = network;
        let plan = build_plan(&inputs, toolchain, tree_stats_excluding)?;
        print!("{}", preview(&plan));
        if args.dry_run {
            if args.json {
                println!(
                    "\nRequest for {} --request <file> (would be written to a protected temporary file):\n{}",
                    plan.provisioner.display(),
                    serde_json::to_string_pretty(&plan.request)?
                );
            } else {
                println!("\n{}", request_summary(&plan.request));
            }
            println!("\nDry run: nothing was changed and no administrator prompt was shown.");
            return Ok(());
        }
        if !args.yes && !confirm("\nSet this up now?")? {
            println!("Cancelled. Nothing was changed.");
            return Ok(());
        }
        std::fs::create_dir_all(&plan.parent)?;
        let request_file = RequestFile::create(&plan.request)?;
        println!(
            "\nWaiting for the administrator prompt and the setup (copying takes a few minutes)..."
        );
        let provisioner = plan.provisioner.clone();
        let request_path = request_file.path.to_string_lossy().into_owned();
        let outcome = run_elevated(
            provisioner,
            vec!["--request".into(), request_path],
            true,
            false,
        )
        .await;
        drop(request_file);
        let outcome = outcome.inspect_err(|_| cleanup_empty_parents(&plan.parent))?;
        let root = plan.request.provisioning_root.clone();
        let manifest = root.join("provisioning.json");
        if outcome.exit_code != 0 || !manifest.is_file() {
            // The tool's text was streamed above; it is not printed a second time.
            println!("\nSetup failed (exit code {}).", outcome.exit_code);
            if root.exists() {
                println!(
                    "\nPartial state may remain. Remove it from an elevated terminal with:\n  {} --deprovision \"{}\" --remove-workspace",
                    plan.provisioner.display(),
                    root.display()
                );
            } else {
                cleanup_empty_parents(&plan.parent);
            }
            return Err(WorkerError::new(
                "sandbox_setup_failed",
                format!(
                    "The administrator step failed (exit code {})",
                    outcome.exit_code
                ),
            ));
        }
        native_host_config::save(
            &config_path,
            &HostConfig {
                windows_process_tree: Some(WindowsProcessTreeConfig {
                    provisioning: manifest.clone(),
                }),
                process_limits: Some(plan.limits.clone()),
                ..Default::default()
            },
        )?;
        println!(
            "\nProvisioned. Settings saved to {}.",
            config_path.display()
        );
        self_check(&manifest, &plan.limits).await;
        match &args.existing_folder {
            Some(folder) => {
                println!(
                    "\nUsing the existing project folder {}...",
                    folder.display()
                );
                attach(
                    &AttachArgs {
                        folder: folder.clone(),
                        deny_file: None,
                        yes: args.yes,
                        dry_run: false,
                        json: false,
                    },
                    true,
                )
                .await?;
            }
            None => println!(
                "\nTo work in an existing project folder instead of the new workspace (one more administrator prompt): ww sandbox attach \"<folder>\""
            ),
        }
        Ok(())
    }

    pub(crate) fn cleanup_empty_parents(sandbox_dir: &Path) {
        // Only the default `...\werkWorker\sandbox` layout is tidied, and only when empty.
        let default_layout = sandbox_dir.file_name().is_some_and(|n| n == "sandbox")
            && sandbox_dir
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "werkWorker");
        if default_layout
            && std::fs::remove_dir(sandbox_dir).is_ok()
            && let Some(parent) = sandbox_dir.parent()
        {
            // An empty fetch work folder is werkWorker's own leftover too (`remove_dir` never
            // deletes content); anything else in the parent keeps the parent.
            let _ = std::fs::remove_dir(parent.join("fetch"));
            let _ = std::fs::remove_dir(parent);
        }
    }

    async fn self_check(manifest: &Path, limits: &ProcessLimits) {
        let sandbox = Sandbox {
            native: NativeSandboxConfig {
                windows_process_tree: Some(WindowsProcessTreeConfig {
                    provisioning: manifest.to_path_buf(),
                }),
                ..Default::default()
            },
            limits: limits.clone(),
            ..Sandbox::default()
        };
        println!("\nSelf-check (starts a small program inside the sandbox)...\n");
        match sandbox.doctor().await {
            Ok(report) => {
                let ctx = crate::cli_sandbox::context_for_blocking(
                    &sandbox,
                    crate::cli_sandbox_net::ListUse::NoSession,
                )
                .await;
                print!(
                    "{}",
                    crate::cli_sandbox::render_doctor(&report, &ctx, false)
                );
                if crate::cli_sandbox::process_available(&report) {
                    println!(
                        "\nSuccess: the process sandbox is ready. Process tools (cargo, tests) now run inside it."
                    );
                } else {
                    println!(
                        "\nSetup finished, but the self-check failed. Follow the next step above, then run `ww sandbox doctor`."
                    );
                }
            }
            Err(error) => {
                println!("{}", werk_worker::error_guide::render_error(&error));
                println!(
                    "\nSetup finished, but the self-check failed. Run `ww sandbox doctor` for details."
                );
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // remove
    // -----------------------------------------------------------------------------------

    #[derive(Clone, Default)]
    pub struct RemovePlan {
        /// Attached project folders that are detached first.
        pub attachments: Vec<PathBuf>,
        /// Of those, the records whose journal is missing or unreadable: the sandbox's entries
        /// are removed, the original permissions cannot be restored.
        pub journal_less: Vec<PathBuf>,
        /// Remove even if an attached folder cannot be detached (`--keep-unrestorable-attachments`).
        pub keep_unrestorable_attachments: bool,
        pub root: PathBuf,
        pub username: Option<String>,
        pub workspace: Option<PathBuf>,
        pub remove_workspace: bool,
        /// The provisioning has the loopback-proxy network option (permit filters and the
        /// loopback exemption exist besides the deny filters).
        pub networked: bool,
        pub root_stats: TreeStats,
        pub workspace_stats: TreeStats,
        pub config_path: PathBuf,
        /// A sandbox run is active now: the real removal would be refused (`None`: not
        /// known).
        pub run_active: Option<bool>,
    }

    /// After a removal that kept the workspace: where it is and what the next setup needs.
    pub fn kept_workspace_note(plan: &RemovePlan) -> Option<String> {
        let workspace = plan.workspace.as_ref().filter(|w| w.exists())?;
        (!plan.remove_workspace).then(|| {
            format!(
                "The workspace {} was kept. The next `ww sandbox setup` needs that folder gone (delete it yourself) or another folder via `--workspace`; setup never adopts an existing folder.",
                workspace.display()
            )
        })
    }

    /// What the removal does to the network filters, derived from the manifest.
    pub fn remove_filters_text(networked: bool) -> &'static str {
        if networked {
            "the 7 deny filters, the 6 permit filters, the sublayer and the loopback exemption of that account"
        } else {
            "the 7 filters and the sublayer of that account"
        }
    }

    pub fn remove_preview(plan: &RemovePlan) -> String {
        let mut out = String::from(
            "werkWorker process sandbox removal\n\nWill be removed (one administrator prompt, UAC)\n",
        );
        match &plan.username {
            Some(name) => out.push_str(&format!("  Local account and group   {name} and its writer group\n")),
            None => out.push_str("  Local account and group   (manifest unreadable; the elevated step reads it again)\n"),
        }
        out.push_str("  User profile              of that account\n");
        out.push_str(&format!(
            "  Network filters           {}\n",
            remove_filters_text(plan.networked)
        ));
        out.push_str(&format!(
            "  Runtime folder            {} ({} in {} files)\n",
            plan.root.display(),
            human(plan.root_stats.bytes),
            plan.root_stats.files
        ));
        match (&plan.workspace, plan.remove_workspace) {
            (Some(workspace), true) => out.push_str(&format!(
                "  Workspace                 {} ({} in {} files) - DELETED (--remove-workspace), this is user data\n",
                workspace.display(),
                human(plan.workspace_stats.bytes),
                plan.workspace_stats.files
            )),
            (Some(workspace), false) => out.push_str(&format!(
                "  Workspace                 {} is KEPT (--remove-workspace deletes it; you are asked first)\n",
                workspace.display()
            )),
            (None, _) => out.push_str("  Workspace                 unknown (manifest unreadable)\n"),
        }
        for folder in &plan.attachments {
            out.push_str(&format!(
                "  Attached folder           {} - {}; the folder is kept\n",
                folder.display(),
                attachment_route(plan, folder)
            ));
        }
        out.push_str(&format!(
            "  Settings file             {}\n",
            plan.config_path.display()
        ));
        out.push_str("\nThe elevated step verifies every object itself and refuses anything it cannot prove is ours.\n");
        if !plan.attachments.is_empty() && !plan.keep_unrestorable_attachments {
            out.push_str("If an attached folder cannot be detached, the sandbox is not removed; folders that could be detached stay detached (--keep-unrestorable-attachments overrides this).\n");
        } else if !plan.attachments.is_empty() {
            out.push_str("--keep-unrestorable-attachments: a folder that cannot be detached keeps its sandbox entries, and the rest is removed anyway.\n");
        }
        if plan.run_active == Some(true) {
            out.push_str(&format!(
                "\n{}\n",
                crate::cli_sandbox::run_active_refusal("removal")
            ));
        }
        out
    }

    /// How the removal detaches one attached folder (the preview and the TUI review).
    pub fn attachment_route(plan: &RemovePlan, folder: &Path) -> &'static str {
        if plan.journal_less.iter().any(|p| p == folder) {
            "its journal is missing or unreadable: the sandbox's permission entries are removed first, the original permissions cannot be restored"
        } else {
            "permissions are restored first"
        }
    }

    /// The attached folders a removal detaches (journalled or only recorded, as the elevated
    /// step decides it) and, of those, the ones without a readable journal.
    fn removal_attachments(root: &Path) -> (Vec<PathBuf>, Vec<PathBuf>) {
        let routes = removal_routes(root);
        let mut all = routes.restored;
        all.extend(routes.stripped.iter().cloned());
        (all, routes.stripped)
    }

    pub fn remove_arguments(plan: &RemovePlan) -> Vec<String> {
        let mut arguments = vec![
            "--deprovision".to_owned(),
            plan.root.to_string_lossy().into_owned(),
        ];
        if plan.remove_workspace {
            arguments.push("--remove-workspace".into());
        }
        if plan.keep_unrestorable_attachments {
            arguments.push("--keep-unrestorable-attachments".into());
        }
        arguments
    }

    /// Readable version of the JSON the provisioner prints.
    pub fn render_deprovision_report(output: &str) -> String {
        let Some(report) = report_json(output) else {
            return output.trim_end().to_owned();
        };
        let flag = |key: &str| {
            if report[key] == true {
                "removed"
            } else {
                "not present"
            }
        };
        let mut out = String::from("Removal report\n");
        out.push_str(&format!(
            "  Account {} ({}): {}\n",
            report["username"].as_str().unwrap_or("?"),
            report["user_sid"].as_str().unwrap_or("?"),
            flag("account_removed")
        ));
        out.push_str(&format!(
            "  Writer group: {}\n",
            flag("writer_group_removed")
        ));
        out.push_str(&format!("  User profile: {}\n", flag("profile_removed")));
        out.push_str(&format!(
            "  Network filters removed: {}; sublayer: {}\n",
            report["network_filters_removed"],
            flag("network_sublayer_removed")
        ));
        // Only a sandbox that was set up with the network option has these to report.
        if report["network_permit_filters_removed"]
            .as_u64()
            .unwrap_or(0)
            > 0
            || report["loopback_exemption_removed"] == true
        {
            out.push_str(&format!(
                "  Proxy permit filters removed: {}; loopback exemption: {}\n",
                report["network_permit_filters_removed"],
                flag("loopback_exemption_removed")
            ));
        }
        out.push_str(&format!(
            "  Runtime folder: {}\n",
            flag("provisioning_root_removed")
        ));
        out.push_str(&format!(
            "  Workspace {}: {}\n",
            report["workspace"].as_str().unwrap_or("?"),
            if report["workspace_removed"] == true {
                "removed"
            } else {
                "kept"
            }
        ));
        for folder in report["attachments_detached"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let stripped = report["attachments_stripped"]
                .as_array()
                .is_some_and(|list| list.iter().any(|v| v.as_str() == Some(folder)));
            out.push_str(&format!(
                "  Attached folder {folder}: {}\n",
                if stripped {
                    "the sandbox's permission entries removed (its journal was missing or unreadable, so the original permissions could not be restored)"
                } else {
                    "permissions restored"
                }
            ));
        }
        if report["workspace_removed"] != true && report["workspace_permissions_restored"] == true {
            out.push_str("  Workspace permissions: restored to a normal user folder\n");
        }
        for warning in report["warnings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            out.push_str(&format!("  Warning: {warning}\n"));
        }
        out
    }

    /// Plan from the trusted configuration; no workspace deletion unless asked.
    pub fn load_remove_plan(
        remove_workspace: bool,
        runtime: Option<PathBuf>,
    ) -> Result<(RemovePlan, PathBuf)> {
        let config_path = config_path()?;
        if let Some(runtime) = runtime {
            // A leftover runtime folder without a settings entry: the elevated tool verifies it.
            let root = std::path::absolute(&runtime).unwrap_or(runtime);
            let parsed = read_manifest(&root.join("provisioning.json"))
                .or_else(|| read_manifest(&root.join("provisioning.pending")));
            let workspace = parsed.as_ref().map(|m| m.workspace.clone());
            let (attachments, journal_less) = removal_attachments(&root);
            let plan = RemovePlan {
                root_stats: tree_stats(&root),
                workspace_stats: workspace.as_deref().map(tree_stats).unwrap_or_default(),
                remove_workspace: remove_workspace
                    && workspace.as_ref().is_some_and(|w| w.exists()),
                networked: parsed.as_ref().is_some_and(|m| m.network_proxy.is_some()),
                username: parsed.map(|m| m.username),
                workspace,
                attachments,
                journal_less,
                run_active: crate::cli_sandbox::run_active_in(&root),
                root,
                config_path,
                ..Default::default()
            };
            let provisioner = std::env::current_exe()?
                .parent()
                .map(|d| d.join(PROVISIONER))
                .ok_or_else(|| WorkerError::new("internal", "Cannot locate ww.exe"))?;
            return Ok((plan, provisioner));
        }
        if !native_host_config::exists(&config_path)? {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                format!(
                    "No sandbox is recorded for this user ({} does not exist). From an elevated terminal, `ww-windows-provision --list` shows leftover sandbox accounts.",
                    config_path.display()
                ),
            ));
        }
        let config = native_host_config::load(&config_path)?;
        let manifest = manifest_of(&config).ok_or_else(|| {
            WorkerError::new(
                "sandbox_unavailable",
                format!(
                    "{} contains no process-tree sandbox.",
                    config_path.display()
                ),
            )
        })?;
        let root = manifest.parent().map(Path::to_path_buf).ok_or_else(|| {
            WorkerError::new("invalid_sandbox_config", "Manifest path has no directory")
        })?;
        let parsed =
            read_manifest(&manifest).or_else(|| read_manifest(&root.join("provisioning.pending")));
        let workspace = parsed.as_ref().map(|m| m.workspace.clone());
        let (attachments, journal_less) = removal_attachments(&root);
        let plan = RemovePlan {
            root_stats: tree_stats(&root),
            workspace_stats: workspace.as_deref().map(tree_stats).unwrap_or_default(),
            remove_workspace: remove_workspace && workspace.as_ref().is_some_and(|w| w.exists()),
            networked: parsed.as_ref().is_some_and(|m| m.network_proxy.is_some()),
            username: parsed.map(|m| m.username),
            workspace,
            attachments,
            journal_less,
            run_active: crate::cli_sandbox::run_active_in(&root),
            root,
            config_path,
            ..Default::default()
        };
        let provisioner = std::env::current_exe()?
            .parent()
            .map(|d| d.join(PROVISIONER))
            .ok_or_else(|| WorkerError::new("internal", "Cannot locate ww.exe"))?;
        Ok((plan, provisioner))
    }

    /// After a successful elevated removal: drop the settings entry and tidy empty folders.
    pub fn finish_remove(plan: &RemovePlan) -> Result<()> {
        if plan.root.exists() {
            return Err(WorkerError::new(
                "cleanup_required",
                format!(
                    "The runtime folder {} is still present; the settings file was kept.",
                    plan.root.display()
                ),
            ));
        }
        // The settings entry goes only when it describes this very runtime folder.
        let describes_this_root = native_host_config::load(&plan.config_path)
            .ok()
            .as_ref()
            .and_then(manifest_of)
            .and_then(|m| m.parent().map(Path::to_path_buf))
            .is_some_and(|root| root == plan.root);
        if describes_this_root {
            native_host_config::remove_provisioning(&plan.config_path)?;
        }
        if let Some(sandbox_dir) = plan.root.parent() {
            cleanup_empty_parents(sandbox_dir);
        }
        Ok(())
    }

    /// The command-line choices that belong to the plan (the workspace choice is made
    /// when loading it).
    pub fn apply_remove_flags(plan: &mut RemovePlan, args: &RemoveArgs) {
        plan.keep_unrestorable_attachments = args.keep_unrestorable_attachments;
    }

    /// The real removal needs the sandbox free: while a run is active it is refused here,
    /// before the administrator prompt (the elevated step takes the same invocation lock
    /// before it changes anything, and refuses the same way).
    pub fn refuse_while_run_active(plan: &RemovePlan) -> Result<()> {
        if plan.run_active == Some(true) {
            return Err(WorkerError::new(
                "sandbox_busy",
                "A sandbox run of this provisioning is active (a `ww run`, a sandboxed tool call of a werkWorker session that is still running, or `ww sandbox fetch`); removing the sandbox is refused until it is free. Nothing was changed. Wait for that run or tool call to finish (or stop it), then try again",
            ));
        }
        // A lock file the removal could not open is named now, not after the prompt (a
        // missing file, a folder or a link there never blocks it).
        if !plan.root.as_os_str().is_empty() {
            werk_worker::runtime::windows_provision::check_invocation_lock_for_removal(&plan.root)?;
        }
        Ok(())
    }

    /// Attach and detach need the sandbox free as well: while a run is active they are refused
    /// here, before the confirmation and the administrator prompt (the elevated step takes the
    /// same invocation lock and refuses the same way, but only after the prompt).
    pub fn refuse_folder_while_run_active(plan: &FolderPlan) -> Result<()> {
        if plan.run_active == Some(true) {
            return Err(WorkerError::new(
                "sandbox_busy",
                format!(
                    "A sandbox run of this provisioning is active (a `ww run`, a sandboxed tool call of a werkWorker session that is still running, or `ww sandbox fetch`); {} a folder is refused until it is free. Nothing was changed. Wait for that run or tool call to finish (or stop it), then try again",
                    if plan.attach {
                        "attaching"
                    } else {
                        "detaching"
                    }
                ),
            ));
        }
        Ok(())
    }

    /// `--remove-workspace` / `--keep-workspace` as a preselected answer (`None`: ask).
    pub fn workspace_choice(remove: bool, keep: bool) -> Option<bool> {
        if remove {
            Some(true)
        } else if keep {
            Some(false)
        } else {
            None
        }
    }

    pub async fn remove(args: &RemoveArgs, plain: bool) -> Result<()> {
        if wants_tui(plain, args.dry_run || args.yes || args.json) {
            crate::cli_sandbox_tui::set_plain(plain);
            return crate::cli_sandbox_tui::run_remove(
                args.runtime.clone(),
                workspace_choice(args.remove_workspace, args.keep_workspace),
                args.keep_unrestorable_attachments,
            )
            .await;
        }
        let (mut plan, provisioner) =
            load_remove_plan(args.remove_workspace, args.runtime.clone())?;
        apply_remove_flags(&mut plan, args);
        let config_path = plan.config_path.clone();
        if !args.dry_run {
            require_confirmation_path(args.yes)?;
            refuse_while_run_active(&plan)?;
        }
        if args.dry_run {
            return write_dry_run(
                args.json,
                &remove_dry_run_text(&plan, &provisioner),
                &remove_plan_json(&plan, &provisioner),
                &mut std::io::stdout(),
                &mut std::io::stderr(),
            );
        }
        // With --json stdout carries only the JSON document; the rest goes to stderr.
        let json = args.json;
        emit(json, &remove_preview(&plan));
        if !provisioner.is_file() {
            return Err(WorkerError::new(
                "sandbox_toolchain_missing",
                format!("{} was not found next to ww.exe.", provisioner.display()),
            ));
        }
        if !args.yes && !confirm_to("\nRemove this now?", json)? {
            emit(json, "Cancelled. Nothing was changed.\n");
            return Ok(());
        }
        // The workspace is user data: a separate question, default No. `--yes` keeps it.
        if !args.yes
            && !args.keep_workspace
            && !args.remove_workspace
            && let Some(workspace) = plan.workspace.clone().filter(|w| w.exists())
        {
            let stats = plan.workspace_stats;
            plan.remove_workspace = ask_default_no(
                &format!(
                    "Also delete the workspace {} ({} files, {})?",
                    workspace.display(),
                    stats.files,
                    human(stats.bytes)
                ),
                json,
            )?;
        }
        let arguments = remove_arguments(&plan);
        emit(json, "\nWaiting for the administrator prompt...\n");
        let outcome = run_elevated(provisioner.clone(), arguments, args.json, args.json)
            .await
            .map_err(|error| cancelled_for(error, ElevatedAction::Remove))?;
        if outcome.exit_code != 0 {
            emit(
                json,
                &format!("\nRemoval failed (exit code {}).\n", outcome.exit_code),
            );
            return Err(WorkerError::new(
                "cleanup_required",
                format!(
                    "The administrator step stopped (exit code {}); nothing further was removed",
                    outcome.exit_code
                ),
            ));
        }
        if !args.json {
            println!("\n{}", render_deprovision_report(&outcome.output));
        }
        finish_remove(&plan)?;
        emit(
            json,
            &format!(
                "Settings entry removed from {}. Process tools are off again.\n",
                config_path.display()
            ),
        );
        if let Some(note) = kept_workspace_note(&plan) {
            emit(json, &format!("{note}\n"));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------
    // attach / detach an existing project folder
    // -----------------------------------------------------------------------------------

    /// Everything shown before the single administrator prompt of `attach` or `detach`.
    #[derive(Clone, Default)]
    pub struct FolderPlan {
        pub attach: bool,
        pub folder: PathBuf,
        pub root: PathBuf,
        pub provisioner: PathBuf,
        pub deny_file: Option<PathBuf>,
        pub directories: u64,
        pub files: u64,
        pub links: u64,
        /// Write-protected paths and secret files that exist.
        pub deny: Vec<DenyTarget>,
        /// Attach only: parent folders that get the metadata-only entry (read attributes and
        /// pass-through) so git can create directories inside the folder.
        pub ancestors: Vec<PathBuf>,
        /// Attach only: the folder is already attached (nothing is counted; only missing
        /// parent-folder entries are retried).
        pub already_attached: bool,
        pub warnings: Vec<String>,
        /// Uncommitted changes in the folder's git repository (attach only).
        pub git_dirty: Option<usize>,
        /// Detach only: the recorded state.
        pub state: Option<String>,
        /// Detach only: why the route without a readable journal is taken ("missing",
        /// "unreadable" or "unrecorded"): the sandbox's permission entries are removed, the
        /// original permissions cannot be restored.
        pub journal_less: Option<String>,
        /// Detach only, journal-less route: the journal file the record points to.
        pub journal_file: Option<PathBuf>,
        /// A sandbox run is active now: the real command would be refused (`None`: not known).
        pub run_active: Option<bool>,
    }
    impl FolderPlan {
        pub fn objects(&self) -> u64 {
            self.directories + self.files + self.links
        }
        pub fn large(&self) -> bool {
            self.objects() > CONFIRM_OBJECTS
        }
    }

    pub(crate) fn tree_manifest() -> Result<PathBuf> {
        let config_path = config_path()?;
        let not_set_up = || {
            WorkerError::new(
                "sandbox_unavailable",
                "The process sandbox is not set up. Run `ww sandbox setup` first.",
            )
        };
        if !native_host_config::exists(&config_path)? {
            return Err(not_set_up());
        }
        let config = native_host_config::load(&config_path)?;
        let manifest = manifest_of(&config).ok_or_else(not_set_up)?;
        if !manifest.is_file() {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                format!(
                    "The provisioning manifest {} is missing; run `ww sandbox status`.",
                    manifest.display()
                ),
            ));
        }
        Ok(manifest)
    }

    fn provisioner_path() -> Result<PathBuf> {
        let path = std::env::current_exe()?
            .parent()
            .map(|d| d.join(PROVISIONER))
            .ok_or_else(|| WorkerError::new("internal", "Cannot locate ww.exe"))?;
        if !path.is_file() {
            return Err(WorkerError::new(
                "sandbox_toolchain_missing",
                format!("{} was not found next to ww.exe.", path.display()),
            ));
        }
        Ok(path)
    }

    /// Number of changed or untracked entries of the git repository in `folder`, if there is
    /// one and `git` answers within a few seconds. Repository configuration must not run code
    /// on the host, so the file-system monitor hook is switched off.
    pub fn git_dirty_files(folder: &Path) -> Option<usize> {
        if !folder.join(".git").exists() {
            return None;
        }
        let mut child = std::process::Command::new("git")
            .args(["-c", "core.fsmonitor=false", "-C"])
            .arg(folder)
            .args(["status", "--porcelain", "--untracked-files=normal"])
            .env("GIT_OPTIONAL_LOCKS", "0")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let started = std::time::Instant::now();
        loop {
            match child.try_wait().ok()? {
                Some(status) if status.success() => break,
                Some(_) => return None,
                None if started.elapsed() > std::time::Duration::from_secs(10) => {
                    let _ = child.kill();
                    return None;
                }
                None => std::thread::sleep(std::time::Duration::from_millis(50)),
            }
        }
        let mut text = String::new();
        std::io::Read::read_to_string(&mut child.stdout.take()?, &mut text).ok()?;
        Some(text.lines().filter(|l| !l.trim().is_empty()).count())
    }

    /// All checks that need no administrator rights, with progress.
    pub fn load_attach_plan(
        folder: &Path,
        deny_file: Option<PathBuf>,
        on_progress: &mut dyn FnMut(u64),
    ) -> Result<FolderPlan> {
        let manifest = tree_manifest()?;
        let provisioner = provisioner_path()?;
        let deny = DenyList::from_file(deny_file.as_deref())?;
        let absolute = std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf());
        let planned = plan_attachment(&manifest, &absolute, &deny, on_progress)?;
        if planned.already_attached && deny_file.is_some() {
            return Err(deny_file_refusal(&planned.path));
        }
        let mut warnings = planned.preflight.warnings.clone();
        let git_dirty = if planned.already_attached {
            None
        } else {
            git_dirty_files(&planned.path).filter(|n| *n > 0)
        };
        if let Some(n) = git_dirty {
            warnings.push(format!(
                "The git repository has {n} uncommitted change(s). The sandbox can modify and delete files here: commit or stash first so you can review what it changes."
            ));
        }
        Ok(FolderPlan {
            attach: true,
            folder: planned.path,
            root: manifest.parent().map(Path::to_path_buf).unwrap_or_default(),
            provisioner,
            deny_file: deny_file.map(|p| std::path::absolute(&p).unwrap_or(p)),
            directories: planned.preflight.directories,
            files: planned.preflight.files,
            links: planned.preflight.links,
            deny: planned.preflight.deny,
            ancestors: planned.ancestors,
            already_attached: planned.already_attached,
            journal_less: None,
            journal_file: None,
            run_active: manifest
                .parent()
                .and_then(crate::cli_sandbox::run_active_in),
            warnings,
            git_dirty,
            state: None,
        })
    }

    fn same_folder(a: &Path, b: &Path) -> bool {
        let canonical = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let text = |p: PathBuf| {
            p.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .trim_end_matches('\\')
                .to_lowercase()
        };
        text(canonical(a)) == text(canonical(b))
    }

    pub fn load_detach_plan(folder: &Path) -> Result<FolderPlan> {
        let manifest = tree_manifest()?;
        let provisioner = provisioner_path()?;
        let absolute = std::path::absolute(folder).unwrap_or_else(|_| folder.to_path_buf());
        let found = journal_less_reason(&manifest, &absolute)?;
        let run_active = manifest
            .parent()
            .and_then(crate::cli_sandbox::run_active_in);
        let journal_file = found.as_ref().and_then(|f| f.journal_file.clone());
        let journal_less = found.map(|f| f.reason.to_owned());
        let Some(info) = list_attachments(&manifest)
            .into_iter()
            .find(|i| same_folder(&i.path, &absolute))
        else {
            // No record, but the folder still carries entries of the sandbox: detach removes them.
            if journal_less.is_some() {
                return Ok(FolderPlan {
                    attach: false,
                    folder: absolute,
                    root: manifest.parent().map(Path::to_path_buf).unwrap_or_default(),
                    provisioner,
                    state: Some("not recorded".into()),
                    journal_less,
                    journal_file,
                    run_active,
                    ..FolderPlan::default()
                });
            }
            return Err(WorkerError::new(
                "detach_failed",
                format!(
                    "{} is not an attached folder; `ww sandbox list` shows the attached folders.",
                    folder.display()
                ),
            ));
        };
        let stats = tree_stats(&info.path);
        Ok(FolderPlan {
            attach: false,
            folder: info.path.clone(),
            root: manifest.parent().map(Path::to_path_buf).unwrap_or_default(),
            provisioner,
            files: stats.files,
            warnings: if info.health == AttachmentHealth::Attached {
                Vec::new()
            } else {
                vec![format!(
                    "Recorded state: {} ({})",
                    info.health.label(),
                    info.detail
                )]
            },
            state: Some(info.health.label().to_owned()),
            journal_less,
            journal_file,
            run_active,
            ..FolderPlan::default()
        })
    }

    fn list_names(targets: &[DenyTarget], secret: bool) -> String {
        targets
            .iter()
            .filter(|t| t.secret == secret)
            .map(|t| t.path.clone())
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub fn folder_preview(plan: &FolderPlan) -> String {
        let folder = plan.folder.display();
        let mut out = String::new();
        if plan.attach && plan.already_attached {
            out.push_str("werkWorker: use an existing project folder as sandbox workspace\n\n");
            out.push_str(&format!("Folder   {folder}\n"));
            if plan.ancestors.is_empty() {
                out.push_str("\nAlready attached. All parent-folder entries are in place; the administrator step only\nchecks that again (one administrator prompt, UAC). The folder and its files are not touched.\n");
            } else {
                out.push_str("\nAlready attached. Only missing parent-folder entries will be retried\n(one administrator prompt, UAC); the folder and its files are not touched.\n");
            }
            if !plan.ancestors.is_empty() {
                out.push_str(&format!(
                    "  Parent folders  read attributes and pass-through only, for the sandbox: {}\n",
                    plan.ancestors
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            out.push_str(&format!("Undo with:   ww sandbox detach \"{folder}\"\n"));
        } else if plan.attach {
            out.push_str("werkWorker: use an existing project folder as sandbox workspace\n\n");
            out.push_str(&format!(
                "Folder   {folder}\n         {} files, {} folders{}\n",
                plan.files,
                plan.directories,
                if plan.links > 0 {
                    format!(", {} links (never followed or changed)", plan.links)
                } else {
                    String::new()
                }
            ));
            out.push_str("\nWill be changed (one administrator prompt, UAC)\n");
            out.push_str("  Permissions   The sandbox account, its app package and its write group get Modify access\n                on this folder and everything in it. Your own permissions stay as they are;\n                these are only added to them. A Low integrity label is added too\n                (the sandbox runs at Low integrity and could not write otherwise).\n");
            let dirs = list_names(&plan.deny, false);
            let secrets = plan.deny.iter().filter(|t| t.secret).count();
            out.push_str(&format!(
                "  Write-denied  {}\n",
                if dirs.is_empty() {
                    "(none of the protected paths exist)".to_owned()
                } else {
                    dirs
                }
            ));
            out.push_str(&format!(
                "  Secret files  {}\n",
                if secrets == 0 {
                    "no .env*, *.pem or *.key files found (files created later are not covered)"
                        .to_owned()
                } else {
                    format!(
                        "{secrets} unreadable and unwritable for the sandbox: {}",
                        list_names(&plan.deny, true)
                    )
                }
            ));
            if !plan.ancestors.is_empty() {
                out.push_str(&format!(
                    "  Parent folders  read attributes and pass-through only, for the sandbox: {}\n                  (no listing, no file content; git needs them to create folders here)\n",
                    plan.ancestors
                        .iter()
                        .map(|p| p.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
            out.push_str(
                "  Journal       The original permissions are saved before the first change.\n",
            );
            if !plan.warnings.is_empty() {
                out.push_str("\nWarnings\n");
                for warning in &plan.warnings {
                    out.push_str(&format!("  {warning}\n"));
                }
            }
            out.push_str("\nThe sandbox can modify and delete files in this folder; it cannot read or change the denied paths.\n");
            out.push_str(
                "The sandbox cannot rename or delete folders that already exist (it can still change and delete files inside them).\n",
            );
            if plan.large() {
                out.push_str(&format!(
                    "This is a large folder (more than {CONFIRM_OBJECTS} files and folders); applying permissions can take several minutes.\n"
                ));
            }
            out.push_str(&format!(
                "Use it with: ww --workspace \"{folder}\"\nUndo with:   ww sandbox detach \"{folder}\"\n"
            ));
        } else if let Some(reason) = &plan.journal_less {
            out.push_str("werkWorker: detach a project folder from the sandbox\n\n");
            out.push_str(&format!("Folder   {folder}\n"));
            if let Some(state) = &plan.state {
                out.push_str(&format!("State    {state}\n"));
            }
            out.push_str("\nWill be changed (one administrator prompt, UAC)\n");
            out.push_str(&format!(
                "  Permissions   The attach journal is {}: the original permissions cannot be restored. Every\n                permission entry of the sandbox is removed from the folder and everything in it; your\n                own entries stay, as do the folder's Low integrity label and the folders attach created.\n",
                journal_less_words(reason)
            ));
            if let Some(file) = &plan.journal_file {
                out.push_str(&format!(
                    "  Journal file  {}\n                {}\n",
                    file.display(),
                    if reason == "unreadable" {
                        "It cannot be used. If you have a backup of it, put it back first; otherwise it is kept\n                beside it as attachment-<id>.unreadable-<time> (detach never deletes it)."
                    } else {
                        "It is missing."
                    }
                ));
            }
            out.push_str("  Ownership     Files the sandbox created are handed back to you.\n  Parent folders  The read-attributes entries on them are removed unless another attached folder\n                  records them (if one cannot be removed, the record is kept).\n  Record        Dropped only after every entry was removed; if anything fails it is kept.\n");
            for warning in &plan.warnings {
                out.push_str(&format!("  {warning}\n"));
            }
            out.push_str("\nThe folder and its files are never deleted.\n");
        } else {
            out.push_str("werkWorker: detach a project folder from the sandbox\n\n");
            out.push_str(&format!("Folder   {folder}\n"));
            if let Some(state) = &plan.state {
                out.push_str(&format!("State    {state}\n"));
            }
            out.push_str("\nWill be changed (one administrator prompt, UAC)\n");
            out.push_str("  Permissions   The folder gets exactly the permissions it had before attaching. Only the\n                three sandbox entries are removed below it; your own entries stay.\n  Ownership     Files the sandbox created are handed back to you.\n  Parent folders  The read-attributes entries added on them are removed again (kept while\n                  another attached folder still needs them).\n  Journal       Deleted last; anything that cannot be restored is reported.\n");
            for warning in &plan.warnings {
                out.push_str(&format!("  {warning}\n"));
            }
            out.push_str("\nThe folder and its files are never deleted.\n");
        }
        if plan.run_active == Some(true) {
            out.push_str(&format!(
                "\n{}\n",
                crate::cli_sandbox::run_active_refusal(if plan.attach {
                    "attach"
                } else {
                    "detach"
                })
            ));
        }
        out
    }

    /// The state of the journal in words, for the previews.
    pub fn journal_less_words(reason: &str) -> &'static str {
        match reason {
            "unreadable" => "unreadable",
            "unrecorded" => "missing and the folder is not recorded",
            _ => "missing",
        }
    }

    pub fn folder_arguments(plan: &FolderPlan) -> Vec<String> {
        let root = plan.root.to_string_lossy().into_owned();
        let folder = plan.folder.to_string_lossy().into_owned();
        if !plan.attach {
            return vec!["--detach".into(), root, folder];
        }
        let mut arguments = vec!["--attach".into(), root, folder];
        if let Some(file) = &plan.deny_file {
            arguments.push("--deny-file".into());
            arguments.push(file.to_string_lossy().into_owned());
        }
        if plan.large() {
            arguments.push("--accept-large".into());
        }
        arguments
    }

    /// Readable version of the JSON the provisioner prints for attach and detach.
    pub fn render_folder_report(attach: bool, output: &str) -> String {
        let Some(report) = report_json(output) else {
            return output.trim_end().to_owned();
        };
        let mut out = String::new();
        let path = report["path"].as_str().unwrap_or("?");
        if attach {
            let added: Vec<&str> = report["ancestors_added"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if !added.is_empty() {
                out.push_str(&format!(
                    "{path} was already attached; added the missing parent folder entries: {}.\n",
                    added.join(", ")
                ));
            } else if report["already_attached"] == true {
                out.push_str(&format!(
                    "{path} was already attached; nothing was changed.\n"
                ));
            } else {
                out.push_str(&format!(
                    "Attached {path}: {} objects now grant the sandbox account Modify access{}.\n",
                    report["objects"],
                    if report["resumed"] == true {
                        " (resumed an interrupted attach)"
                    } else {
                        ""
                    }
                ));
            }
            let denied: Vec<&str> = report["deny_targets"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if !denied.is_empty() {
                out.push_str(&format!("  Protected: {}\n", denied.join(", ")));
            }
            if report["protected_skipped"].as_u64().unwrap_or(0) > 0 {
                out.push_str(&format!(
                    "  Note: {} objects block inherited permissions and stay closed to the sandbox.\n",
                    report["protected_skipped"]
                ));
            }
            let parents: Vec<&str> = report["ancestor_grants"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .collect();
            if !parents.is_empty() {
                out.push_str(&format!(
                    "  Parent folders: read attributes and pass-through only, for the sandbox: {}\n",
                    parents.join(", ")
                ));
            }
            out.push_str(&format!("  Use it with: ww --workspace \"{path}\"\n"));
        } else {
            if report["journal_missing"] == true {
                out.push_str(&format!(
                    "Removed the sandbox's permission entries from {path} ({} objects changed, {} files handed back to you).\n  The original permissions could not be restored because the attach record (journal) was missing or unreadable.\n",
                    report["stripped"], report["reowned"]
                ));
            } else {
                out.push_str(&format!("Detached {path}.\n"));
                out.push_str(&format!(
                    "  Original permissions restored{}; {} entries stripped below it, {} files handed back to you.\n",
                if report["root_restored_exactly"] == true {
                    " exactly"
                } else {
                    " (see below)"
                },
                    report["stripped"],
                    report["reowned"]
                ));
            }
            for (key, what) in [
                ("ancestors_removed", "removed"),
                (
                    "ancestors_kept",
                    "kept (another attached folder still needs them)",
                ),
            ] {
                let parents: Vec<&str> = report[key]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                if !parents.is_empty() {
                    out.push_str(&format!(
                        "  Parent folders, read-attributes entry {what}: {}\n",
                        parents.join(", ")
                    ));
                }
            }
        }
        for warning in report["warnings"]
            .as_array()
            .into_iter()
            .chain(report["problems"].as_array())
            .flatten()
            .filter_map(Value::as_str)
        {
            out.push_str(&format!("  Warning: {warning}\n"));
        }
        out
    }

    pub fn attach_dry_run_text(plan: &FolderPlan) -> String {
        let mut text = folder_preview(plan);
        text.push_str(&format!(
            "\nDry run: nothing was changed and no administrator prompt was shown.\nThe elevated step would run: {} {}\n",
            plan.provisioner.display(),
            folder_arguments(plan).join(" ")
        ));
        text
    }

    /// `attach --dry-run --json` and `detach --dry-run --json`: the plan as one JSON document,
    /// the same facts the preview shows.
    pub fn folder_plan_json(plan: &FolderPlan) -> Value {
        let reason = plan.journal_less.as_deref();
        serde_json::json!({
            "action": if plan.attach { "attach" } else { "detach" },
            "dry_run": true,
            "folder": plan.folder,
            "runtime_root": plan.root,
            "run_active": plan.run_active,
            "would_be_refused": plan.run_active == Some(true),
            "already_attached": plan.attach && plan.already_attached,
            "state": plan.state,
            "directories": plan.directories,
            "files": plan.files,
            "links": plan.links,
            "large": plan.large(),
            "deny": plan.deny,
            "parent_folders": plan.ancestors,
            "deny_file": plan.deny_file,
            "git_uncommitted_changes": plan.git_dirty,
            "warnings": plan.warnings,
            "journal_less": reason,
            "journal_missing": matches!(reason, Some("missing" | "unrecorded")),
            "journal_unreadable": reason == Some("unreadable"),
            "journal_file": plan.journal_file,
            "original_permissions_restorable": !plan.attach && reason.is_none(),
            "provisioner": plan.provisioner,
            "elevated_arguments": folder_arguments(plan),
        })
    }

    /// What the real removal would be refused with before the administrator prompt (a run is
    /// active, or the invocation lock cannot be opened).
    pub fn removal_refusal(plan: &RemovePlan) -> Option<WorkerError> {
        refuse_while_run_active(plan).err()
    }

    /// `remove --dry-run --json`: the removal plan as one JSON document.
    pub fn remove_plan_json(plan: &RemovePlan, provisioner: &Path) -> Value {
        remove_plan_json_with(plan, provisioner, removal_refusal(plan).as_ref())
    }

    fn remove_plan_json_with(
        plan: &RemovePlan,
        provisioner: &Path,
        refusal: Option<&WorkerError>,
    ) -> Value {
        serde_json::json!({
            "action": "remove",
            "dry_run": true,
            "runtime_root": plan.root,
            "runtime_bytes": plan.root_stats.bytes,
            "runtime_files": plan.root_stats.files,
            "account": plan.username,
            "workspace": plan.workspace,
            "remove_workspace": plan.remove_workspace,
            "workspace_bytes": plan.workspace_stats.bytes,
            "workspace_files": plan.workspace_stats.files,
            "networked": plan.networked,
            "attached_folders": plan.attachments,
            "attached_folders_without_journal": plan.journal_less,
            "keep_unrestorable_attachments": plan.keep_unrestorable_attachments,
            "settings_file": plan.config_path,
            "run_active": plan.run_active,
            "would_be_refused": refusal.is_some(),
            "refusal": refusal.map(|e| e.code.clone()),
            "provisioner": provisioner,
            "elevated_arguments": remove_arguments(plan),
        })
    }

    /// The text of `remove --dry-run`.
    pub fn remove_dry_run_text(plan: &RemovePlan, provisioner: &Path) -> String {
        remove_dry_run_text_with(plan, provisioner, removal_refusal(plan).as_ref())
    }

    fn remove_dry_run_text_with(
        plan: &RemovePlan,
        provisioner: &Path,
        refusal: Option<&WorkerError>,
    ) -> String {
        // The busy case is already in the preview; any other refusal is named here.
        let refused = match refusal {
            Some(error) if error.code != "sandbox_busy" => format!(
                "\nThe real removal would be refused before the administrator prompt (`{}`): {}\n",
                error.code, error.message
            ),
            _ => String::new(),
        };
        format!(
            "{}{refused}\nDry run: nothing was changed and no administrator prompt was shown.\nTo let the elevated tool verify everything first (changes nothing), run from an elevated terminal:\n  {} {} --dry-run\n",
            remove_preview(plan),
            provisioner.display(),
            remove_arguments(plan).join(" ")
        )
    }

    /// Writes a dry run: the human text on `out`, or, with `json`, the text on `err` and only
    /// the JSON document on `out`.
    pub fn write_dry_run(
        json: bool,
        human: &str,
        document: &Value,
        out: &mut dyn std::io::Write,
        err: &mut dyn std::io::Write,
    ) -> Result<()> {
        if json {
            err.write_all(human.as_bytes())?;
            err.flush()?;
            writeln!(out, "{}", serde_json::to_string_pretty(document)?)?;
        } else {
            out.write_all(human.as_bytes())?;
        }
        out.flush()?;
        Ok(())
    }

    fn print_progress(json: bool, done: u64) {
        emit(json, &format!("\r  Counting... {done} objects"));
    }

    pub async fn attach(args: &AttachArgs, plain: bool) -> Result<()> {
        if wants_tui(plain, args.dry_run || args.yes || args.json) {
            crate::cli_sandbox_tui::set_plain(plain);
            return crate::cli_sandbox_tui::run_folder(
                true,
                args.folder.clone(),
                args.deny_file.clone(),
            )
            .await;
        }
        let (folder, deny_file) = (args.folder.clone(), args.deny_file.clone());
        let json = args.json;
        let plan = tokio::task::spawn_blocking(move || {
            let result =
                load_attach_plan(&folder, deny_file, &mut |done| print_progress(json, done));
            emit(json, &format!("\r{:40}\r", ""));
            result
        })
        .await
        .map_err(|e| WorkerError::new("internal", e.to_string()))??;
        run_folder_plan(&plan, args.yes, args.dry_run, args.json).await
    }

    pub async fn detach(args: &DetachArgs, plain: bool) -> Result<()> {
        if wants_tui(plain, args.dry_run || args.yes || args.json) {
            crate::cli_sandbox_tui::set_plain(plain);
            return crate::cli_sandbox_tui::run_folder(false, args.folder.clone(), None).await;
        }
        let plan = load_detach_plan(&args.folder)?;
        run_folder_plan(&plan, args.yes, args.dry_run, args.json).await
    }

    async fn run_folder_plan(
        plan: &FolderPlan,
        yes: bool,
        dry_run: bool,
        json: bool,
    ) -> Result<()> {
        if dry_run {
            return write_dry_run(
                json,
                &attach_dry_run_text(plan),
                &folder_plan_json(plan),
                &mut std::io::stdout(),
                &mut std::io::stderr(),
            );
        }
        require_confirmation_path(yes)?;
        refuse_folder_while_run_active(plan)?;
        // With --json stdout carries only the JSON document; the rest goes to stderr.
        emit(json, &folder_preview(plan));
        let question = if plan.attach && plan.large() {
            format!(
                "\nThis folder has {} files and folders. Attach it now?",
                plan.objects()
            )
        } else if plan.attach && plan.already_attached {
            "\nRetry the missing parent-folder entries now?".to_owned()
        } else if plan.attach {
            "\nAttach this folder now?".to_owned()
        } else {
            "\nDetach this folder now?".to_owned()
        };
        if !yes && !confirm_to(&question, json)? {
            emit(json, "Cancelled. Nothing was changed.\n");
            return Ok(());
        }
        emit(json, "\nWaiting for the administrator prompt...\n");
        let action = if plan.attach {
            ElevatedAction::Attach
        } else {
            ElevatedAction::Detach
        };
        let outcome = run_elevated(plan.provisioner.clone(), folder_arguments(plan), json, json)
            .await
            .map_err(|error| cancelled_for(error, action))?;
        if outcome.exit_code != 0 {
            emit(
                json,
                &format!(
                    "\n{} failed (exit code {}).\n",
                    if plan.attach {
                        "Attaching"
                    } else {
                        "Detaching"
                    },
                    outcome.exit_code
                ),
            );
            return Err(if plan.attach {
                WorkerError::new(
                    "attach_failed",
                    format!(
                        "The administrator step stopped (exit code {}); `ww sandbox list` shows the folder's state",
                        outcome.exit_code
                    ),
                )
            } else {
                WorkerError::new(
                    "detach_failed",
                    format!(
                        "The administrator step stopped (exit code {}); `ww sandbox list` shows the folder's state",
                        outcome.exit_code
                    ),
                )
            });
        }
        if !json {
            println!("\n{}", render_folder_report(plan.attach, &outcome.output));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------
    // status
    // -----------------------------------------------------------------------------------

    pub struct Status {
        pub configured: bool,
        pub manifest: Option<PathBuf>,
        pub manifest_present: bool,
        pub verified: Option<std::result::Result<(), String>>,
        pub username: Option<String>,
        pub root: Option<PathBuf>,
        pub root_stats: TreeStats,
        pub workspace: Option<PathBuf>,
        pub workspace_stats: TreeStats,
        pub receipt_present: bool,
        /// A sandbox run is active right now (`None`: cannot be told). The receipt exists
        /// for the whole duration of a run, so it means a crash only when this is not true.
        pub run_active: Option<bool>,
        pub config_path: Option<PathBuf>,
        pub config_error: Option<String>,
        /// Leftover `runtime-*` folders without a settings entry.
        pub orphans: Vec<Orphan>,
        /// Attached project folders with their verified state.
        pub attachments: Vec<werk_worker::runtime::windows_provision::AttachmentInfo>,
        /// Nothing is provisioned but the default workspace folder exists (a workspace that
        /// `ww sandbox remove` kept): the next setup refuses it.
        pub kept_workspace: Option<PathBuf>,
    }

    /// The workspace `ww sandbox setup` creates by default: `%USERPROFILE%\werkworker-workspace`.
    pub fn default_workspace() -> Option<PathBuf> {
        werk_worker::user_dirs::home().join("werkworker-workspace")
    }

    pub struct Orphan {
        pub path: PathBuf,
        pub stats: TreeStats,
        pub has_manifest: bool,
    }

    /// Settings, manifest and verification plus leftover runtime folders (read-only).
    pub fn collect_status() -> Status {
        let mut status = collect_configured_status();
        let keep = status.root.clone().filter(|_| status.configured);
        status.orphans = werk_worker::user_dirs::local_app_data()
            .path
            .map(|base| orphan_runtimes(&base, keep.as_deref()))
            .unwrap_or_default()
            .into_iter()
            .map(|path| Orphan {
                stats: tree_stats(&path),
                has_manifest: path.join("provisioning.json").is_file()
                    || path.join("provisioning.pending").is_file(),
                path,
            })
            .collect();
        if !status.configured {
            status.kept_workspace = default_workspace().filter(|w| w.symlink_metadata().is_ok());
        }
        status
    }

    /// Everything read-only: settings file, manifest, a launch-time verification.
    fn collect_configured_status() -> Status {
        let config_path = native_host_config::default_path();
        let mut status = Status {
            configured: false,
            manifest: None,
            manifest_present: false,
            verified: None,
            username: None,
            root: None,
            root_stats: TreeStats::default(),
            workspace: None,
            workspace_stats: TreeStats::default(),
            receipt_present: false,
            run_active: None,
            config_error: None,
            attachments: Vec::new(),
            orphans: Vec::new(),
            kept_workspace: None,
            config_path: config_path.clone(),
        };
        let Some(path) = config_path else {
            return status;
        };
        // Only "not found" means no settings file; a path that cannot be inspected is shown.
        match native_host_config::exists(&path) {
            Ok(true) => {}
            Ok(false) => return status,
            Err(error) => {
                status.config_error = Some(error.message);
                return status;
            }
        }
        let config = match native_host_config::load(&path) {
            Ok(config) => config,
            Err(error) => {
                status.config_error = Some(error.message);
                return status;
            }
        };
        let Some(manifest) = manifest_of(&config) else {
            return status;
        };
        status.configured = true;
        status.manifest_present = manifest.is_file();
        status.root = manifest.parent().map(Path::to_path_buf);
        if let Some(root) = &status.root {
            status.root_stats = tree_stats(root);
            // Receipt, probe, receipt: a run that ends in between is then reported as none
            // (never as a crash) and one that starts in between as active.
            let receipt = root.join("incomplete-run.json");
            let before = receipt.exists();
            status.run_active = crate::cli_sandbox::run_active_in(root);
            status.receipt_present = before && receipt.exists();
        }
        status.attachments = list_attachments(&manifest);
        if let Some(parsed) = read_manifest(&manifest) {
            status.username = Some(parsed.username.clone());
            status.workspace_stats = tree_stats(&parsed.workspace);
            status.verified = Some(
                werk_worker::runtime::windows_provision::load(&manifest, &parsed.workspace)
                    .map(drop)
                    .map_err(|e| e.message),
            );
            status.workspace = Some(parsed.workspace);
        }
        status.manifest = Some(manifest);
        status
    }

    /// Status text including leftover runtime folders and how to remove them.
    pub fn render_status(status: &Status) -> String {
        let mut out = render_configured_status(status);
        for orphan in &status.orphans {
            out.push_str(&format!(
                "  Leftover runtime folder: {} ({} in {} files; {})\n",
                orphan.path.display(),
                human(orphan.stats.bytes),
                orphan.stats.files,
                if orphan.has_manifest {
                    "remove with `ww sandbox remove --runtime \"<folder>\"`"
                } else {
                    "no manifest inside: delete the folder yourself when nothing uses it"
                }
            ));
        }
        out
    }

    /// Short text left in the scrollback when the status screen closes: whether the sandbox
    /// is provisioned, and the next step when there is one.
    pub fn status_summary(status: &Status) -> String {
        let text = render_status(status);
        let mut lines = Vec::new();
        for line in text.lines().map(str::trim) {
            if let Some(value) = line.strip_prefix("Provisioned: ") {
                lines.insert(0, format!("Process sandbox provisioned: {value}"));
            } else if line.starts_with("Next step:")
                || line.starts_with("Settings file: REJECTED")
                || line.starts_with("Workspace folder:")
            {
                lines.push(line.to_owned());
            }
        }
        if lines.is_empty() {
            lines.push("Process sandbox status: see `ww sandbox status --json`.".to_owned());
        }
        lines.join("\n")
    }

    /// One line per attached folder (empty without any).
    pub fn render_attachments(attachments: &[AttachmentInfo]) -> String {
        let mut out = String::new();
        for info in attachments {
            out.push_str(&format!(
                "  Attached folder: {} - {}{}\n",
                info.path.display(),
                info.health.label(),
                if info.health == AttachmentHealth::Attached {
                    String::new()
                } else {
                    format!(" ({})", info.detail)
                }
            ));
        }
        out
    }

    fn render_configured_status(status: &Status) -> String {
        let mut out = String::from("Process sandbox status\n\n");
        if let Some(error) = &status.config_error {
            out.push_str(&format!("  Settings file: REJECTED ({error})\n"));
            out.push_str(
                "  Next step: fix the file or remove it, then run `ww sandbox setup` again.\n",
            );
            return out;
        }
        if !status.configured {
            out.push_str("  Provisioned: no\n");
            out.push_str("  Process tools run only in the single-process profile.\n");
            match &status.kept_workspace {
                Some(workspace) => out.push_str(&format!(
                    "  Workspace folder: {} exists (kept from an earlier sandbox)\n  Next step: delete that folder yourself if it is not needed, or run `ww sandbox setup --workspace <new folder>`; setup never adopts an existing folder.\n",
                    workspace.display()
                )),
                None => out.push_str(
                    "  Next step: run `ww sandbox setup` (needs one administrator approval).\n",
                ),
            }
            return out;
        }
        let usable = matches!(status.verified, Some(Ok(())));
        out.push_str(&format!(
            "  Provisioned: {}\n",
            if usable {
                "yes, verified"
            } else if status.manifest_present {
                "yes, but NOT usable"
            } else {
                "recorded, but the manifest is missing"
            }
        ));
        if let Some(name) = &status.username {
            out.push_str(&format!("  Account: {name}\n"));
        }
        if let Some(root) = &status.root {
            out.push_str(&format!(
                "  Runtime folder: {} ({} in {} files)\n",
                root.display(),
                human(status.root_stats.bytes),
                status.root_stats.files
            ));
        }
        if let Some(workspace) = &status.workspace {
            let when = status
                .workspace_stats
                .newest
                .map_or("no files yet".to_owned(), format_utc);
            out.push_str(&format!(
                "  Workspace: {} ({} in {} files, last change {when})\n",
                workspace.display(),
                human(status.workspace_stats.bytes),
                status.workspace_stats.files
            ));
        }
        out.push_str(&render_attachments(&status.attachments));
        out.push_str(&format!(
            "  Unfinished-run receipt: {}\n",
            if status.receipt_present {
                crate::cli_sandbox::receipt_present_text(status.run_active)
            } else {
                "none"
            }
        ));
        if let Some(path) = &status.config_path {
            out.push_str(&format!("  Settings file: {}\n", path.display()));
        }
        if let Some(Err(reason)) = &status.verified {
            out.push_str(&format!("  Check failed: {reason}\n"));
            if crate::cli_sandbox::is_user_mismatch(reason) {
                out.push_str(&format!("  {}\n", crate::cli_sandbox::USER_MISMATCH_HELP));
            } else {
                out.push_str("  Next step: run `ww sandbox doctor`; if it cannot be repaired, `ww sandbox remove` and `ww sandbox setup`.\n");
            }
        }
        if status.receipt_present
            && let Some(step) = crate::cli_sandbox::receipt_next_step(status.run_active)
        {
            out.push_str(&format!("  Next step: {step}\n"));
        }
        out
    }

    /// `ww sandbox review`: lists what runs in attached folders created that your own git or
    /// editor could run, or (`--accept`) marks one as reviewed. No administrator rights.
    pub async fn review(args: &ReviewArgs, _plain: bool) -> Result<()> {
        let accept = args.accept.clone();
        let accept_id = args.accept_id.clone();
        let text = tokio::task::spawn_blocking(move || -> Result<String> {
            let manifest = tree_manifest()?;
            match (accept, accept_id) {
                (Some(path), _) => {
                    let path = std::path::absolute(&path).unwrap_or(path);
                    Ok(werk_worker::runtime::windows_provision::accept_finding(
                        &manifest, &path,
                    )?)
                }
                (None, Some(id)) => Ok(werk_worker::runtime::windows_provision::accept_finding_id(
                    &manifest, &id,
                )?),
                (None, None) => Ok(render_findings(
                    &werk_worker::runtime::windows_provision::list_findings(&manifest),
                )),
            }
        })
        .await
        .map_err(|e| WorkerError::new("internal", e.to_string()))??;
        println!("{}", text.trim_end());
        Ok(())
    }

    pub fn render_findings(
        findings: &[werk_worker::runtime::windows_provision::FindingInfo],
    ) -> String {
        if findings.is_empty() {
            return "Nothing to review: no run created repository or editor configuration that your own git or editor could run.".to_owned();
        }
        let mut out = String::from(
            "Repository/config metadata that your own git or editor could run: made by a sandbox run, or found by a launch that could not protect it against the sandbox. Further runs in these folders are blocked until you have reviewed it.\n\n",
        );
        for finding in findings {
            // The names come from the sandbox: no control or bidi characters reach the terminal.
            let shown = werk_worker::runtime::attach_notes::sanitize_full(
                &finding.path.display().to_string(),
            );
            out.push_str(&werk_worker::runtime::attach_notes::sanitize_full(
                &format!(
                    "  {shown} ({}, owned by {}) id {}",
                    finding.kind,
                    finding.owner,
                    finding.id()
                ),
            ));
            out.push('\n');
            if werk_worker::runtime::attach_notes::has_shell_active_chars(&shown) {
                out.push_str(&format!(
                    "    {}\n",
                    werk_worker::runtime::attach_notes::SHELL_ACTIVE_WARNING
                ));
            }
        }
        out.push_str("\nLook at each object (delete it if you do not want it), then run `ww sandbox review --accept-id <id>` (the id at the end of its line) for every one you keep: accepting protects it against the sandbox, or names what is still in the way (a link, another owner) and what to do. `ww sandbox review --accept <path>` also works (for scripts, or a path you type yourself), but never paste a listed path into a command line: the sandbox chose these names, and a shell can run parts of a name as code. Consider `git config --global safe.bareRepository explicit` and VS Code Workspace Trust.");
        out
    }

    /// `ww sandbox status --json`. `run_active`: `true`/`false`, or `null` when it cannot be
    /// told; the crash receipt exists while a run is active, so it means a crash only when
    /// `run_active` is not `true`.
    pub fn status_json(status: &Status) -> Value {
        serde_json::json!({
            "provisioned": status.configured && status.manifest_present,
            "usable": matches!(status.verified, Some(Ok(()))),
            "account": status.username,
            "runtime_root": status.root,
            "runtime_bytes": status.root_stats.bytes,
            "workspace": status.workspace,
            "workspace_bytes": status.workspace_stats.bytes,
            "workspace_last_modified": status.workspace_stats.newest.map(format_utc),
            "crash_receipt_present": status.receipt_present,
            "run_active": status.run_active,
            "settings_file": status.config_path,
            "attachments": status.attachments,
            "check_error": status.verified.as_ref().and_then(|v| v.as_ref().err()),
            "settings_error": status.config_error,
        })
    }

    pub async fn status(args: &StatusArgs, plain: bool) -> Result<()> {
        if wants_tui(plain, args.json) {
            crate::cli_sandbox_tui::set_plain(plain);
            return crate::cli_sandbox_tui::run_status().await;
        }
        let status = tokio::task::spawn_blocking(collect_status)
            .await
            .map_err(|e| WorkerError::new("internal", e.to_string()))?;
        if args.json {
            let value = status_json(&status);
            println!("{}", serde_json::to_string_pretty(&value)?);
        } else {
            print!("{}", render_status(&status));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------------------
    // TUI hint
    // -----------------------------------------------------------------------------------

    /// Text for the optional TUI step, `None` when the process tree already works.
    pub async fn tui_summary() -> Option<String> {
        let status = tokio::task::spawn_blocking(collect_status).await.ok()?;
        if status.config_error.is_none()
            && matches!(status.verified, Some(Ok(())))
            && !(status.receipt_present && status.run_active != Some(true))
        {
            return None;
        }
        let mut text = render_status(&status);
        text.push_str("\nWithout it, programs such as cargo cannot start child processes.");
        Some(text)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn declined_prompt_names_the_cancelled_action() {
            let declined = || WorkerError::new("sandbox_setup_cancelled", "declined");
            for (action, code, command) in [
                (
                    ElevatedAction::Remove,
                    "sandbox_remove_cancelled",
                    "ww sandbox remove",
                ),
                (
                    ElevatedAction::Attach,
                    "sandbox_attach_cancelled",
                    "ww sandbox attach",
                ),
                (
                    ElevatedAction::Detach,
                    "sandbox_detach_cancelled",
                    "ww sandbox detach",
                ),
            ] {
                let error = cancelled_for(declined(), action);
                assert_eq!(error.code, code);
                let text = werk_worker::error_guide::render_error(&error);
                assert!(text.contains(command), "{text}");
                assert!(!text.contains("sandbox setup"), "{text}");
                assert!(text.contains("declined"), "{text}");
                assert!(werk_worker::error_guide::guide(code).known);
            }
            // Setup keeps its own code, and unrelated errors pass through unchanged.
            let setup = werk_worker::error_guide::render_error(&declined());
            assert!(setup.contains("ww sandbox setup"), "{setup}");
            let other = cancelled_for(
                WorkerError::new("sandbox_wait_interrupted", "stopped"),
                ElevatedAction::Remove,
            );
            assert_eq!(other.code, "sandbox_wait_interrupted");
        }

        fn folder_plan(attach: bool) -> FolderPlan {
            FolderPlan {
                attach,
                folder: PathBuf::from(r"C:\Users\me\code\app"),
                root: PathBuf::from(r"C:\sb\runtime-1"),
                provisioner: PathBuf::from(r"C:\bin\ww-windows-provision.exe"),
                directories: 12,
                files: 340,
                links: 1,
                deny: vec![
                    DenyTarget {
                        path: ".git".into(),
                        dir: true,
                        secret: false,
                    },
                    DenyTarget {
                        path: ".env".into(),
                        dir: false,
                        secret: true,
                    },
                ],
                ancestors: vec![
                    PathBuf::from(r"C:\Users\me"),
                    PathBuf::from(r"C:\Users\me\code"),
                ],
                warnings: vec!["The git repository has 3 uncommitted change(s).".into()],
                git_dirty: Some(3),
                ..FolderPlan::default()
            }
        }

        #[test]
        fn attach_preview_names_what_changes_and_warns_about_dirty_trees() {
            let plan = folder_plan(true);
            let text = folder_preview(&plan);
            for needle in [
                r"C:\Users\me\code\app",
                "340 files, 12 folders",
                "1 links",
                "one administrator prompt",
                "added to them",
                "Low integrity label",
                "Write-denied  .git",
                "Secret files  1 unreadable and unwritable",
                ".env",
                r"Parent folders  read attributes and pass-through only, for the sandbox: C:\Users\me, C:\Users\me\code",
                "no listing, no file content",
                "uncommitted",
                "can modify and delete files in this folder",
                "The sandbox cannot rename or delete folders that already exist (it can still change and delete files inside them)",
                "ww sandbox detach",
                "ww --workspace",
            ] {
                assert!(text.contains(needle), "missing {needle:?} in\n{text}");
            }
            assert!(!text.contains("large folder"));
            let mut large = plan.clone();
            large.files = CONFIRM_OBJECTS;
            assert!(large.large() && folder_preview(&large).contains("large folder"));
        }

        #[test]
        fn an_already_attached_folder_previews_only_the_retry() {
            let mut plan = folder_plan(true);
            plan.already_attached = true;
            plan.git_dirty = None;
            plan.warnings.clear();
            let text = folder_preview(&plan);
            for needle in [
                "Already attached. Only missing parent-folder entries will be retried",
                r"C:\Users\me",
                "ww sandbox detach",
            ] {
                assert!(text.contains(needle), "missing {needle:?} in\n{text}");
            }
            for absent in ["files,", "Write-denied", "Secret files", "Low integrity"] {
                assert!(!text.contains(absent), "unexpected {absent:?} in\n{text}");
            }
            // Nothing missing: no parent is named and nothing claims a retry.
            plan.ancestors.clear();
            let text = folder_preview(&plan);
            assert!(
                text.contains("All parent-folder entries are in place"),
                "{text}"
            );
            assert!(!text.contains("Only missing"), "{text}");
            assert!(!text.contains("Parent folders"), "{text}");
        }

        #[test]
        fn a_journal_less_detach_never_claims_the_permissions_are_restored() {
            let mut plan = folder_plan(false);
            plan.journal_less = Some("missing".into());
            plan.state = Some("drift".into());
            let text = folder_preview(&plan);
            for needle in [
                "journal is missing",
                "original permissions cannot be restored",
                "Every",
                "Dropped only after every entry was removed",
            ] {
                assert!(text.contains(needle), "missing {needle:?} in\n{text}");
            }
            assert!(!text.contains("exactly the permissions"), "{text}");
            let report = render_folder_report(
                false,
                r#"{"path":"C:\\p","journal_missing":true,"stripped":4,"reowned":1,"root_restored_exactly":false,"problems":["x"]}"#,
            );
            assert!(
                report.contains("Removed the sandbox's permission entries"),
                "{report}"
            );
            assert!(report.contains("could not be restored"), "{report}");
            assert!(
                !report.contains("Original permissions restored"),
                "{report}"
            );
        }

        #[test]
        fn folder_arguments_confirm_large_folders_and_pass_the_deny_file() {
            let mut plan = folder_plan(true);
            assert_eq!(
                folder_arguments(&plan),
                ["--attach", r"C:\sb\runtime-1", r"C:\Users\me\code\app"]
            );
            plan.deny_file = Some(PathBuf::from(r"C:\x\deny.txt"));
            plan.files = CONFIRM_OBJECTS + 1;
            let arguments = folder_arguments(&plan);
            assert!(
                arguments
                    .windows(2)
                    .any(|w| w == ["--deny-file", r"C:\x\deny.txt"])
            );
            assert_eq!(arguments.last().unwrap(), "--accept-large");
            let mut detach = folder_plan(false);
            detach.state = Some("attached".into());
            assert_eq!(
                folder_arguments(&detach),
                ["--detach", r"C:\sb\runtime-1", r"C:\Users\me\code\app"]
            );
            let text = folder_preview(&detach);
            assert!(text.contains("never deleted") && text.contains("exactly the permissions"));
            assert!(text.contains("read-attributes entries added on them are removed again"));
        }

        #[test]
        fn review_lists_findings_and_the_way_to_accept_them() {
            assert!(render_findings(&[]).starts_with("Nothing to review"));
            let text = render_findings(&[werk_worker::runtime::windows_provision::FindingInfo {
                folder: PathBuf::from(r"C:\p"),
                path: PathBuf::from(r"C:\p\sub\.git"),
                kind: "gitfile (a file named .git)".into(),
                owner: "you".into(),
            }]);
            let hostile =
                render_findings(&[werk_worker::runtime::windows_provision::FindingInfo {
                    folder: PathBuf::from(r"C:\p"),
                    path: PathBuf::from("C:\\p\\a\u{202e}b\u{1b}[31m"),
                    kind: "x".into(),
                    owner: "you".into(),
                }]);
            assert!(
                !hostile.contains('\u{202e}') && !hostile.contains('\u{1b}'),
                "{hostile}"
            );
            let id = werk_worker::runtime::attach_notes::finding_id(
                r"C:\p",
                r"C:\p\sub\.git",
                "gitfile (a file named .git)",
            );
            let line =
                format!(r"C:\p\sub\.git (gitfile (a file named .git), owned by you) id {id}");
            for needle in [
                line.as_str(),
                "blocked until you have reviewed",
                "ww sandbox review --accept-id <id>` (the id at the end of its line)",
                "ww sandbox review --accept <path>` also works",
                "never paste a listed path into a command line",
                "safe.bareRepository explicit",
                "Workspace Trust",
            ] {
                assert!(text.contains(needle), "{needle} missing in\n{text}");
            }
            assert!(
                text.find("--accept-id <id>").unwrap() < text.find("--accept <path>").unwrap(),
                "{text}"
            );
            assert!(!text.contains("can run as code"), "{text}");
            // A name a shell can run gets the warning line under its finding.
            let shell = render_findings(&[werk_worker::runtime::windows_provision::FindingInfo {
                folder: PathBuf::from(r"C:\p"),
                path: PathBuf::from(r"C:\p\$(calc)\.git"),
                kind: "gitfile (a file named .git)".into(),
                owner: "you".into(),
            }]);
            let lines: Vec<&str> = shell.lines().collect();
            let at = lines.iter().position(|l| l.contains("$(calc)")).unwrap();
            assert!(
                lines[at + 1].contains("a shell can run as code")
                    && lines[at + 1].contains("accept it by its id"),
                "{shell}"
            );
        }

        #[test]
        fn reports_render_in_plain_words() {
            let attached = render_folder_report(
                true,
                r#"{"id":"a","path":"C:\\p","objects":42,"resumed":false,"already_attached":false,"links_skipped":0,"protected_skipped":2,"deny_targets":[".git",".env"],"ancestor_grants":["C:\\Temp","C:\\Temp\\w"],"warnings":["x skipped"]}"#,
            );
            for needle in [
                "Attached C:\\p: 42 objects",
                "Protected: .git, .env",
                "2 objects block",
                "Warning: x skipped",
                r"Parent folders: read attributes and pass-through only, for the sandbox: C:\Temp, C:\Temp\w",
                "ww --workspace",
            ] {
                assert!(attached.contains(needle), "{needle}: {attached}");
            }
            let detached = render_folder_report(
                false,
                r#"{"path":"C:\\p","root_restored_exactly":true,"stripped":9,"reowned":2,"ancestors_removed":["C:\\Temp\\w"],"ancestors_kept":["C:\\Temp"],"problems":["left one"]}"#,
            );
            for needle in [
                "Detached C:\\p",
                "restored exactly",
                "9 entries",
                "2 files handed back",
                r"read-attributes entry removed: C:\Temp\w",
                r"read-attributes entry kept (another attached folder still needs them): C:\Temp",
                "Warning: left one",
            ] {
                assert!(detached.contains(needle), "{needle}: {detached}");
            }
            assert_eq!(render_folder_report(true, "plain text"), "plain text");
        }

        #[test]
        fn removal_lists_attached_folders_and_passes_the_keep_flag() {
            let mut plan = RemovePlan {
                root: PathBuf::from(r"C:\sb\runtime-1"),
                attachments: vec![PathBuf::from(r"C:\Users\me\code\app")],
                ..RemovePlan::default()
            };
            let text = remove_preview(&plan);
            assert!(
                text.contains("Attached folder") && text.contains("permissions are restored first")
            );
            assert!(
                text.contains(
                    "the sandbox is not removed; folders that could be detached stay detached"
                ),
                "{text}"
            );
            // A record without a readable journal is named with its own route.
            plan.attachments
                .push(PathBuf::from(r"C:\Users\me\code\lost"));
            plan.journal_less = vec![PathBuf::from(r"C:\Users\me\code\lost")];
            let text = remove_preview(&plan);
            assert!(
                text.contains(r"C:\Users\me\code\lost - its journal is missing or unreadable: the sandbox's permission entries are removed first, the original permissions cannot be restored; the folder is kept"),
                "{text}"
            );
            assert!(
                text.contains(r"C:\Users\me\code\app - permissions are restored first"),
                "{text}"
            );
            let value = remove_plan_json(&plan, Path::new(r"C:\bin\p.exe"));
            assert_eq!(
                value["attached_folders_without_journal"][0],
                r"C:\Users\me\code\lost"
            );
            plan.attachments.pop();
            plan.journal_less.clear();
            assert!(!remove_arguments(&plan).iter().any(|a| a.contains("keep")));
            plan.keep_unrestorable_attachments = true;
            assert!(
                remove_arguments(&plan).contains(&"--keep-unrestorable-attachments".to_string())
            );
            let text = remove_preview(&plan);
            assert!(!text.contains("the sandbox is not removed"), "{text}");
            assert!(
                text.contains("a folder that cannot be detached keeps its sandbox entries"),
                "{text}"
            );
            let report = render_deprovision_report(
                r#"{"username":"u","user_sid":"s","attachments_detached":["C:\\a"],"workspace":"C:\\w","warnings":[]}"#,
            );
            assert!(
                report.contains("Attached folder C:\\a: permissions restored"),
                "{report}"
            );
            let report = render_deprovision_report(
                r#"{"username":"u","user_sid":"s","attachments_detached":["C:\\a","C:\\b"],"attachments_stripped":["C:\\b"],"workspace":"C:\\w","warnings":[]}"#,
            );
            assert!(
                report.contains("Attached folder C:\\a: permissions restored"),
                "{report}"
            );
            assert!(
                report.contains("Attached folder C:\\b: the sandbox's permission entries removed")
                    && report.contains("could not be restored"),
                "{report}"
            );
        }

        #[test]
        fn status_lists_attached_folders_with_their_state() {
            let infos = vec![
                AttachmentInfo {
                    id: "a".into(),
                    path: PathBuf::from(r"C:\a"),
                    health: AttachmentHealth::Attached,
                    detail: "verified".into(),
                    deny_paths: vec![],
                },
                AttachmentInfo {
                    id: "b".into(),
                    path: PathBuf::from(r"C:\b"),
                    health: AttachmentHealth::Drift,
                    detail: "lost access".into(),
                    deny_paths: vec![],
                },
                AttachmentInfo {
                    id: "c".into(),
                    path: PathBuf::from(r"C:\c"),
                    health: AttachmentHealth::JournalPending,
                    detail: "unfinished".into(),
                    deny_paths: vec![],
                },
            ];
            let text = render_attachments(&infos);
            assert!(text.contains(r"C:\a - attached") && !text.contains("verified"));
            assert!(text.contains(r"C:\b - drift (lost access)"));
            assert!(text.contains(r"C:\c - journal pending (unfinished)"));
        }

        fn touch(path: &Path) {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"x").unwrap();
        }

        /// A fake machine: sysroot, two MSVC versions, two SDK versions.
        pub fn fake_machine(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
            let sysroot = root.join("sysroot");
            for file in ["bin/rustc.exe", "bin/cargo.exe", "lib/rustlib/x"] {
                touch(&sysroot.join(file));
            }
            let vs = root.join("vs");
            for version in ["14.9.1", "14.51.36231", "garbage"] {
                touch(
                    &vs.join("VC/Tools/MSVC")
                        .join(version)
                        .join("bin/Hostx64/x64/link.exe"),
                );
                touch(
                    &vs.join("VC/Tools/MSVC")
                        .join(version)
                        .join("lib/x64/libcmt.lib"),
                );
            }
            // A newer toolset without a linker must be skipped.
            touch(&vs.join("VC/Tools/MSVC/14.99.0/lib/x64/libcmt.lib"));
            let kits = root.join("kits");
            for version in ["10.0.19041.0", "10.0.26100.0"] {
                touch(&kits.join("Lib").join(version).join("um/x64/kernel32.lib"));
                touch(&kits.join("Lib").join(version).join("ucrt/x64/ucrt.lib"));
            }
            (sysroot, vs, kits)
        }

        fn inputs(root: &Path, workspace: Option<PathBuf>) -> PlanInputs {
            let exe = root.join("bin");
            touch(&exe.join(RUNNER));
            touch(&exe.join(PROVISIONER));
            let profile = root.join("profile");
            std::fs::create_dir_all(&profile).unwrap();
            PlanInputs {
                full_toolchain: false,
                runtime: None,
                local_app_data: root.join("local"),
                user_profile: profile,
                workspace,
                host_sid: "S-1-5-21-1-2-3-1001".into(),
                executable_dir: exe,
                config_path: root.join("appdata/werkworker/native-sandbox.json"),
                network: None,
            }
        }

        fn ca_file(dir: &Path) -> PathBuf {
            use base64::Engine as _;
            let der: Vec<u8> = std::iter::once(0x30)
                .chain((0..120).map(|i| i as u8))
                .collect();
            let path = dir.join("ca-bundle.crt");
            std::fs::write(
                &path,
                format!(
                    "# test bundle\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                    base64::engine::general_purpose::STANDARD.encode(der)
                ),
            )
            .unwrap();
            path
        }

        #[test]
        fn network_option_adds_ports_and_ca_to_the_request_and_preview() {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path().to_path_buf();
            let (sysroot, vs, kits) = fake_machine(&home);
            let tool = detect_toolchain(&sysroot, &vs, &kits).unwrap();
            let workspace = None;
            let mut base = inputs(&home, workspace);
            // Without the option the request carries nothing new and the preview does not mention it.
            let plain = build_plan(&base, tool.clone(), |_, _| TreeStats::default()).unwrap();
            assert!(
                plain.request.network_proxy_ports.is_none()
                    && plain.request.network_ca_bundle.is_none()
            );
            let json = serde_json::to_string(&plain.request).unwrap();
            assert!(!json.contains("network"), "{json}");
            assert!(!preview(&plain).contains("Network option"));
            // With it: validated ports, the CA path, its hash and certificate count.
            let ca = ca_file(&home);
            base.network = Some(NetworkChoice {
                git: Extra::Skip,
                python: Extra::Skip,
                ports: DEFAULT_PROXY_PORTS,
                ca_bundle: Some(ca.clone()),
            });
            let plan = build_plan(&base, tool.clone(), |_, _| TreeStats::default()).unwrap();
            assert_eq!(plan.request.network_proxy_ports, Some(DEFAULT_PROXY_PORTS));
            assert_eq!(
                plan.request.network_ca_bundle.as_deref(),
                Some(ca.as_path())
            );
            let json = serde_json::to_value(&plan.request).unwrap();
            assert_eq!(json["network_proxy_ports"]["start"], 47820);
            assert_eq!(json["network_proxy_ports"]["end"], 47829);
            let (sha, certs) = plan.network_ca.clone().unwrap();
            assert_eq!(certs, 1);
            let text = preview(&plan);
            assert!(
                text.contains("Network option   loopback ports 47820-47829"),
                "{text}"
            );
            assert!(
                text.contains(&sha) && text.contains("1 certificates"),
                "{text}"
            );
            // Bad ports and bad bundles stop the plan before anything is created.
            for (ports, ca_path) in [
                (ProxyPorts { start: 80, end: 90 }, Some(ca.clone())),
                (
                    ProxyPorts {
                        start: 60000,
                        end: 60020,
                    },
                    Some(ca.clone()),
                ),
                (DEFAULT_PROXY_PORTS, Some(home.join("missing.crt"))),
            ] {
                base.network = Some(NetworkChoice {
                    git: Extra::Skip,
                    python: Extra::Skip,
                    ports,
                    ca_bundle: ca_path,
                });
                assert!(build_plan(&base, tool.clone(), |_, _| TreeStats::default()).is_err());
            }
            let not_pem = home.join("not-pem.crt");
            std::fs::write(&not_pem, "hello").unwrap();
            base.network = Some(NetworkChoice {
                git: Extra::Skip,
                python: Extra::Skip,
                ports: DEFAULT_PROXY_PORTS,
                ca_bundle: Some(not_pem),
            });
            assert!(build_plan(&base, tool, |_, _| TreeStats::default()).is_err());
        }

        #[test]
        fn git_and_python_are_found_narrowed_and_added_to_path_with_strict_roots() {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let pf = root.join("pf");
            let local = root.join("local");
            // Without anything installed: nothing found; Required refuses, Skip and Auto do not.
            let choice = |git, python| NetworkChoice {
                ports: DEFAULT_PROXY_PORTS,
                ca_bundle: None,
                git,
                python,
            };
            let stats = |_: &Path, _: &[String]| TreeStats::default();
            let find = |git, python| {
                extra_tools(
                    &choice(git, python),
                    &local,
                    std::slice::from_ref(&pf),
                    &stats,
                )
            };
            assert!(find(Extra::Auto, Extra::Auto).unwrap().is_empty());
            assert!(find(Extra::Required, Extra::Skip).is_err());
            assert!(find(Extra::Skip, Extra::Required).is_err());
            // Fake Git (newer layout) and two Pythons; the newest one is chosen.
            touch(&pf.join(r"Git\cmd\git.exe"));
            std::fs::create_dir_all(pf.join(r"Git\ucrt64\bin")).unwrap();
            for minor in ["310", "312"] {
                let py = local
                    .join(r"Programs\Python")
                    .join(format!("Python{minor}"));
                touch(&py.join("python.exe"));
                std::fs::create_dir_all(py.join(r"Lib\site-packages\pip")).unwrap();
                std::fs::create_dir_all(py.join(r"Lib\site-packages\torch")).unwrap();
                touch(&py.join(r"Lib\site-packages\numpy.pth"));
            }
            let tools = find(Extra::Auto, Extra::Auto).unwrap();
            assert_eq!(tools.len(), 2);
            let git = &tools[0];
            assert!(git.source.ends_with("Git"));
            assert!(git.excludes.contains(&"ucrt64/include".to_owned()));
            assert!(git.excludes.contains(&"usr/share".to_owned()));
            assert_eq!(git.path, [r"\cmd", r"\ucrt64\bin", r"\usr\bin"]);
            let py = &tools[1];
            assert!(py.source.ends_with("Python312"));
            // User packages stay out; pip stays in.
            assert!(py.excludes.contains(&"Lib/site-packages/torch".to_owned()));
            assert!(
                py.excludes
                    .contains(&"Lib/site-packages/numpy.pth".to_owned())
            );
            assert!(!py.excludes.iter().any(|e| e.contains("pip")));
            assert!(py.excludes.contains(&"Scripts".to_owned()));
            // The request with these excludes parses as the provisioner's own type.
            let request = ProvisionRequest {
                provisioning_root: PathBuf::new(),
                workspace: PathBuf::new(),
                runner_source: PathBuf::new(),
                host_sid: String::new(),
                toolchain_sources: vec![py.source.clone()],
                installed_toolchain_indices: vec![],
                toolchain_environment: BTreeMap::new(),
                toolchain_excludes: BTreeMap::from([(0, py.excludes.clone())]),
                network_proxy_ports: None,
                network_ca_bundle: None,
            };
            let json = serde_json::to_string(&request).unwrap();
            assert!(serde_json::from_str::<ProvisionRequest>(&json).is_ok());
            // Skipping wins over detection.
            assert!(find(Extra::Skip, Extra::Skip).unwrap().is_empty());
            // A plain tree has no links.
            assert!(first_reparse_point(&git.source, &git.excludes).is_none());
        }

        /// Tests that bind loopback ports run one at a time.
        static PORTS: std::sync::Mutex<()> = std::sync::Mutex::new(());

        /// Two adjacent ports outside the ephemeral pool, free on IPv4 and (when present) IPv6
        /// (`127.0.0.1:0` hands out an ephemeral port whose neighbour any other process may
        /// take at any moment).
        fn free_pair() -> ProxyPorts {
            use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
            for _ in 0..2000 {
                let start = 30_000 + (NEXT.fetch_add(2, Ordering::SeqCst) % 9_000) as u16;
                let free = (start..=start + 1).all(|port| {
                    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok()
                        && (!v6 || TcpListener::bind((Ipv6Addr::LOCALHOST, port)).is_ok())
                });
                if free {
                    return ProxyPorts {
                        start,
                        end: start + 1,
                    };
                }
            }
            panic!("no free test port pair");
        }

        #[test]
        fn busy_range_ports_are_reported_for_the_warning() {
            let _serial = PORTS.lock().unwrap_or_else(|e| e.into_inner());
            let ports = free_pair();
            let held =
                std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, ports.start)).unwrap();
            assert_eq!(busy_ports(&ports), vec![ports.start]);
            drop(held);
            assert!(busy_ports(&ports).is_empty());
        }

        #[test]
        fn proxy_ports_parse_strictly_and_ca_bundles_are_found_only_in_program_files() {
            assert_eq!(parse_ports("47820-47829").unwrap(), DEFAULT_PROXY_PORTS);
            assert_eq!(
                parse_ports("41000").unwrap(),
                ProxyPorts {
                    start: 41000,
                    end: 41000
                }
            );
            for bad in [
                "",
                "abc",
                "60080-",
                "-60089",
                "60089-60080",
                "80-90",
                "60000-60016",
                "1-2-3",
                "70000",
                "49152-49160",
                "48000-49152",
            ] {
                assert!(parse_ports(bad).is_err(), "{bad}");
            }
            let found = ca_candidates(&[PathBuf::from(r"C:\Program Files")]);
            assert!(found.iter().all(|p| p.starts_with(r"C:\Program Files\Git")));
            assert!(found[0].ends_with(r"mingw64\etc\ssl\certs\ca-bundle.crt"));
            let args = SetupArgs {
                full_toolchain: false,
                workspace: None,
                yes: false,
                dry_run: false,
                json: false,
                existing_folder: None,
                with_git: false,
                with_python: false,
                no_git: false,
                no_python: false,
                network: true,
                network_ports: Some("41000-41003".into()),
                ca_bundle: None,
                toolchain: None,
                developer_dir: None,
                toolchain_dirs: Vec::new(),
            };
            let choice = NetworkChoice::from_args(&args).unwrap().unwrap();
            assert_eq!(
                choice.ports,
                ProxyPorts {
                    start: 41000,
                    end: 41003
                }
            );
            assert!(
                NetworkChoice::from_args(&SetupArgs {
                    network: false,
                    ..args
                })
                .unwrap()
                .is_none()
            );
        }

        #[test]
        fn detection_picks_newest_complete_versions_with_narrow_subsets() {
            let dir = tempfile::tempdir().unwrap();
            let (sysroot, vs, kits) = fake_machine(dir.path());
            let toolchain = detect_toolchain(&sysroot, &vs, &kits).unwrap();
            assert_eq!(toolchain.msvc_version, "14.51.36231");
            assert_eq!(toolchain.sdk_version, "10.0.26100.0");
            assert!(toolchain.msvc_bin.ends_with(r"14.51.36231\bin\Hostx64\x64"));
            assert!(toolchain.msvc_lib.ends_with(r"14.51.36231\lib\x64"));
            assert!(toolchain.sdk_um.ends_with(r"10.0.26100.0\um\x64"));
            assert!(toolchain.sdk_ucrt.ends_with(r"10.0.26100.0\ucrt\x64"));
            assert_eq!(toolchain.sources().len(), 5);
        }

        #[test]
        fn detection_reports_what_is_missing() {
            let dir = tempfile::tempdir().unwrap();
            let (sysroot, vs, kits) = fake_machine(dir.path());
            let nothing = dir.path().join("nothing");
            for (a, b, c, text) in [
                (&nothing, &vs, &kits, "not a complete toolchain"),
                (&sysroot, &nothing, &kits, "MSVC"),
                (&sysroot, &vs, &nothing, "Windows SDK"),
            ] {
                let error = detect_toolchain(a, b, c).unwrap_err();
                assert_eq!(error.code, "sandbox_toolchain_missing");
                assert!(error.message.contains(text), "{}", error.message);
            }
        }

        #[test]
        fn request_uses_new_paths_the_doc_environment_and_the_linker_key() {
            let dir = tempfile::tempdir().unwrap();
            let (sysroot, vs, kits) = fake_machine(dir.path());
            let toolchain = detect_toolchain(&sysroot, &vs, &kits).unwrap();
            let input = inputs(dir.path(), None);
            // runtime-1 exists, so runtime-2 is chosen.
            std::fs::create_dir_all(input.local_app_data.join("werkWorker/sandbox/runtime-1"))
                .unwrap();
            let plan = build_plan(&input, toolchain, tree_stats_excluding).unwrap();
            let request = &plan.request;
            assert!(
                request
                    .provisioning_root
                    .ends_with(r"werkWorker\sandbox\runtime-2")
            );
            assert!(request.workspace.ends_with("werkworker-workspace"));
            assert_eq!(request.host_sid, "S-1-5-21-1-2-3-1001");
            assert_eq!(request.toolchain_sources.len(), 5);
            assert_eq!(
                request.toolchain_environment[LINKER_ENVIRONMENT_KEY],
                r"{toolchain1}\link.exe"
            );
            assert_eq!(request.toolchain_environment["CARGO_HOME"], r"{temp}\cargo");
            assert_eq!(
                request.toolchain_environment["LIB"],
                "{toolchain2};{toolchain3};{toolchain4}"
            );
            assert!(plan.copy.files >= 5);
            // The request parses as the provisioner's own type.
            let json = serde_json::to_string(request).unwrap();
            assert!(serde_json::from_str::<ProvisionRequest>(&json).is_ok());
            assert!(plan.limits.processes == 64);
        }

        #[test]
        fn existing_workspace_is_refused_and_nothing_is_created() {
            let dir = tempfile::tempdir().unwrap();
            let (sysroot, vs, kits) = fake_machine(dir.path());
            let toolchain = detect_toolchain(&sysroot, &vs, &kits).unwrap();
            let existing = dir.path().join("profile/existing");
            std::fs::create_dir_all(&existing).unwrap();
            let input = inputs(dir.path(), Some(existing));
            let error = build_plan(&input, toolchain.clone(), tree_stats_excluding)
                .err()
                .unwrap();
            assert!(
                error.message.contains("already exists"),
                "{}",
                error.message
            );
            assert_eq!(error.code, "sandbox_workspace_exists");
            assert!(
                !input.local_app_data.exists(),
                "planning must not create directories"
            );
            let nested = inputs(dir.path(), Some(PathBuf::from("relative")));
            assert!(build_plan(&nested, toolchain, tree_stats_excluding).is_err());
        }

        #[test]
        fn the_plan_excludes_what_building_never_reads_and_full_toolchain_copies_everything() {
            let dir = tempfile::tempdir().unwrap();
            let (sysroot, vs, kits) = fake_machine(dir.path());
            for target in [
                "x86_64-pc-windows-msvc/lib",
                "aarch64-apple-darwin/lib",
                "x86_64-unknown-linux-gnu/lib",
                "src/rust",
            ] {
                touch(&sysroot.join("lib/rustlib").join(target).join("f"));
            }
            let toolchain = detect_toolchain(&sysroot, &vs, &kits).unwrap();
            let plan = build_plan(
                &inputs(dir.path(), None),
                toolchain.clone(),
                tree_stats_excluding,
            )
            .unwrap();
            let excludes = &plan.request.toolchain_excludes[&0];
            for wanted in [
                "share",
                "libexec",
                "lib/rustlib/src",
                "lib/rustlib/aarch64-apple-darwin",
                "lib/rustlib/x86_64-unknown-linux-gnu",
                "*.pdb",
            ] {
                assert!(
                    excludes.iter().any(|e| e == wanted),
                    "{wanted} in {excludes:?}"
                );
            }
            assert!(
                !excludes
                    .iter()
                    .any(|e| e.contains("x86_64-pc-windows-msvc"))
            );
            assert!(
                !plan.request.toolchain_excludes.contains_key(&1),
                "only the sysroot is filtered"
            );
            // The size drops by exactly the excluded files; nothing the build needs is dropped.
            let full = {
                let mut input = inputs(dir.path(), None);
                input.full_toolchain = true;
                build_plan(&input, toolchain, tree_stats_excluding).unwrap()
            };
            assert!(full.request.toolchain_excludes.is_empty());
            assert!(plan.copy.files < full.copy.files && plan.copy.bytes <= full.copy.bytes);
            // The filtered request still serializes (and the field is skipped when empty).
            assert!(
                serde_json::to_string(&plan.request)
                    .unwrap()
                    .contains("toolchain_excludes")
            );
            assert!(
                !serde_json::to_string(&full.request)
                    .unwrap()
                    .contains("toolchain_excludes")
            );
        }

        #[test]
        fn leftover_runtime_folders_are_found_and_block_a_second_setup() {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().join("werkWorker").join("sandbox");
            for name in ["runtime-1", "runtime-2", "other"] {
                std::fs::create_dir_all(base.join(name)).unwrap();
            }
            std::fs::write(base.join("runtime-3"), b"a file is not a runtime").unwrap();
            let all = orphan_runtimes(dir.path(), None);
            assert_eq!(all, vec![base.join("runtime-1"), base.join("runtime-2")]);
            let kept = orphan_runtimes(dir.path(), Some(&base.join("runtime-1")));
            assert_eq!(kept, vec![base.join("runtime-2")]);
            assert!(orphan_runtimes(&dir.path().join("nothing"), None).is_empty());
            // Status lists them with the removal command.
            let status = Status {
                kept_workspace: None,
                attachments: Vec::new(),
                orphans: vec![Orphan {
                    path: base.join("runtime-2"),
                    stats: TreeStats {
                        bytes: 1 << 30,
                        files: 3,
                        newest: None,
                    },
                    has_manifest: true,
                }],
                configured: false,
                manifest: None,
                manifest_present: false,
                verified: None,
                username: None,
                root: None,
                root_stats: TreeStats::default(),
                workspace: None,
                workspace_stats: TreeStats::default(),
                receipt_present: false,
                run_active: None,
                config_path: None,
                config_error: None,
            };
            let text = render_status(&status);
            assert!(
                text.contains("Leftover runtime folder")
                    && text.contains("sandbox remove --runtime"),
                "{text}"
            );
        }

        #[test]
        fn tree_stats_excluding_matches_what_the_copy_skips() {
            let dir = tempfile::tempdir().unwrap();
            touch(&dir.path().join("bin/rustc.exe"));
            touch(&dir.path().join("bin/rustc.pdb"));
            touch(&dir.path().join("share/doc/x"));
            touch(&dir.path().join("lib/rustlib/other/lib/y"));
            let all = tree_stats(dir.path());
            let kept = tree_stats_excluding(
                dir.path(),
                &["share".into(), "lib/rustlib/other".into(), "*.pdb".into()],
            );
            assert_eq!((all.files, kept.files), (4, 1));
        }

        #[test]
        fn missing_helpers_next_to_the_executable_are_reported() {
            let dir = tempfile::tempdir().unwrap();
            let (sysroot, vs, kits) = fake_machine(dir.path());
            let toolchain = detect_toolchain(&sysroot, &vs, &kits).unwrap();
            let input = inputs(dir.path(), None);
            std::fs::remove_file(input.executable_dir.join(RUNNER)).unwrap();
            let error = build_plan(&input, toolchain, tree_stats_excluding)
                .err()
                .unwrap();
            assert!(error.message.contains(RUNNER));
        }

        #[test]
        fn preview_lists_objects_paths_size_and_removal_hint() {
            let dir = tempfile::tempdir().unwrap();
            let (sysroot, vs, kits) = fake_machine(dir.path());
            let toolchain = detect_toolchain(&sysroot, &vs, &kits).unwrap();
            let plan =
                build_plan(&inputs(dir.path(), None), toolchain, tree_stats_excluding).unwrap();
            let text = preview(&plan);
            for needle in [
                "Local account",
                "Local group",
                "User profile",
                "7 persistent Windows Filtering Platform blocks",
                "Runtime folder",
                "runtime-1",
                "Workspace",
                "werkworker-workspace",
                "Copy size",
                "14.51.36231",
                "10.0.26100.0",
                "Settings file",
                "native-sandbox.json",
                "64 processes",
                "ww sandbox remove",
                "one administrator prompt",
            ] {
                assert!(text.contains(needle), "missing {needle:?} in\n{text}");
            }
        }

        #[test]
        fn remove_preview_and_arguments_follow_remove_workspace() {
            let mut plan = RemovePlan {
                root: PathBuf::from(r"C:\sb\runtime-1"),
                username: Some("wwbox_0123456789ab".into()),
                workspace: Some(PathBuf::from(r"C:\ws")),
                remove_workspace: true,
                root_stats: TreeStats {
                    bytes: 2_000_000_000,
                    files: 10,
                    newest: None,
                },
                workspace_stats: TreeStats {
                    bytes: 5,
                    files: 1,
                    newest: None,
                },
                config_path: PathBuf::from(r"C:\cfg.json"),
                ..Default::default()
            };
            let text = remove_preview(&plan);
            assert!(text.contains("wwbox_0123456789ab") && text.contains("DELETED"));
            assert_eq!(
                remove_arguments(&plan),
                [r"--deprovision", r"C:\sb\runtime-1", "--remove-workspace"]
            );
            plan.remove_workspace = false;
            assert!(remove_preview(&plan).contains("the 7 filters and the sublayer"));
            plan.networked = true;
            let networked = remove_preview(&plan);
            assert!(
                networked.contains("7 deny filters, the 6 permit filters")
                    && networked.contains("loopback exemption"),
                "{networked}"
            );
            plan.networked = false;
            assert!(remove_preview(&plan).contains("is KEPT"));
            assert_eq!(
                remove_arguments(&plan),
                [r"--deprovision", r"C:\sb\runtime-1"]
            );
        }

        #[test]
        fn deprovision_report_is_rendered_readably() {
            let json = r#"{"username":"wwbox_0123456789ab","user_sid":"S-1-5-21-9","network_filters_removed":7,"network_sublayer_removed":true,"profile_removed":true,"account_removed":true,"writer_group_removed":true,"provisioning_root_removed":true,"workspace":"C:\\ws","workspace_removed":false,"warnings":["odd"]}
Workspace retained: the workspace (pass --remove-workspace to delete it)."#;
            let text = render_deprovision_report(json);
            assert!(text.contains("Network filters removed: 7"), "{text}");
            assert!(!text.contains("Proxy permit"), "{text}");
            let with_network = render_deprovision_report(
                r#"{"username":"wwbox_0123456789ab","user_sid":"S-1-5-21-9","network_filters_removed":7,"network_permit_filters_removed":6,"loopback_exemption_removed":true,"network_sublayer_removed":true,"profile_removed":true,"account_removed":true,"writer_group_removed":true,"provisioning_root_removed":true,"workspace":"C:\\ws","workspace_removed":false,"warnings":[]}"#,
            );
            assert!(
                with_network
                    .contains("Proxy permit filters removed: 6; loopback exemption: removed"),
                "{with_network}"
            );
            assert!(
                text.contains("Workspace C:\\ws: kept") && text.contains("Warning: odd"),
                "{text}"
            );
            assert!(!text.contains("Workspace permissions"));
            let restored = json.replace(
                "\"workspace_removed\":false",
                "\"workspace_removed\":false,\"workspace_permissions_restored\":true",
            );
            assert!(
                render_deprovision_report(&restored)
                    .contains("Workspace permissions: restored to a normal user folder")
            );
            assert_eq!(render_deprovision_report("not json"), "not json");
        }

        #[test]
        fn status_names_a_kept_workspace_as_the_next_step() {
            let status = Status {
                kept_workspace: Some(PathBuf::from(r"C:\Users\me\werkworker-workspace")),
                attachments: Vec::new(),
                orphans: vec![],
                configured: false,
                manifest: None,
                manifest_present: false,
                verified: None,
                username: None,
                root: None,
                root_stats: TreeStats::default(),
                workspace: None,
                workspace_stats: TreeStats::default(),
                receipt_present: false,
                run_active: None,
                config_path: None,
                config_error: None,
            };
            let text = render_status(&status);
            assert!(
                text.contains("werkworker-workspace") && text.contains("--workspace <new folder>"),
                "{text}"
            );
            assert!(!text.contains("run `ww sandbox setup` (needs"), "{text}");
            let summary = status_summary(&status);
            assert!(
                summary.starts_with("Process sandbox provisioned: no")
                    && summary.contains("Next step:"),
                "{summary}"
            );
        }

        #[test]
        fn kept_workspace_note_only_when_it_is_kept_and_exists() {
            let dir = tempfile::tempdir().unwrap();
            let mut plan = RemovePlan {
                workspace: Some(dir.path().to_path_buf()),
                ..Default::default()
            };
            let note = kept_workspace_note(&plan).unwrap();
            assert!(
                note.contains("was kept") && note.contains("--workspace"),
                "{note}"
            );
            plan.remove_workspace = true;
            assert!(kept_workspace_note(&plan).is_none());
            plan.remove_workspace = false;
            plan.workspace = Some(dir.path().join("gone"));
            assert!(kept_workspace_note(&plan).is_none());
        }

        #[test]
        fn the_json_stream_is_split_into_progress_and_document() {
            let mut hider = JsonHider::default();
            let (mut progress, mut document) = (String::new(), String::new());
            for chunk in [
                "Verifying...
{
",
                "  \"a\": 1
}
",
                "Done.
{\"b\":2}
",
            ] {
                let (p, d) = hider.split(chunk);
                progress.push_str(&p);
                document.push_str(&d);
            }
            assert_eq!(
                progress,
                "Verifying...
Done.
"
            );
            assert_eq!(
                document,
                "{
  \"a\": 1
}
{\"b\":2}
"
            );
        }

        #[test]
        fn streamed_report_json_is_hidden_and_found_after_progress_lines() {
            let mut hider = JsonHider::default();
            let mut shown = String::new();
            for chunk in [
                "Verifying provisioning...\n",
                "Removing profile...\n{\n",
                "  \"username\": \"wwbox\",\n  \"nested\": {\n    \"a\": 1\n  }\n}\n",
                "Workspace retained: the workspace (pass --remove-workspace to delete it).\n",
            ] {
                shown.push_str(&hider.filter(chunk));
            }
            assert_eq!(
                shown,
                "Verifying provisioning...\nRemoving profile...\nWorkspace retained: the workspace (pass --remove-workspace to delete it).\n"
            );
            let output = "Verifying...\nRemoving profile...\n{\n  \"username\": \"wwbox\",\n  \"account_removed\": true,\n  \"workspace_removed\": false\n}\nWorkspace retained: the workspace\n";
            let report = report_json(output).unwrap();
            assert_eq!(report["username"], "wwbox");
            // With progress lines in front the readable report is still produced, once.
            let text = render_deprovision_report(output);
            assert!(text.starts_with("Removal report"), "{text}");
            assert!(!text.contains("Verifying"), "{text}");
            assert!(report_json("no json here\n").is_none());
        }

        #[test]
        fn confirmation_needs_yes_or_a_terminal_before_anything_is_shown() {
            assert!(confirmation_path(true, false).is_ok());
            assert!(confirmation_path(false, true).is_ok());
            let error = confirmation_path(false, false).unwrap_err();
            assert_eq!(error.code, "invalid_arguments");
            assert!(error.message.contains("--yes"), "{}", error.message);
        }

        #[test]
        fn request_summary_counts_excludes_per_tree() {
            let mut excludes = BTreeMap::new();
            excludes.insert(1usize, vec!["Doc".to_owned(), "include".to_owned()]);
            let request = ProvisionRequest {
                provisioning_root: PathBuf::from(r"C:\sb\runtime-1"),
                workspace: PathBuf::from(r"C:\ws"),
                runner_source: PathBuf::from(r"C:\ww\ww-windows-runner.exe"),
                host_sid: "S-1-5-21-1".into(),
                toolchain_sources: vec![PathBuf::from(r"C:\rust"), PathBuf::from(r"C:\Python310")],
                installed_toolchain_indices: vec![],
                toolchain_environment: BTreeMap::new(),
                toolchain_excludes: excludes,
                network_proxy_ports: None,
                network_ca_bundle: None,
            };
            let text = request_summary(&request);
            assert!(text.contains("2 toolchain trees"), "{text}");
            assert!(
                text.contains("Python310") && text.contains("2 excluded paths"),
                "{text}"
            );
            assert!(text.contains("0 excluded paths"), "{text}");
            assert!(text.lines().count() < 6, "{text}");
        }

        #[test]
        fn empty_fetch_folder_goes_with_the_sandbox_parent_on_remove() {
            let base = tempfile::tempdir().unwrap();
            let parent = base.path().join("werkWorker");
            let sandbox = parent.join("sandbox");
            std::fs::create_dir_all(&sandbox).unwrap();
            std::fs::create_dir_all(parent.join("fetch")).unwrap();
            cleanup_empty_parents(&sandbox);
            assert!(
                !parent.exists(),
                "empty sandbox, fetch and parent are all tidied"
            );
            // Anything else in the parent (for example the store folder) stays untouched.
            std::fs::create_dir_all(&sandbox).unwrap();
            std::fs::create_dir_all(parent.join("fetch/ww-fetch-1")).unwrap();
            cleanup_empty_parents(&sandbox);
            assert!(parent.join("fetch/ww-fetch-1").exists() && parent.exists());
            assert!(!sandbox.exists());
        }

        #[test]
        fn status_without_configuration_says_how_to_start() {
            let status = Status {
                kept_workspace: None,
                attachments: Vec::new(),
                orphans: vec![],
                configured: false,
                manifest: None,
                manifest_present: false,
                verified: None,
                username: None,
                root: None,
                root_stats: TreeStats::default(),
                workspace: None,
                workspace_stats: TreeStats::default(),
                receipt_present: false,
                run_active: None,
                config_path: None,
                config_error: None,
            };
            let text = render_status(&status);
            assert!(text.contains("Provisioned: no") && text.contains("ww sandbox setup"));
        }

        #[test]
        fn status_explains_a_user_mismatch_and_a_crash_receipt() {
            let status = Status {
                kept_workspace: None,
                attachments: Vec::new(),
                orphans: vec![],
                configured: true,
                manifest: Some(PathBuf::from(r"C:\r\provisioning.json")),
                manifest_present: true,
                verified: Some(Err(
                    "Provisioning belongs to a different Windows user".into()
                )),
                username: Some("wwbox_0123456789ab".into()),
                root: Some(PathBuf::from(r"C:\r")),
                root_stats: TreeStats::default(),
                workspace: Some(PathBuf::from(r"C:\w")),
                workspace_stats: TreeStats::default(),
                receipt_present: true,
                run_active: Some(false),
                config_path: None,
                config_error: None,
            };
            let text = render_status(&status);
            assert!(
                text.contains("NOT usable") && text.contains("sign-in session"),
                "{text}"
            );
            assert!(
                text.contains("PRESENT") && text.contains("ww sandbox remove"),
                "{text}"
            );
        }

        fn receipt_status(run_active: Option<bool>) -> Status {
            Status {
                kept_workspace: None,
                attachments: Vec::new(),
                orphans: vec![],
                configured: true,
                manifest: Some(PathBuf::from(r"C:\r\provisioning.json")),
                manifest_present: true,
                verified: Some(Ok(())),
                username: Some("wwbox_0123456789ab".into()),
                root: Some(PathBuf::from(r"C:\r")),
                root_stats: TreeStats::default(),
                workspace: Some(PathBuf::from(r"C:\w")),
                workspace_stats: TreeStats::default(),
                receipt_present: true,
                run_active,
                config_path: None,
                config_error: None,
            }
        }

        #[test]
        fn status_tells_an_active_run_from_a_crashed_one() {
            // Active: the receipt is expected, no recovery advice at all.
            let text = render_status(&receipt_status(Some(true)));
            assert!(
                text.contains("Unfinished-run receipt: present (a sandbox run is active right now; it is removed when the run ends)"),
                "{text}"
            );
            assert!(
                !text.contains("PRESENT") && !text.contains("Next step"),
                "{text}"
            );
            assert!(
                !text.contains("sandbox remove") && !text.contains("sandbox setup"),
                "{text}"
            );
            // Not active: a crash, today's wording and advice.
            let text = render_status(&receipt_status(Some(false)));
            assert!(
                text.contains("Unfinished-run receipt: PRESENT (blocks new runs)"),
                "{text}"
            );
            assert!(
                text.contains("Next step: a previous run did not finish cleanly. Run `ww sandbox remove`, then `ww sandbox setup`."),
                "{text}"
            );
            // Unknown: wait first, then the same advice.
            let text = render_status(&receipt_status(None));
            assert!(text.contains("Unfinished-run receipt: PRESENT"), "{text}");
            assert!(text.contains("a sandbox run may still be active"), "{text}");
            assert!(
                text.contains("wait for it to finish, then run `ww sandbox status` again"),
                "{text}"
            );
            assert!(
                text.contains("`ww sandbox remove`, then `ww sandbox setup`"),
                "{text}"
            );
            // No receipt: the line says none whatever the probe found.
            let mut none = receipt_status(Some(true));
            none.receipt_present = false;
            assert!(render_status(&none).contains("Unfinished-run receipt: none"));
        }

        #[test]
        fn status_json_carries_run_active_as_true_false_or_null() {
            for (active, expected) in [
                (Some(true), serde_json::json!(true)),
                (Some(false), serde_json::json!(false)),
                (None, Value::Null),
            ] {
                let value = status_json(&receipt_status(active));
                assert_eq!(value["run_active"], expected);
                assert_eq!(value["crash_receipt_present"], true);
            }
            // The key is always there.
            assert!(
                status_json(&receipt_status(None))
                    .as_object()
                    .unwrap()
                    .contains_key("run_active")
            );
        }

        #[test]
        fn the_status_summary_does_not_call_an_active_run_a_crash() {
            let active = status_summary(&receipt_status(Some(true)));
            assert!(!active.contains("Next step"), "{active}");
            let crashed = status_summary(&receipt_status(Some(false)));
            assert!(crashed.contains("Next step"), "{crashed}");
        }

        #[test]
        fn previews_say_the_real_command_would_be_refused_while_a_run_is_active() {
            let mut plan = folder_plan(true);
            let mut detach = folder_plan(false);
            detach.state = Some("attached".into());
            let mut journal_less = folder_plan(false);
            journal_less.journal_less = Some("missing".into());
            for plan in [&mut plan, &mut detach, &mut journal_less] {
                assert!(!folder_preview(plan).contains("sandbox_busy"));
                plan.run_active = Some(false);
                assert!(!folder_preview(plan).contains("sandbox_busy"));
                plan.run_active = None;
                assert!(!folder_preview(plan).contains("sandbox_busy"));
                plan.run_active = Some(true);
                let text = attach_dry_run_text(plan);
                assert!(
                    text.contains("The sandbox is in use right now")
                        && text
                            .contains("would be refused (`sandbox_busy`) until that has finished"),
                    "{text}"
                );
                // The dry run itself still ends with its normal lines.
                assert!(text.contains("Dry run: nothing was changed"), "{text}");
            }
            let mut remove = RemovePlan {
                root: PathBuf::from(r"C:\r"),
                config_path: PathBuf::from(r"C:\cfg.json"),
                ..Default::default()
            };
            assert!(!remove_preview(&remove).contains("sandbox_busy"));
            remove.run_active = Some(true);
            let text = remove_dry_run_text(&remove, Path::new(r"C:\bin\ww-windows-provision.exe"));
            assert!(
                text.contains("The real removal would be refused (`sandbox_busy`)")
                    && text.contains("Dry run: nothing was changed"),
                "{text}"
            );
        }

        #[test]
        fn dry_run_json_describes_the_plan_and_the_run_state() {
            let mut attach = folder_plan(true);
            attach.run_active = Some(true);
            let value = folder_plan_json(&attach);
            assert_eq!(value["action"], "attach");
            assert_eq!(value["dry_run"], true);
            assert_eq!(value["run_active"], true);
            assert_eq!(value["would_be_refused"], true);
            assert_eq!(value["files"], 340);
            assert_eq!(value["deny"][0]["path"], ".git");
            assert_eq!(value["journal_missing"], false);
            assert_eq!(value["elevated_arguments"][0], "--attach");
            // Detach routes without a readable journal.
            for (reason, missing, unreadable) in [
                ("missing", true, false),
                ("unrecorded", true, false),
                ("unreadable", false, true),
            ] {
                let mut detach = folder_plan(false);
                detach.run_active = None;
                detach.journal_less = Some(reason.into());
                detach.journal_file = Some(PathBuf::from(r"C:\r\attachment-1.json"));
                let value = folder_plan_json(&detach);
                assert_eq!(value["action"], "detach");
                assert_eq!(value["journal_less"], reason);
                assert_eq!(value["journal_missing"], missing);
                assert_eq!(value["journal_unreadable"], unreadable);
                assert_eq!(value["original_permissions_restorable"], false);
                assert_eq!(value["run_active"], Value::Null);
                assert_eq!(value["would_be_refused"], false);
                assert_eq!(value["elevated_arguments"][0], "--detach");
            }
            let normal = folder_plan_json(&folder_plan(false));
            assert_eq!(normal["original_permissions_restorable"], true);
            assert_eq!(normal["journal_less"], Value::Null);
            let remove = RemovePlan {
                root: PathBuf::from(r"C:\r"),
                username: Some("wwbox_0123456789ab".into()),
                attachments: vec![PathBuf::from(r"C:\p")],
                config_path: PathBuf::from(r"C:\cfg.json"),
                run_active: Some(false),
                ..Default::default()
            };
            let value = remove_plan_json(&remove, Path::new(r"C:\bin\ww-windows-provision.exe"));
            assert_eq!(value["action"], "remove");
            assert_eq!(value["account"], "wwbox_0123456789ab");
            assert_eq!(value["attached_folders"][0], r"C:\p");
            assert_eq!(value["run_active"], false);
            assert_eq!(value["elevated_arguments"][0], "--deprovision");
        }

        #[test]
        fn attach_and_detach_are_refused_before_the_prompt_while_a_run_is_active() {
            for attach in [true, false] {
                let mut plan = folder_plan(attach);
                for active in [Some(false), None] {
                    plan.run_active = active;
                    refuse_folder_while_run_active(&plan).unwrap();
                }
                plan.run_active = Some(true);
                let error = refuse_folder_while_run_active(&plan).unwrap_err();
                assert_eq!(error.code, "sandbox_busy");
                assert!(error.message.contains("Nothing was changed"), "{error}");
                assert!(
                    error
                        .message
                        .contains(if attach { "attaching" } else { "detaching" }),
                    "{error}"
                );
            }
        }

        #[test]
        fn the_remove_dry_run_names_every_refusal_the_real_removal_would_meet() {
            let plan = RemovePlan {
                root: PathBuf::from(r"C:\r"),
                config_path: PathBuf::from(r"C:\cfg.json"),
                run_active: Some(false),
                ..Default::default()
            };
            let provisioner = Path::new(r"C:\bin\p.exe");
            let denied = WorkerError::new("invocation_lock_denied", "The lock cannot be opened");
            let value = remove_plan_json_with(&plan, provisioner, Some(&denied));
            assert_eq!(value["would_be_refused"], true);
            assert_eq!(value["refusal"], "invocation_lock_denied");
            let text = remove_dry_run_text_with(&plan, provisioner, Some(&denied));
            assert!(
                text.contains("would be refused before the administrator prompt (`invocation_lock_denied`): The lock cannot be opened"),
                "{text}"
            );
            let value = remove_plan_json_with(&plan, provisioner, None);
            assert_eq!(value["would_be_refused"], false);
            assert_eq!(value["refusal"], Value::Null);
            assert!(
                !remove_dry_run_text_with(&plan, provisioner, None).contains("would be refused")
            );
            // Busy is said once, by the preview.
            let busy = WorkerError::new("sandbox_busy", "busy");
            let mut active = plan.clone();
            active.run_active = Some(true);
            let text = remove_dry_run_text_with(&active, provisioner, Some(&busy));
            assert_eq!(text.matches("sandbox_busy").count(), 1, "{text}");
            assert_eq!(
                remove_plan_json_with(&active, provisioner, Some(&busy))["refusal"],
                "sandbox_busy"
            );
        }

        #[test]
        fn the_real_removal_is_refused_before_the_prompt_while_a_run_is_active() {
            let mut plan = RemovePlan::default();
            for active in [Some(false), None] {
                plan.run_active = active;
                refuse_while_run_active(&plan).unwrap();
            }
            plan.run_active = Some(true);
            let error = refuse_while_run_active(&plan).unwrap_err();
            assert_eq!(error.code, "sandbox_busy");
            assert!(error.message.contains("Nothing was changed"), "{error}");
        }

        #[test]
        fn keep_unrestorable_attachments_reaches_the_plan_the_preview_and_the_elevated_step() {
            let args = RemoveArgs {
                keep_workspace: false,
                remove_workspace: false,
                runtime: None,
                yes: true,
                dry_run: true,
                json: true,
                keep_unrestorable_attachments: true,
            };
            let mut plan = RemovePlan {
                attachments: vec![PathBuf::from(r"C:\p")],
                ..Default::default()
            };
            assert!(remove_preview(&plan).contains("the sandbox is not removed"));
            apply_remove_flags(&mut plan, &args);
            assert!(plan.keep_unrestorable_attachments);
            assert!(!remove_preview(&plan).contains("the sandbox is not removed"));
            assert!(
                remove_arguments(&plan).contains(&"--keep-unrestorable-attachments".to_string())
            );
            let value = remove_plan_json(&plan, Path::new(r"C:\bin\p.exe"));
            assert_eq!(value["keep_unrestorable_attachments"], true);
            assert!(
                value["elevated_arguments"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|a| a == "--keep-unrestorable-attachments")
            );
            let mut off = RemovePlan::default();
            apply_remove_flags(
                &mut off,
                &RemoveArgs {
                    keep_unrestorable_attachments: false,
                    ..args
                },
            );
            assert!(!off.keep_unrestorable_attachments);
        }

        #[test]
        fn dry_run_json_leaves_stdout_to_the_document_alone() {
            let document = serde_json::json!({"action": "detach", "run_active": true});
            let (mut out, mut err) = (Vec::new(), Vec::new());
            write_dry_run(true, "the human preview\n", &document, &mut out, &mut err).unwrap();
            let stdout = String::from_utf8(out).unwrap();
            assert_eq!(serde_json::from_str::<Value>(&stdout).unwrap(), document);
            assert!(!stdout.contains("human"), "{stdout}");
            assert_eq!(String::from_utf8(err).unwrap(), "the human preview\n");
            // Without --json the text is the whole output and nothing goes to stderr.
            let (mut out, mut err) = (Vec::new(), Vec::new());
            write_dry_run(false, "the human preview\n", &document, &mut out, &mut err).unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), "the human preview\n");
            assert!(err.is_empty());
        }

        #[test]
        fn dry_runs_do_not_touch_the_system() {
            // Both dry runs are exercised through their pure building blocks above; here the
            // temp directory is checked for stray request files after creating and dropping one.
            let before = std::fs::read_dir(std::env::temp_dir())
                .unwrap()
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with("ww-provision-request-")
                })
                .count();
            let request = ProvisionRequest {
                provisioning_root: PathBuf::from(r"C:\a\b"),
                workspace: PathBuf::from(r"C:\a\c"),
                runner_source: PathBuf::from(r"C:\r.exe"),
                host_sid: "S-1-5-21-1".into(),
                toolchain_sources: vec![],
                installed_toolchain_indices: vec![],
                toolchain_environment: BTreeMap::new(),
                toolchain_excludes: BTreeMap::new(),
                network_proxy_ports: None,
                network_ca_bundle: None,
            };
            let file = RequestFile::create(&request).unwrap();
            let path = file.path.clone();
            assert!(path.is_file());
            // `ww tmp purge` recognises this name (prefix `ww-`).
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            assert!(name.starts_with("ww-provision-request-") && name.ends_with(".json"));
            // While held, other writers and deleters are refused.
            assert!(std::fs::OpenOptions::new().write(true).open(&path).is_err());
            assert!(std::fs::remove_file(&path).is_err());
            drop(file);
            assert!(!path.exists());
            let after = std::fs::read_dir(std::env::temp_dir())
                .unwrap()
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with("ww-provision-request-")
                })
                .count();
            assert_eq!(before, after);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn with_json_the_text_goes_to_stderr_and_stdout_stays_clean() {
        for (json, expect_out, expect_err) in [(false, "text", ""), (true, "", "text")] {
            let (mut out, mut err) = (Vec::new(), Vec::new());
            channel(json, &mut out, &mut err)
                .write_all(b"text")
                .unwrap();
            assert_eq!(String::from_utf8(out).unwrap(), expect_out);
            assert_eq!(String::from_utf8(err).unwrap(), expect_err);
        }
    }

    #[test]
    fn the_prompts_write_their_question_to_the_given_writer_and_read_the_answer() {
        let ask = |answer: &str| {
            let mut out = Vec::new();
            let yes = ask_default_no_with(&mut out, &mut answer.as_bytes(), "Delete?").unwrap();
            (yes, String::from_utf8(out).unwrap())
        };
        assert_eq!(
            ask("y
"),
            (true, "Delete? [y/N] ".to_owned())
        );
        assert_eq!(
            ask("
"),
            (false, "Delete? [y/N] ".to_owned())
        );
        let confirm = |answer: &str| {
            let mut out = Vec::new();
            let yes = confirm_with(&mut out, &mut answer.as_bytes(), "Go?").unwrap();
            (yes, String::from_utf8(out).unwrap())
        };
        assert_eq!(
            confirm(
                "YES
"
            ),
            (true, "Go? Type 'yes' to continue: ".to_owned())
        );
        assert!(
            !confirm(
                "no
"
            )
            .0
        );
    }

    #[test]
    fn versions_sort_numerically() {
        assert!(parse_version("10.0.26100.0") > parse_version("10.0.9999.0"));
        assert!(parse_version("14.9.1") < parse_version("14.51.1"));
        assert_eq!(parse_version("garbage"), None);
        assert_eq!(parse_version("7"), None);
    }

    #[test]
    fn utc_formatting_matches_known_dates() {
        let at = |s| SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(s);
        assert_eq!(format_utc(at(0)), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc(at(1_795_368_660)), "2026-11-22 17:31 UTC");
    }

    #[test]
    fn tree_stats_counts_files_and_ignores_missing_roots() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        std::fs::write(dir.path().join("a/b/f"), b"12345").unwrap();
        std::fs::write(dir.path().join("g"), b"123").unwrap();
        let stats = tree_stats(dir.path());
        assert_eq!((stats.bytes, stats.files), (8, 2));
        assert!(stats.newest.is_some());
        assert_eq!(tree_stats(&dir.path().join("none")), TreeStats::default());
    }

    #[test]
    fn cli_parsing_of_the_sandbox_subcommands() {
        use clap::Parser;
        let parse = |args: &[&str]| {
            crate::Cli::try_parse_from(std::iter::once("ww").chain(args.iter().copied()))
        };
        assert!(
            parse(&[
                "sandbox",
                "setup",
                "--dry-run",
                "--yes",
                "--workspace",
                "C:\\w"
            ])
            .is_ok()
        );
        assert!(parse(&["sandbox", "setup", "-y"]).is_ok());
        assert!(parse(&["sandbox", "remove", "--keep-workspace", "--dry-run"]).is_ok());
        assert!(parse(&["sandbox", "status", "--json"]).is_ok());
        assert!(parse(&["sandbox", "attach", "C:\\p", "--dry-run", "--yes"]).is_ok());
        assert!(parse(&["sandbox", "attach", "C:\\p", "--deny-file", "d.txt"]).is_ok());
        assert!(parse(&["sandbox", "attach"]).is_err());
        assert!(parse(&["sandbox", "detach", "C:\\p", "-y"]).is_ok());
        assert!(parse(&["sandbox", "detach", "--bogus", "C:\\p"]).is_err());
        assert!(parse(&["sandbox", "remove", "--keep-unrestorable-attachments"]).is_ok());
        assert!(parse(&["sandbox", "setup", "--existing-folder", "C:\\p"]).is_ok());
        assert!(parse(&["sandbox", "status"]).is_ok());
        assert!(parse(&["sandbox", "remove", "--bogus"]).is_err());
        assert!(parse(&["sandbox", "remove", "--remove-workspace", "--yes"]).is_ok());
        assert!(
            parse(&[
                "sandbox",
                "remove",
                "--remove-workspace",
                "--keep-workspace"
            ])
            .is_err()
        );
        // `--yes` alone must not opt in to deleting the workspace.
        let cli = parse(&["sandbox", "remove", "--yes"]).unwrap();
        let Some(crate::Command::Sandbox {
            action: crate::DoctorCommand::Remove(args),
        }) = cli.command
        else {
            panic!("not a remove command");
        };
        assert!(args.yes && !args.remove_workspace && !args.keep_workspace);
        assert!(parse(&["sandbox", "setup", "extra"]).is_err());
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    #[tokio::test]
    async fn other_systems_get_a_clear_message() {
        let error = setup(
            &SetupArgs {
                full_toolchain: false,
                workspace: None,
                yes: true,
                dry_run: true,
                json: false,
                existing_folder: None,
                network: false,
                network_ports: None,
                ca_bundle: None,
                with_git: false,
                with_python: false,
                no_git: false,
                no_python: false,
                toolchain: None,
                developer_dir: None,
                toolchain_dirs: Vec::new(),
            },
            false,
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("not supported yet"));
    }
}
