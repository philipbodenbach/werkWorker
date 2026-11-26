//! `ww sandbox setup | remove | status`: guided setup, removal and status of the Windows
//! process-tree sandbox.
//!
//! The elevated step is a single launch of `ww-windows-provision.exe` through
//! `ShellExecuteExW` with the `runas` verb. Everything else (detection, preview, the trusted
//! host configuration, the self-check) runs as the normal user.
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
    /// `ww sandbox net allow <host>`.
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
    /// added to the defaults (.git, .werkworker, .vscode, .husky, .github/workflows, .env*,
    /// *.pem, *.key).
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
    /// Mark one finding as reviewed (its full path as listed). The finding is cleared; an object
    /// you own also gets the sandbox deny, so the sandbox cannot change it afterwards.
    #[arg(long, value_name = "PATH")]
    pub accept: Option<PathBuf>,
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
        "The guided process sandbox setup is not supported yet on this system. It currently exists only for Windows.",
    )
}

/// `[y/N]` question; anything but an explicit yes is No.
fn ask_default_no(question: &str) -> Result<bool> {
    use std::io::{BufRead, Write};
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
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
    use std::io::{BufRead, IsTerminal, Write};
    if !std::io::stdin().is_terminal() {
        return Err(no_terminal_error());
    }
    print!("{question} Type 'yes' to continue: ");
    std::io::stdout().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    Ok(answer.trim().eq_ignore_ascii_case("yes"))
}

// ---------------------------------------------------------------------------------------
// Non-Windows stubs
// ---------------------------------------------------------------------------------------

#[cfg(not(windows))]
pub async fn setup(_: &SetupArgs, _plain: bool) -> Result<()> {
    Err(not_supported())
}
#[cfg(not(windows))]
pub async fn remove(_: &RemoveArgs, _plain: bool) -> Result<()> {
    Err(not_supported())
}
#[cfg(not(windows))]
pub async fn status(_: &StatusArgs, _plain: bool) -> Result<()> {
    Err(not_supported())
}
#[cfg(not(windows))]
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
                list_attachments, network, plan_attachment,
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
                    .ok_or_else(|| {
                        WorkerError::new(
                            "sandbox_network_ca_missing",
                            "No CA bundle was found. Install Git for Windows or pass --ca-bundle <file.pem>.",
                        )
                    })?;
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
                    print!("\r{:50}\r", "");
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
                        print!("\r  ... elapsed {}:{:02}", seconds / 60, seconds % 60);
                        let _ = std::io::Write::flush(&mut std::io::stdout());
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
                print!("\r{:50}\r", "");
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
            let mut out = String::new();
            for line in text.split_inclusive('\n') {
                let trimmed = line.trim_end();
                if self.inside {
                    self.inside = trimmed != "}";
                } else if trimmed == "{" {
                    self.inside = true;
                } else if !trimmed.starts_with('{') {
                    out.push_str(line);
                }
            }
            out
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

    /// Runs the elevated program on its own thread, printing its report live. Ctrl-C stops
    /// waiting only: the administrator step keeps running on its own.
    ///
    /// The tool ends with its JSON report. Unless `raw`, that block is not streamed: the caller
    /// prints a readable summary of it, so nothing appears twice.
    async fn run_elevated(
        program: PathBuf,
        args: Vec<String>,
        raw: bool,
    ) -> Result<elevate::Outcome> {
        let (done, result) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            let mut hider = JsonHider::default();
            let mut show = |text: &str| {
                if raw {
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
                "APPDATA is not set; cannot locate the host configuration",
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
        if config_path.symlink_metadata().is_ok() {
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
        let orphans = env_path("LOCALAPPDATA")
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
            local_app_data: env_path("LOCALAPPDATA")
                .ok_or_else(|| WorkerError::new("invalid_arguments", "LOCALAPPDATA is not set"))?,
            user_profile: env_path("USERPROFILE")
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
        crate::cli_sandbox::summary(&sandbox, false).await
    }

    pub async fn setup(args: &SetupArgs, plain: bool) -> Result<()> {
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
        let outcome = run_elevated(provisioner, vec!["--request".into(), request_path], true).await;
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
                let ctx = crate::cli_sandbox::context_for_blocking(&sandbox).await;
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
                "  Attached folder           {} - permissions are restored first; the folder is kept\n",
                folder.display()
            ));
        }
        out.push_str(&format!(
            "  Settings file             {}\n",
            plan.config_path.display()
        ));
        out.push_str("\nThe elevated step verifies every object itself and refuses anything it cannot prove is ours.\n");
        if !plan.attachments.is_empty() && !plan.keep_unrestorable_attachments {
            out.push_str("If an attached folder cannot be detached, nothing is removed (--keep-unrestorable-attachments overrides this).\n");
        }
        out
    }

    /// Attached folders recorded in a manifest (informational).
    pub fn attachments_of(manifest: &Path) -> Vec<PathBuf> {
        read_manifest(manifest)
            .map(|m| m.attachments.into_iter().map(|a| a.path).collect())
            .unwrap_or_default()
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
            out.push_str(&format!(
                "  Attached folder {folder}: permissions restored\n"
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
            let plan = RemovePlan {
                root_stats: tree_stats(&root),
                workspace_stats: workspace.as_deref().map(tree_stats).unwrap_or_default(),
                remove_workspace: remove_workspace
                    && workspace.as_ref().is_some_and(|w| w.exists()),
                networked: parsed.as_ref().is_some_and(|m| m.network_proxy.is_some()),
                username: parsed.map(|m| m.username),
                workspace,
                attachments: attachments_of(&root.join("provisioning.json")),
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
        if config_path.symlink_metadata().is_err() {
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
        let plan = RemovePlan {
            root_stats: tree_stats(&root),
            workspace_stats: workspace.as_deref().map(tree_stats).unwrap_or_default(),
            remove_workspace: remove_workspace && workspace.as_ref().is_some_and(|w| w.exists()),
            networked: parsed.as_ref().is_some_and(|m| m.network_proxy.is_some()),
            username: parsed.map(|m| m.username),
            workspace,
            attachments: attachments_of(&manifest),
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
            )
            .await;
        }
        let (mut plan, provisioner) =
            load_remove_plan(args.remove_workspace, args.runtime.clone())?;
        let config_path = plan.config_path.clone();
        if !args.dry_run {
            require_confirmation_path(args.yes)?;
        }
        print!("{}", remove_preview(&plan));
        if args.dry_run {
            let arguments = remove_arguments(&plan);
            println!(
                "\nDry run: nothing was changed and no administrator prompt was shown.\nTo let the elevated tool verify everything first (changes nothing), run from an elevated terminal:\n  {} {} --dry-run",
                provisioner.display(),
                arguments.join(" ")
            );
            return Ok(());
        }
        if !provisioner.is_file() {
            return Err(WorkerError::new(
                "sandbox_toolchain_missing",
                format!("{} was not found next to ww.exe.", provisioner.display()),
            ));
        }
        if !args.yes && !confirm("\nRemove this now?")? {
            println!("Cancelled. Nothing was changed.");
            return Ok(());
        }
        // The workspace is user data: a separate question, default No. `--yes` keeps it.
        if !args.yes
            && !args.keep_workspace
            && !args.remove_workspace
            && let Some(workspace) = plan.workspace.clone().filter(|w| w.exists())
        {
            let stats = plan.workspace_stats;
            plan.remove_workspace = ask_default_no(&format!(
                "Also delete the workspace {} ({} files, {})?",
                workspace.display(),
                stats.files,
                human(stats.bytes)
            ))?;
        }
        let arguments = remove_arguments(&plan);
        println!("\nWaiting for the administrator prompt...");
        let outcome = run_elevated(provisioner.clone(), arguments, args.json).await?;
        if outcome.exit_code != 0 {
            println!("\nRemoval failed (exit code {}).", outcome.exit_code);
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
        println!(
            "Settings entry removed from {}. Process tools are off again.",
            config_path.display()
        );
        if let Some(note) = kept_workspace_note(&plan) {
            println!("{note}");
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
        pub warnings: Vec<String>,
        /// Uncommitted changes in the folder's git repository (attach only).
        pub git_dirty: Option<usize>,
        /// Detach only: the recorded state.
        pub state: Option<String>,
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
        if config_path.symlink_metadata().is_err() {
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
        let mut warnings = planned.preflight.warnings.clone();
        let git_dirty = git_dirty_files(&planned.path).filter(|n| *n > 0);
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
        let info = list_attachments(&manifest)
            .into_iter()
            .find(|i| same_folder(&i.path, &absolute))
            .ok_or_else(|| {
                WorkerError::new(
                    "detach_failed",
                    format!(
                        "{} is not an attached folder; `ww sandbox list` shows the attached folders.",
                        folder.display()
                    ),
                )
            })?;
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
        if plan.attach {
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
        out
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
            if report["already_attached"] == true {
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

    fn print_progress(done: u64) {
        print!("\r  Counting... {done} objects");
        let _ = std::io::Write::flush(&mut std::io::stdout());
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
        let plan = tokio::task::spawn_blocking(move || {
            let result = load_attach_plan(&folder, deny_file, &mut print_progress);
            print!("\r{:40}\r", "");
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
            print!("{}", attach_dry_run_text(plan));
            return Ok(());
        }
        require_confirmation_path(yes)?;
        print!("{}", folder_preview(plan));
        let question = if plan.attach && plan.large() {
            format!(
                "\nThis folder has {} files and folders. Attach it now?",
                plan.objects()
            )
        } else if plan.attach {
            "\nAttach this folder now?".to_owned()
        } else {
            "\nDetach this folder now?".to_owned()
        };
        if !yes && !confirm(&question)? {
            println!("Cancelled. Nothing was changed.");
            return Ok(());
        }
        println!("\nWaiting for the administrator prompt...");
        let outcome = run_elevated(plan.provisioner.clone(), folder_arguments(plan), json).await?;
        if outcome.exit_code != 0 {
            println!(
                "\n{} failed (exit code {}).",
                if plan.attach {
                    "Attaching"
                } else {
                    "Detaching"
                },
                outcome.exit_code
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
        env_path("USERPROFILE").map(|p| p.join("werkworker-workspace"))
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
        status.orphans = env_path("LOCALAPPDATA")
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
            config_error: None,
            attachments: Vec::new(),
            orphans: Vec::new(),
            kept_workspace: None,
            config_path: config_path.clone(),
        };
        let Some(path) = config_path.filter(|p| p.symlink_metadata().is_ok()) else {
            return status;
        };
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
            status.receipt_present = root.join("incomplete-run.json").exists();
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
                "PRESENT (blocks new runs)"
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
        if status.receipt_present {
            out.push_str("  Next step: a previous run did not finish cleanly. Run `ww sandbox remove`, then `ww sandbox setup`.\n");
        }
        out
    }

    /// `ww sandbox review`: lists what runs in attached folders created that your own git or
    /// editor could run, or (`--accept`) marks one as reviewed. No administrator rights.
    pub async fn review(args: &ReviewArgs, _plain: bool) -> Result<()> {
        let accept = args.accept.clone();
        let text = tokio::task::spawn_blocking(move || -> Result<String> {
            let manifest = tree_manifest()?;
            match accept {
                Some(path) => {
                    let path = std::path::absolute(&path).unwrap_or(path);
                    Ok(werk_worker::runtime::windows_provision::accept_finding(
                        &manifest, &path,
                    )?)
                }
                None => Ok(render_findings(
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
            out.push_str(&werk_worker::runtime::attach_notes::sanitize_full(
                &format!(
                    "  {} ({}, owned by {})",
                    finding.path.display(),
                    finding.kind,
                    finding.owner
                ),
            ));
            out.push('\n');
        }
        out.push_str("\nLook at each object (delete it if you do not want it), then run `ww sandbox review --accept <path>` for every one you keep: accepting protects it against the sandbox, or names what is still in the way (a link, another owner) and what to do. Consider `git config --global safe.bareRepository explicit` and VS Code Workspace Trust.");
        out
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
            let value = serde_json::json!({
                "provisioned": status.configured && status.manifest_present,
                "usable": matches!(status.verified, Some(Ok(()))),
                "account": status.username,
                "runtime_root": status.root,
                "runtime_bytes": status.root_stats.bytes,
                "workspace": status.workspace,
                "workspace_bytes": status.workspace_stats.bytes,
                "workspace_last_modified": status.workspace_stats.newest.map(format_utc),
                "crash_receipt_present": status.receipt_present,
                "settings_file": status.config_path,
                "attachments": status.attachments,
                "check_error": status.verified.as_ref().and_then(|v| v.as_ref().err()),
                "settings_error": status.config_error,
            });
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
            && !status.receipt_present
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
            for needle in [
                r"C:\p\sub\.git (gitfile (a file named .git), owned by you)",
                "blocked until you have reviewed",
                "ww sandbox review --accept <path>",
                "safe.bareRepository explicit",
                "Workspace Trust",
            ] {
                assert!(text.contains(needle), "{needle} missing in\n{text}");
            }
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
            assert!(text.contains("nothing is removed"), "{text}");
            assert!(!remove_arguments(&plan).iter().any(|a| a.contains("keep")));
            plan.keep_unrestorable_attachments = true;
            assert!(
                remove_arguments(&plan).contains(&"--keep-unrestorable-attachments".to_string())
            );
            let report = render_deprovision_report(
                r#"{"username":"u","user_sid":"s","attachments_detached":["C:\\a"],"workspace":"C:\\w","warnings":[]}"#,
            );
            assert!(
                report.contains("Attached folder C:\\a: permissions restored"),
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

    #[cfg(not(windows))]
    #[tokio::test]
    async fn other_systems_get_a_clear_message() {
        let error = setup(
            &SetupArgs {
                workspace: None,
                yes: true,
                dry_run: true,
            },
            false,
        )
        .await
        .unwrap_err();
        assert!(error.message.contains("not supported yet"));
    }
}
