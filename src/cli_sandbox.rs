//! Plain-language rendering of sandbox state: the `ww sandbox doctor` summary, the TUI Sandbox
//! tab, the boundary line in process approvals and the per-run sandbox receipt line.
//!
//! The rendering functions are pure (JSON in, text out) so they can be snapshot tested.
use crate::cli_sandbox_net::ListUse;
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
    time::Instant,
};
use werk_worker::{error_guide, runtime::Sandbox};

const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;
const KIB: u64 = 1 << 10;
const RECEIPT_FILE: &str = "incomplete-run.json";

static HOST_SANDBOX: OnceLock<Sandbox> = OnceLock::new();
static HOST_LIST_USE: OnceLock<ListUse> = OnceLock::new();
static OUTSIDE_TREE_WORKSPACE: OnceLock<Option<PathBuf>> = OnceLock::new();
static OUTSIDE_TREE_MANIFEST: OnceLock<Option<PathBuf>> = OnceLock::new();
static OUTSIDE_TREE_ATTACHED: OnceLock<Vec<PathBuf>> = OnceLock::new();

/// Remember that a saved process-tree profile exists for another workspace than the current
/// one, so doctor, the Sandbox tab and approvals can say which profile is active.
/// `manifest` is that profile's provisioning manifest: the usable folders attached to it are
/// named too. Nothing is read here (this runs on every start): the attached folders are
/// verified only when doctor or an approval first names them.
pub fn set_outside_tree_workspace(provisioned: Option<PathBuf>, manifest: Option<&Path>) {
    let manifest = provisioned.as_ref().and(manifest).map(Path::to_path_buf);
    let _ = OUTSIDE_TREE_MANIFEST.set(manifest);
    let _ = OUTSIDE_TREE_WORKSPACE.set(provisioned);
}

/// The folders attached to the other profile that a run there could really use (verified
/// once, on first use).
fn outside_tree_attached() -> Vec<PathBuf> {
    OUTSIDE_TREE_ATTACHED
        .get_or_init(|| {
            let manifest = OUTSIDE_TREE_MANIFEST.get().cloned().flatten();
            usable_attachments(&attachments_of(manifest.as_deref()))
        })
        .clone()
}

/// Of (path, health label, detail), the folders whose health is "attached".
fn usable_attachments(attachments: &[(PathBuf, String, String)]) -> Vec<PathBuf> {
    attachments
        .iter()
        .filter(|(_, health, _)| health == "attached")
        .map(|(path, _, _)| path.clone())
        .collect()
}

/// At most this many attached folders are named in one line; the rest are counted.
const NAMED_ATTACHED: usize = 2;

/// "<workspace>", "<workspace> and 1 attached folder: <path>", "<workspace> and N attached
/// folders: <a>, <b>" or, beyond two, "... <a>, <b> and M more".
fn provisioned_scope(workspace: &Path, attached: &[PathBuf]) -> String {
    let names: Vec<String> = attached
        .iter()
        .take(NAMED_ATTACHED)
        .map(|p| p.display().to_string())
        .collect();
    let more = attached.len().saturating_sub(NAMED_ATTACHED);
    let tail = if more > 0 {
        format!(" and {more} more")
    } else {
        String::new()
    };
    match attached.len() {
        0 => workspace.display().to_string(),
        1 => format!(
            "{} and 1 attached folder: {}",
            workspace.display(),
            names[0]
        ),
        n => format!(
            "{} and {n} attached folders: {}{tail}",
            workspace.display(),
            names.join(", ")
        ),
    }
}

fn outside_tree_workspace() -> Option<PathBuf> {
    OUTSIDE_TREE_WORKSPACE.get().cloned().flatten()
}

/// True when a Windows process-tree profile applies to the current workspace.
pub fn tree_profile_active() -> bool {
    host_sandbox().native.windows_process_tree.is_some()
}

/// Remember the sandbox the host was started with so the TUI can describe it.
pub fn set_host_sandbox(sandbox: &Sandbox) {
    let _ = HOST_SANDBOX.set(sandbox.clone());
}

fn host_sandbox() -> Sandbox {
    HOST_SANDBOX.get().cloned().unwrap_or_default()
}

/// Remember how this process uses the user host list (the one decision of
/// `cli_net_flags::list_use`), so the TUI panel says what this process does.
pub fn set_host_list_use(list_use: ListUse) {
    let _ = HOST_LIST_USE.set(list_use);
}

fn host_list_use() -> ListUse {
    HOST_LIST_USE.get().copied().unwrap_or_default()
}

/// Host facts that the doctor JSON does not contain.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DoctorContext {
    /// `std::env::consts::OS`.
    pub platform: String,
    /// Windows process tree selected: path of its provisioning manifest.
    pub manifest: Option<PathBuf>,
    pub manifest_exists: bool,
    /// `incomplete-run.json` next to the manifest.
    pub receipt_exists: bool,
    /// Whether a sandbox run is active right now (`Some`), or that this cannot be told
    /// (`None`); see [`run_active_in`]. The receipt exists for the whole duration of a run.
    pub run_active: Option<bool>,
    /// A saved process-tree profile exists, but for this other workspace; the default
    /// single-process profile is active here.
    pub outside_tree_workspace: Option<PathBuf>,
    /// The folders attached to that other profile (the process tree profile works there too).
    pub outside_tree_attached: Vec<PathBuf>,
    /// Attached project folders: (folder, state such as "attached" or "drift", detail).
    pub attachments: Vec<(PathBuf, String, String)>,
    /// Per attached folder: repository metadata the sandbox created (left as it is) or a note
    /// that the check could not finish.
    pub sandbox_owned_metadata: Vec<(PathBuf, Vec<String>)>,
    /// What the user's git config (system and global `safe.directory`) trusts of the attached
    /// folders: repositories the sandbox owns there are then not inert for git. Only looked up
    /// when folders are attached.
    pub git_trust: GitTrust,
    /// The user host list (path and state), looked up by [`context_for`]; `None` when it was not
    /// looked up (the section is then left out).
    pub net_hosts: Option<crate::cli_sandbox_net::HostListView>,
    /// How the process that shows the list uses it: decides who is said to refuse process
    /// starts while the list is unusable.
    pub list_use: ListUse,
    /// How many hosts the startup view of this process approves (flags, `--grants`, the list as
    /// this process reads it): with the user list for a command that starts no session, they
    /// decide whether a sandbox that cannot serve hosts is a problem (design 3.8, D13).
    pub session_hosts: usize,
}

/// `safe.directory` as it concerns attached folders: everything (`*`), or these folders (an
/// entry naming the folder, a folder inside it, or a `/*` prefix above it).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GitTrust {
    pub every: bool,
    pub folders: Vec<PathBuf>,
}

/// A path as git compares `safe.directory` on Windows: forward slashes, no trailing slash, no
/// `\\?\` prefix, case-insensitive.
fn git_path_key(text: &str) -> String {
    let text = text.strip_prefix(r"\\?\").unwrap_or(text);
    text.replace('\\', "/").trim_end_matches('/').to_lowercase()
}

/// Reads `git config --get-all safe.directory` output (system first, then global, as git
/// does; an empty value resets the list) against the attached folders.
pub fn safe_directory_trust(values: &str, folders: &[PathBuf]) -> GitTrust {
    let mut every = false;
    let mut entries: Vec<String> = Vec::new();
    for value in values.lines().map(str::trim) {
        match value {
            "" => {
                every = false;
                entries.clear();
            }
            "*" => every = true,
            entry => entries.push(entry.to_owned()),
        }
    }
    let covered = |folder: &Path| {
        let key = git_path_key(&folder.to_string_lossy());
        entries.iter().any(|entry| {
            if let Some(prefix) = entry.strip_suffix("/*") {
                let prefix = git_path_key(prefix);
                // Above the folder, or inside it (repositories there are trusted).
                key == prefix
                    || key.starts_with(&format!("{prefix}/"))
                    || prefix.starts_with(&format!("{key}/"))
            } else {
                let entry = git_path_key(entry);
                // The folder itself, or a repository inside it.
                entry == key || entry.starts_with(&format!("{key}/"))
            }
        })
    };
    GitTrust {
        every,
        folders: folders.iter().filter(|f| covered(f)).cloned().collect(),
    }
}

/// `git config <scope> --get-all safe.directory` for the system and the global config, run as
/// the user, read-only, from a neutral folder with discovery fenced (`GIT_CEILING_DIRECTORIES`),
/// output read on its own thread, at most 3 s in all. No git, a failure or a timeout: `None`.
#[cfg(windows)]
fn safe_directory_values() -> Option<String> {
    safe_directory_values_with(&[])
}

/// [`safe_directory_values`] with extra environment for git (tests point it at a config file).
#[cfg(windows)]
fn safe_directory_values_with(env: &[(&str, &std::ffi::OsStr)]) -> Option<String> {
    let neutral = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|dir| dir.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut all = String::new();
    for scope in ["--system", "--global"] {
        // `--includes` follows include files; `--type=path` expands `~/` and `%(prefix)/` the
        // way git does before it compares. A value git cannot expand (`~nosuchuser/x`) makes it
        // fail and print nothing, so the scope is then read again without expanding: a `*`
        // there must still be seen.
        let typed = run_git(
            &[scope, "--includes", "--type=path"],
            env,
            &neutral,
            deadline,
        )?;
        let text = match typed {
            (Some(0 | 1), text) => text,
            _ => run_git(&[scope, "--includes"], env, &neutral, deadline)?.1,
        };
        all.push_str(&text);
        if !all.is_empty() && !all.ends_with('\n') {
            all.push('\n');
        }
    }
    Some(all)
}

/// One `git config <args> --get-all safe.directory` call: (exit code, output). `None`: no git,
/// or the deadline passed (the child is then killed).
#[cfg(windows)]
fn run_git(
    args: &[&str],
    env: &[(&str, &std::ffi::OsStr)],
    neutral: &Path,
    deadline: std::time::Instant,
) -> Option<(Option<i32>, String)> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut child = std::process::Command::new("git")
        .arg("config")
        .args(args)
        .args(["--get-all", "safe.directory"])
        .current_dir(neutral)
        .env("GIT_CEILING_DIRECTORIES", neutral)
        .envs(env.iter().copied())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;
    let mut out = child.stdout.take()?;
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = send.send(out.read_to_string(&mut text).map(|_| text));
    });
    let text = receive
        .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
        .ok()
        .and_then(std::result::Result::ok);
    let Some(text) = text else {
        let _ = child.kill();
        let _ = child.wait();
        return None;
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some((status.code(), text)),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // Timed out, or its state cannot be read: never left running.
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}
#[cfg(not(windows))]
fn safe_directory_values() -> Option<String> {
    None
}

fn git_trust_of(attachments: &[(PathBuf, String, String)]) -> GitTrust {
    if attachments.is_empty() {
        return GitTrust::default();
    }
    let folders: Vec<PathBuf> = attachments.iter().map(|(f, _, _)| f.clone()).collect();
    safe_directory_values().map_or_else(GitTrust::default, |values| {
        safe_directory_trust(&values, &folders)
    })
}

/// [`context_for`] off the async threads: it scans attached folders (bounded, but disk work).
pub async fn context_for_blocking(sandbox: &Sandbox, list_use: ListUse) -> DoctorContext {
    let sandbox = sandbox.clone();
    tokio::task::spawn_blocking(move || context_for(&sandbox, list_use))
        .await
        .unwrap_or_default()
}

/// Whether a sandbox run of the provisioning in `root` is active right now: `Some(true)`,
/// `Some(false)`, or `None` when it cannot be told (and off Windows). Read-only: it takes no
/// lock, so it cannot make a launch, attach or detach fail or wait.
pub fn run_active_in(root: &Path) -> Option<bool> {
    #[cfg(windows)]
    {
        werk_worker::runtime::windows_provision::run_active(root)
    }
    #[cfg(not(windows))]
    {
        let _ = root;
        None
    }
}

/// Value of the "Unfinished-run receipt" line when the receipt file exists. The receipt
/// exists for the whole duration of every run, so it is a crash only when no run is active.
pub fn receipt_present_text(run_active: Option<bool>) -> &'static str {
    match run_active {
        Some(true) => {
            "present (a sandbox run is active right now; it is removed when the run ends)"
        }
        Some(false) => "PRESENT (blocks new runs)",
        None => {
            "PRESENT (blocks new runs unless a sandbox run is active right now; that could not be checked)"
        }
    }
}

/// What to do about a present receipt: nothing while a run is active, otherwise the recovery
/// (first waiting, when a run may still be active).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn receipt_next_step(run_active: Option<bool>) -> Option<&'static str> {
    match run_active {
        Some(true) => None,
        Some(false) => Some(
            "a previous run did not finish cleanly. Run `ww sandbox remove`, then `ww sandbox setup`.",
        ),
        None => Some(
            "a sandbox run may still be active right now (the receipt exists while one runs). If one is, wait for it to finish, then run `ww sandbox status` again. If the receipt is still there with no run active, a previous run did not finish cleanly: run `ww sandbox remove`, then `ww sandbox setup`.",
        ),
    }
}

/// The note the attach, detach and remove previews carry while the sandbox is in use. The
/// real command takes the invocation lock first and is refused with `sandbox_busy`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn run_active_refusal(what: &str) -> String {
    format!(
        "The sandbox is in use right now (a sandbox run, a sandboxed tool call of a werkWorker session, or `ww sandbox fetch`). The real {what} would be refused (`sandbox_busy`) until that has finished; nothing would be changed."
    )
}

/// Collect the host facts for `sandbox`; reads the manifest and scans attached folders.
/// `list_use` is how the calling process uses the user host list (`NoSession` for the commands
/// that start no session).
pub fn context_for(sandbox: &Sandbox, list_use: ListUse) -> DoctorContext {
    let manifest = sandbox
        .native
        .windows_process_tree
        .as_ref()
        .map(|tree| tree.provisioning.clone());
    let attachments = attachments_of(manifest.as_deref());
    let manifest_for_scan = manifest.clone();
    // Receipt, probe, receipt: a run that ends in between is then reported as none (never as
    // a crash).
    let root = manifest.as_deref().and_then(Path::parent);
    let receipt_before = root.is_some_and(|dir| dir.join(RECEIPT_FILE).exists());
    let run_active = root.and_then(run_active_in);
    let receipt_exists = receipt_before && root.is_some_and(|dir| dir.join(RECEIPT_FILE).exists());
    DoctorContext {
        platform: std::env::consts::OS.into(),
        manifest_exists: manifest.as_deref().is_some_and(Path::exists),
        receipt_exists,
        run_active,
        manifest,
        outside_tree_workspace: outside_tree_workspace(),
        outside_tree_attached: outside_tree_attached(),
        sandbox_owned_metadata: sandbox_owned_metadata_of(manifest_for_scan.as_deref()),
        git_trust: git_trust_of(&attachments),
        attachments,
        // Found the one way every command finds it (`user_hosts::default_path`), whatever the
        // process reads, so the TUI panel and `ww sandbox doctor` show the same file.
        net_hosts: Some(crate::cli_sandbox_net::HostListView::read_default()),
        list_use,
        session_hosts: sandbox.native.net_allowlist.len(),
    }
}

/// Verified state of each attached folder (read-only; empty off Windows).
#[cfg(windows)]
fn attachments_of(manifest: Option<&Path>) -> Vec<(PathBuf, String, String)> {
    manifest
        .filter(|m| m.is_file())
        .map(|m| {
            werk_worker::runtime::windows_provision::list_attachments(m)
                .into_iter()
                .map(|i| (i.path, i.health.label().to_owned(), i.detail))
                .collect()
        })
        .unwrap_or_default()
}
#[cfg(not(windows))]
fn attachments_of(_: Option<&Path>) -> Vec<(PathBuf, String, String)> {
    Vec::new()
}

/// Repository metadata owned by the sandbox account inside attached folders (bounded scan).
#[cfg(windows)]
fn sandbox_owned_metadata_of(manifest: Option<&Path>) -> Vec<(PathBuf, Vec<String>)> {
    manifest
        .filter(|m| m.is_file())
        .map(werk_worker::runtime::windows_provision::sandbox_owned_metadata)
        .unwrap_or_default()
}
#[cfg(not(windows))]
fn sandbox_owned_metadata_of(_: Option<&Path>) -> Vec<(PathBuf, Vec<String>)> {
    Vec::new()
}

/// Why a provisioning is refused for another Windows account. Any sign-in session of the user
/// who set the sandbox up may use it; no other Windows user may.
pub const USER_MISMATCH_HELP: &str = "Why: the sandbox belongs to the Windows user who set it up, and any sign-in session of that user (console, remote, user switching) may use it, but no other Windows user can. Next step: sign in as the user who ran `ww sandbox setup`, or run `ww sandbox remove` and then `ww sandbox setup` as this user.";

/// The launch-time check names the user mismatch in its error text.
pub fn is_user_mismatch(detail: &str) -> bool {
    detail.contains("different Windows user")
}

pub fn process_available(report: &Value) -> bool {
    report["capabilities"]["process"]["available"] == true
}

pub fn human_bytes(bytes: u64) -> String {
    let (value, unit) = if bytes >= GIB {
        (bytes as f64 / GIB as f64, "GiB")
    } else if bytes >= MIB {
        (bytes as f64 / MIB as f64, "MiB")
    } else if bytes >= KIB {
        (bytes as f64 / KIB as f64, "KiB")
    } else {
        return format!("{bytes} B");
    };
    if (value - value.round()).abs() < 0.05 {
        format!("{} {unit}", value.round() as u64)
    } else {
        format!("{value:.1} {unit}")
    }
}

pub fn human_ms(ms: u64) -> String {
    if ms < 1000 {
        format!("{ms} ms")
    } else if ms < 60_000 {
        let seconds = ms as f64 / 1000.0;
        if ms.is_multiple_of(1000) {
            format!("{} s", ms / 1000)
        } else {
            format!("{seconds:.1} s")
        }
    } else {
        let total = (ms + 500) / 1000;
        let (minutes, seconds) = (total / 60, total % 60);
        if seconds == 0 {
            format!("{minutes} min")
        } else {
            format!("{minutes} min {seconds} s")
        }
    }
}

fn profile_label(backend: &str, platform: &str) -> String {
    match backend {
        "windows-account-job-tree" => {
            "Windows process tree (dedicated sandbox account; a whole program tree per run)".into()
        }
        "windows-lpac-job" | "windows-lpac" => {
            "Windows restricted app container (one program per run)".into()
        }
        "bubblewrap" => "Linux bubblewrap (isolated namespaces)".into(),
        "bubblewrap-tree" => {
            "Linux process tree (bubblewrap in a systemd scope; a whole program tree per run)"
                .into()
        }
        "seatbelt-single-process" | "macos-seatbelt" => {
            "macOS sandbox (one program per run)".into()
        }
        "seatbelt-tree" => {
            "macOS process tree (Seatbelt fingerprint; a whole program tree per run)".into()
        }
        "" => match platform {
            "windows" => "Windows sandbox (not running)".into(),
            "linux" => "Linux bubblewrap (not running)".into(),
            "macos" => "macOS sandbox (not running)".into(),
            _ => "No sandbox backend on this system".into(),
        },
        other => other.into(),
    }
}

/// Whether programs of a backend can reach the network.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkState {
    Blocked,
    Open,
    Unknown,
    /// Only approved hosts, through the local allowlist proxy; the number of approved hosts.
    Proxy(u64),
}

/// Network state from a sandbox descriptor (doctor `capabilities.process.contract` or an
/// approval's `arguments.sandbox`). An explicit `network` field wins: `false`, `"denied"`,
/// `"no-capabilities"` and `"blocked"` mean blocked; `true`, `"allowed"` and `"open"` mean
/// open. Descriptors without such a field are mapped by backend only where the descriptor
/// itself documents enforcement: the Windows process tree's raw descriptor (as returned by
/// its doctor) has no `network` field but carries `network_enforcement` (zero-capability
/// AppContainer plus account-scoped WFP filters). Everything else is `Unknown`, never
/// "not blocked".
pub fn network_state(descriptor: &Value) -> NetworkState {
    match &descriptor["network"] {
        Value::Bool(false) => return NetworkState::Blocked,
        Value::Bool(true) => return NetworkState::Open,
        Value::String(text) => match text.as_str() {
            "denied" | "no-capabilities" | "blocked" => return NetworkState::Blocked,
            "allowed" | "open" => return NetworkState::Open,
            "proxy" => {
                return NetworkState::Proxy(
                    descriptor["network_proxy"]["hosts"].as_u64().unwrap_or(0),
                );
            }
            _ => {}
        },
        _ => {}
    }
    if descriptor["backend"] == "windows-account-job-tree"
        && descriptor["network_enforcement"].is_string()
    {
        // A networked provisioning adds `network_proxy {hosts, ports}`: approved hosts are
        // reachable through the local proxy, nothing else is.
        return match descriptor["network_proxy"]["hosts"].as_u64() {
            Some(hosts) if hosts > 0 => NetworkState::Proxy(hosts),
            _ => NetworkState::Blocked,
        };
    }
    NetworkState::Unknown
}

fn plural(n: u64) -> &'static str {
    if n == 1 { "process" } else { "processes" }
}

fn limit_u64(source: &Value, key: &str) -> Option<u64> {
    source.get(key).and_then(Value::as_u64)
}

fn limits_line(limits: &Value, processes: Option<u64>) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(n) = processes.or_else(|| limit_u64(limits, "processes")) {
        parts.push(format!("up to {n} {}", plural(n)));
    }
    if let Some(n) = limit_u64(limits, "memory_bytes") {
        parts.push(format!("{} memory", human_bytes(n)));
    }
    if let Some(n) = limit_u64(limits, "cpu_seconds") {
        parts.push(format!("{} CPU time", human_ms(n.saturating_mul(1000))));
    }
    if let Some(n) = limit_u64(limits, "timeout_ms") {
        parts.push(format!("{} wall time", human_ms(n)));
    }
    if let Some(n) = limit_u64(limits, "output_bytes") {
        parts.push(format!("{} output per stream", human_bytes(n)));
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

struct Problem {
    area: &'static str,
    code: String,
    detail: String,
    /// Shown before the next step.
    note: Option<&'static str>,
}

fn error_of(capability: &Value) -> Option<(String, String)> {
    let error = capability.get("error")?;
    Some((
        error["code"]
            .as_str()
            .unwrap_or("sandbox_unavailable")
            .into(),
        error["message"].as_str().unwrap_or_default().into(),
    ))
}

/// Calm, short summary of a `Sandbox::doctor()` report. Identifiers such as account and
/// container SIDs appear only with `verbose`.
pub fn render_doctor(report: &Value, ctx: &DoctorContext, verbose: bool) -> String {
    let process = &report["capabilities"]["process"];
    let files = &report["capabilities"]["files"];
    let contract = &process["contract"];
    let ready = process_available(report);
    let backend = contract["backend"].as_str().unwrap_or("");
    let tree = backend == "windows-account-job-tree" || ctx.manifest.is_some();
    let mut problems = Vec::new();
    if let Some((code, detail)) = error_of(process) {
        problems.push(Problem {
            area: "Processes",
            code,
            detail,
            note: None,
        });
    } else if !ready {
        problems.push(Problem {
            area: "Processes",
            code: "sandbox_unavailable".into(),
            detail: String::new(),
            note: None,
        });
    }
    if let Some((code, detail)) = error_of(files) {
        problems.push(Problem {
            area: "Files",
            code,
            detail,
            note: None,
        });
    }
    if tree && ctx.manifest.is_some() && !ctx.manifest_exists {
        problems.push(Problem {
            area: "Setup",
            code: "sandbox_unavailable".into(),
            detail: "The provisioning manifest does not exist.".into(),
            note: None,
        });
    }
    // An unusable user host list makes the processes that read it refuse every sandboxed
    // process start (design D12). A session that does not read it has nothing to fix (no
    // entry); a command without a session names the processes that do.
    if let Some(view) = &ctx.net_hosts
        && let Some(code) = view.refusal_code()
        && let Some(note) = match ctx.list_use {
            ListUse::NoSession => Some(
                "`ww run`, `ww tui`, `ww resume` and `ww rpc --net-user-hosts` refuse every sandboxed process start until the user host list is fixed (the section above names the file and the reason).",
            ),
            ListUse::Read => Some(
                "This session refuses every sandboxed process start until the user host list is fixed (the section above names the file and the reason).",
            ),
            ListUse::NotRead(_) => None,
        }
    {
        problems.push(Problem {
            area: "Network approvals",
            code: code.into(),
            detail: view.problem().unwrap_or_default().into(),
            note: Some(note),
        });
    }
    // The failure rule (design 3.8, D13): a sandbox that cannot serve approved hosts refuses every
    // process start that carries hosts. It is a problem exactly when hosts exist: the startup
    // view of this process, or the user list for a command that starts no session (it would
    // read the list) and for a session that reads it. A process that uses no hosts (`--net-off`,
    // a `--grants` deny) has nothing to fix.
    let capability = &report["capabilities"]["network_proxy"];
    let mut network_cause: Option<String> = None;
    let listed_hosts = match (&ctx.net_hosts, ctx.list_use) {
        (
            Some(crate::cli_sandbox_net::HostListView {
                state: crate::cli_sandbox_net::HostListState::Loaded(hosts),
                ..
            }),
            ListUse::NoSession | ListUse::Read,
        ) => hosts.len(),
        _ => 0,
    };
    if capability["available"] == false
        && (ctx.session_hosts > 0 || listed_hosts > 0)
        && let Some((code, detail)) = error_of(capability)
    {
        // The error text is fixed (it can reach the model); the stored cause is shown only
        // here, to the user at the terminal.
        network_cause = capability["cause"]
            .as_str()
            .filter(|c| !c.is_empty())
            .map(str::to_owned);
        problems.push(Problem {
            area: "Network support",
            code,
            detail,
            note: Some(
                "A process that uses approved hosts refuses every sandboxed process start while this stands. Start it with --net-off to work without them.",
            ),
        });
    }
    // The receipt exists while a run is active: that is no problem, and no recovery applies.
    if ctx.receipt_exists && ctx.run_active != Some(true) {
        problems.push(Problem {
            area: "Cleanup",
            code: "cleanup_required".into(),
            detail: "A crash receipt from an unfinished run is present.".into(),
            note: ctx.run_active.is_none().then_some(
                "A sandbox run may still be active right now (the receipt exists while one runs); that could not be checked. If one is, wait for it to finish, then run `ww sandbox doctor` again. Otherwise:",
            ),
        });
    }

    let mut out = String::new();
    out.push_str(if ready && problems.is_empty() {
        "Sandbox: ready\n"
    } else if ready {
        "Sandbox: ready, with open issues\n"
    } else {
        "Sandbox: process tools are NOT available\n"
    });
    out.push_str(&format!(
        "\nProfile\n  {}\n",
        profile_label(backend, &ctx.platform)
    ));

    out.push_str("\nFiles\n");
    if ready || files["available"] == true {
        out.push_str(
            "  Programs can write only in the workspace and their private temp folder.\n  Everything else is blocked.\n",
        );
    } else {
        out.push_str("  Not checked: workspace files could not be verified.\n");
    }

    out.push_str("\nNetwork\n");
    if ready {
        let text = match network_state(contract) {
            NetworkState::Blocked => "  Blocked for programs started by the agent.\n".to_owned(),
            NetworkState::Open => "  NOT blocked by this profile.\n".to_owned(),
            NetworkState::Unknown => {
                "  Unknown: the report does not say whether network access is blocked.\n".to_owned()
            }
            NetworkState::Proxy(hosts) => format!(
                "  Network: only approved hosts through the local proxy ({hosts} {} approved).\n  Everything else stays blocked.\n",
                if hosts == 1 { "host" } else { "hosts" }
            ),
        };
        out.push_str(&text);
        // Whether this sandbox can serve approved hosts at all (the report key is absent in
        // reports of older versions: then nothing is said).
        match capability["available"].as_bool() {
            Some(true) => out.push_str("  This sandbox can serve approved hosts.\n"),
            Some(false) => out.push_str(
                "  This sandbox cannot serve approved hosts: a process that uses some refuses every sandboxed start.\n",
            ),
            None => {}
        }
        let blocked = network_state(contract) == NetworkState::Blocked;
        // The hosts of the user list, when the list was read and holds some.
        let listed = match &ctx.net_hosts {
            Some(crate::cli_sandbox_net::HostListView {
                state: crate::cli_sandbox_net::HostListState::Loaded(hosts),
                ..
            }) => hosts.len(),
            _ => 0,
        };
        if blocked && listed > 0 && ctx.list_use == ListUse::NoSession {
            // This check starts no session, so it counts none of the list's hosts; saying
            // "none is approved yet" would contradict the list shown below.
            out.push_str(&format!(
                "  This check runs without the user host list, so it counts no approved host. `ww run`, `ww tui`, `ww resume` and `ww rpc --net-user-hosts` add the {listed} {} of that list (see Network approvals below).\n",
                if listed == 1 { "host" } else { "hosts" }
            ));
        } else if contract["network_proxy"].is_object()
            && blocked
            && !matches!(ctx.list_use, ListUse::NotRead(_))
        {
            out.push_str(
                "  A local proxy is set up for approved hosts (git, pip), but none is approved yet.\n  Approve one for every project with: ww sandbox net allow --global <host>\n  or for one run only with: ww run --net-allow <host> / ww tui --net-allow <host>\n",
            );
        }
    } else {
        out.push_str("  Not checked until the sandbox works. Process tools stay off.\n");
    }

    out.push_str(
        "\nNetwork approvals\n  Hosts are reachable only when approved. Two routes:\n    This run only:      ww run --net-allow <host> or ww tui --net-allow <host> (also --net-preset <name>; nothing is stored)\n    Every project:      ww sandbox net allow --global <host> (stored in the user host list; asks you to confirm)\n",
    );
    if let Some(view) = &ctx.net_hosts {
        out.push_str(&view.text(werk_worker::now_ms(), ctx.list_use));
    }

    out.push_str("\nProcesses and limits\n");
    let processes = contract["effective_process_limit"].as_u64();
    match limits_line(&report["resource_limits"], processes) {
        Some(line) => out.push_str(&format!("  {line}\n")),
        None => out.push_str("  No limits reported.\n"),
    }

    out.push_str("\nSetup\n");
    if let Some(manifest) = &ctx.manifest {
        out.push_str(&format!(
            "  Provisioned: {}\n  Manifest: {}\n  Unfinished-run receipt: {}\n",
            if ctx.manifest_exists { "yes" } else { "no" },
            manifest.display(),
            if ctx.receipt_exists {
                receipt_present_text(ctx.run_active)
            } else {
                "none"
            }
        ));
        for (folder, state, detail) in &ctx.attachments {
            out.push_str(&format!(
                "  Attached folder: {} - {state}{}\n",
                folder.display(),
                if state == "attached" {
                    String::new()
                } else {
                    format!(" ({detail})")
                }
            ));
        }
        for (folder, paths) in &ctx.sandbox_owned_metadata {
            out.push_str(&format!(
                "  Attached folder {}: repository metadata made by the sandbox (left as it is; review it before trusting it):\n",
                folder.display()
            ));
            for path in paths {
                out.push_str(&format!("    {path}\n"));
            }
        }
        if ctx.git_trust.every && !ctx.attachments.is_empty() {
            out.push_str("  Warning: your git config trusts every folder (`safe.directory = *`), so repositories the sandbox made in attached folders are NOT inert for your git. Remove that entry (`git config --global --edit`, or the system config as administrator).\n");
        }
        if !ctx.git_trust.folders.is_empty() && !ctx.attachments.is_empty() {
            let named: Vec<String> = ctx
                .git_trust
                .folders
                .iter()
                .map(|f| f.display().to_string())
                .collect();
            out.push_str(&format!(
                "  Warning: your git config trusts attached folders by name (`safe.directory`): {}. Repositories the sandbox made there are NOT inert for your git. Remove those entries (`git config --global --edit`, or the system config as administrator).\n",
                named.join(", ")
            ));
        }
    } else if let Some(workspace) = &ctx.outside_tree_workspace {
        out.push_str(&format!(
            "  Active here: single-process profile.\n  The process tree profile is set up only for {}.\n  To use it, run ww with --workspace \"{}\"{}, or pass --native-sandbox-config.\n",
            provisioned_scope(workspace, &ctx.outside_tree_attached),
            workspace.display(),
            if ctx.outside_tree_attached.is_empty() {
                ""
            } else {
                " or from an attached folder"
            }
        ));
    } else if backend == "bubblewrap-tree" {
        out.push_str(
            "  Linux process tree: one systemd user scope per run (nothing stays installed).
  The toolchain is mounted read-only; its path is in the host sandbox configuration.
",
        );
    } else if backend == "seatbelt-tree" {
        out.push_str(
            "  macOS process tree: every run is a job with a Seatbelt fingerprint (nothing stays installed).
  The toolchain and developer directory paths are in the host sandbox configuration; `ww sandbox status` lists orphaned jobs.
",
        );
    } else if ctx.platform == "windows" {
        out.push_str(
            "  Single-process profile; no provisioning needed.\n  Process tree not configured (run `ww sandbox setup`, or see --native-sandbox-config).\n",
        );
    } else {
        out.push_str("  No provisioning needed on this system.\n");
    }

    if !problems.is_empty() {
        out.push_str("\nProblems\n");
        for problem in &problems {
            let guide = error_guide::guide(&problem.code);
            out.push_str(&format!(
                "  {}: {} [{}]\n",
                problem.area, guide.title, problem.code
            ));
            if let Some(note) = problem.note {
                out.push_str(&format!("    {note}\n"));
            }
            out.push_str(&format!("    Next step: {}\n", guide.next_step));
            // The stored cause of an unavailable network option (local only; the error text of
            // the failure rule is fixed because it can reach the model).
            if problem.area == "Network support"
                && let Some(cause) = &network_cause
            {
                out.push_str(&format!("    Cause: {cause}\n"));
            }
            if is_user_mismatch(&problem.detail) {
                out.push_str(&format!("    {USER_MISMATCH_HELP}\n"));
            }
            if verbose && !problem.detail.is_empty() {
                out.push_str(&format!("    Details: {}\n", problem.detail));
            }
        }
    }

    if verbose && contract.is_object() {
        out.push_str("\nDetails\n");
        for (label, key) in [
            ("Sandbox account", "account_sid"),
            ("App container", "appcontainer_sid"),
            ("Workspace", "workspace"),
            ("Private temp", "temporary"),
            ("Runner", "runner"),
            ("Network enforcement", "network_enforcement"),
        ] {
            if let Some(text) = contract[key].as_str() {
                out.push_str(&format!("  {label}: {text}\n"));
            }
        }
        if let Some(roots) = contract["toolchains"].as_array() {
            for root in roots.iter().filter_map(Value::as_str) {
                out.push_str(&format!("  Toolchain root: {root}\n"));
            }
        }
    }
    if !verbose {
        out.push_str("\nUse --verbose for identifiers or --json for the full report.\n");
    }
    out.truncate(out.trim_end().len());
    out.push('\n');
    out
}

/// One line for the approval prompt of process tools, from the prepared sandbox description
/// (`arguments.sandbox` of the approval request).
pub fn boundary_line(sandbox: &Value) -> Option<String> {
    let backend = sandbox["backend"].as_str()?;
    let who = match backend {
        "windows-account-job-tree" => "Runs as sandbox account",
        "windows-lpac-job" | "windows-lpac" => "Runs in a restricted app container",
        "bubblewrap" => "Runs in an isolated sandbox",
        "bubblewrap-tree" => "Runs in an isolated sandbox with a process-tree budget",
        "seatbelt-single-process" | "macos-seatbelt" => "Runs in a macOS sandbox",
        "seatbelt-tree" => "Runs in a macOS sandbox with a process-tree budget",
        _ => "Runs in the sandbox",
    };
    let mut parts = vec![who.to_string()];
    parts.push(match network_state(sandbox) {
        NetworkState::Blocked => "no network".to_owned(),
        NetworkState::Open => "network NOT blocked".to_owned(),
        NetworkState::Unknown => "network unknown".to_owned(),
        NetworkState::Proxy(hosts) => format!(
            "Network: only approved hosts through the local proxy ({hosts} {} approved)",
            if hosts == 1 { "host" } else { "hosts" }
        ),
    });
    let limits = &sandbox["limits"];
    if let Some(n) = sandbox["effective_process_limit"]
        .as_u64()
        .or_else(|| limit_u64(limits, "processes"))
    {
        parts.push(format!("max {n} {}", plural(n)));
    }
    if let Some(n) = limit_u64(limits, "memory_bytes") {
        parts.push(human_bytes(n));
    }
    if let Some(n) = limit_u64(limits, "timeout_ms") {
        parts.push(human_ms(n));
    }
    if sandbox["workspace_attached"] == true {
        // An attached project folder is the user's real checkout: say so plainly.
        let mut denied: Vec<String> = sandbox["workspace_denied_dirs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        denied.extend([".env*", "*.pem", "*.key"].map(String::from));
        parts.push(format!(
            "Can modify and delete files in this folder; denied: {} ...",
            denied.join(", ")
        ));
    }
    if backend != "windows-account-job-tree"
        && let Some(workspace) = outside_tree_workspace()
    {
        parts.push(format!(
            "single-process profile; the process tree is set up only for {}",
            provisioned_scope(&workspace, &outside_tree_attached())
        ));
    }
    Some(parts.join(crate::cli_console::sep()))
}

/// The lines both approval prompts (`ww run` and the TUI) print above the request JSON: the
/// boundary line (from `description["arguments"]["sandbox"]`) and the reachable-hosts block,
/// joined by a newline. `None` when neither exists. The one place that decides what they show.
pub fn approval_prompt_lines(description: &Value) -> Option<String> {
    let parts: Vec<String> = [
        boundary_line(&description["arguments"]["sandbox"]),
        reachable_hosts_text(description),
    ]
    .into_iter()
    .flatten()
    .collect();
    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// The reachable hosts of a networked process for the approval dialog (design 3.5, D4-6): one
/// header line and one line per host with where it came from. Hosts come only from
/// `description["reachable_hosts"]` of the approval request (not the doctor's `network_hosts`);
/// the request can come from a stored session, so an entry that is no object with a plain
/// string `host`, or whose host is not a canonical allowlist entry
/// ([`crate::net_proxy::is_canonical_entry`]: lower-case, with port, no control or format
/// characters), is skipped, and `from` values that are not known origins add no label.
/// At most 20 hosts are listed; the rest is counted. `None` when there is nothing to list.
pub fn reachable_hosts_text(description: &Value) -> Option<String> {
    const MAX_LISTED: usize = 20;
    let entries: Vec<(&str, Vec<&'static str>)> = description["reachable_hosts"]
        .as_array()?
        .iter()
        .filter_map(|entry| {
            let host = entry.get("host")?.as_str()?;
            if !crate::net_proxy::is_canonical_entry(host) {
                return None;
            }
            let labels = entry
                .get("from")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|origin| match origin.as_str()? {
                    "user_list" => Some("your user list (every project)"),
                    "this_process" => Some("this process (--net-allow, --net-preset or --grants)"),
                    "session_policy" => Some("the session policy"),
                    _ => None,
                })
                .collect();
            Some((host, labels))
        })
        .collect();
    if entries.is_empty() {
        return None;
    }
    let listed = &entries[..entries.len().min(MAX_LISTED)];
    let width = listed
        .iter()
        .map(|(host, _)| host.chars().count())
        .max()
        .unwrap_or(0);
    let mut text = String::from("Reachable hosts (only these, through the local proxy):");
    for (host, labels) in listed {
        let line = format!("  {host:<width$}  {}", labels.join(" + "));
        text.push('\n');
        text.push_str(line.trim_end());
    }
    if entries.len() > MAX_LISTED {
        text.push_str(&format!(
            "\n  ... and {} more (see the JSON below)",
            entries.len() - MAX_LISTED
        ));
    }
    Some(text)
}

/// The failed tool's own message (`data.message`: for example the busy proxy port of
/// `network_range_busy`), cleaned for the console and bounded. It can carry text that came from
/// outside (paths, OS errors), so control and format characters are removed first.
pub fn tool_error_detail(data: &Value) -> Option<String> {
    const MAX: usize = 400;
    let text = crate::cli_sandbox_fetch::clean_text(data.get("message")?.as_str()?);
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() {
        return None;
    }
    Some(if text.chars().count() > MAX {
        format!("{}...", text.chars().take(MAX).collect::<String>())
    } else {
        text
    })
}

/// One line for `data.sandbox_receipt` (schema 1). Unknown schemas and missing receipts
/// render nothing; absent optional fields are omitted.
pub fn receipt_line(data: &Value) -> Option<String> {
    let mut line = receipt_line_with(data, &werk_worker::runtime::network_notes::lookup)?;
    // Host-side notes of the launch scan of an attached folder (looked up locally by id).
    for note in data["attach_note"]
        .as_str()
        .and_then(werk_worker::runtime::attach_notes::lookup)
        .unwrap_or_default()
    {
        line.push_str("\n  ");
        line.push_str(&note);
    }
    Some(line)
}

/// [`receipt_line`] with the local lookup of denied hosts injected (tests).
fn receipt_line_with(
    data: &Value,
    denied_hosts: &dyn Fn(&str) -> Option<Vec<werk_worker::runtime::network_notes::NoteHost>>,
) -> Option<String> {
    let receipt = data.get("sandbox_receipt")?;
    if receipt["schema"] != 1 {
        return None;
    }
    let backend = match receipt["backend"].as_str()? {
        "windows-account-job-tree" => "process tree".to_string(),
        "windows-lpac-job" | "windows-lpac" => "app container".into(),
        "bubblewrap" => "bubblewrap".into(),
        "bubblewrap-tree" => "process tree".into(),
        "seatbelt-single-process" | "macos-seatbelt" => "macOS sandbox".into(),
        "seatbelt-tree" => "process tree".into(),
        other => other.into(),
    };
    let mut parts = vec![backend];
    if let Some(ms) = receipt["duration_ms"].as_u64() {
        parts.push(human_ms(ms));
    }
    let limit = match receipt["limit"].as_str() {
        Some("process") => Some("process limit"),
        Some("memory") => Some("memory limit"),
        Some("cpu") => Some("CPU time limit"),
        Some("output") => Some("output limit"),
        _ => None,
    };
    match (receipt["exit_class"].as_str(), limit) {
        (_, Some(limit)) => parts.push(format!("stopped at {limit}")),
        (Some("zero"), _) => parts.push("exit 0".into()),
        (Some("nonzero"), _) => parts.push("non-zero exit".into()),
        (Some("timeout"), _) => parts.push("timed out".into()),
        (Some("cancelled"), _) => parts.push("cancelled".into()),
        (Some("start_failed"), _) => parts.push("could not start".into()),
        _ => {}
    }
    if let Some(n) = receipt["total_processes"].as_u64() {
        parts.push(format!(
            "{n} {}",
            if n == 1 { "process" } else { "processes" }
        ));
    }
    match receipt["cleanup_confirmed"].as_bool() {
        Some(true) => parts.push("cleaned up".into()),
        Some(false) => parts.push("cleanup not confirmed".into()),
        None => {}
    }
    let hosts = data["net_note"]
        .as_str()
        .and_then(denied_hosts)
        .unwrap_or_default();
    if let Some(part) = network_part(data, &hosts) {
        parts.push(part);
    }
    let mut line = format!("sandbox: {}", parts.join(crate::cli_console::sep()));
    for note in network_notes(&hosts) {
        line.push_str("\n  ");
        line.push_str(&note);
    }
    Some(line)
}

/// Denied host names listed in a receipt.
const MAX_DENIED_SHOWN: usize = 16;

/// `network: N allowed · M denied hosts`, only for a run that was offered the proxy. M counts
/// the distinct denied hosts when the local list is present. Without the list the receipt only
/// has a count of denied connections (a denial the proxy could not attribute to a host, such as
/// a request without the run's proxy credentials, is counted but never named, and the local list
/// is lost with the process), so the line then says so instead of claiming hosts.
fn network_part(
    data: &Value,
    hosts: &[werk_worker::runtime::network_notes::NoteHost],
) -> Option<String> {
    let network = data["sandbox_receipt"].get("network")?;
    let allowed = network["allowed_connections"].as_u64()?;
    let denied = if hosts.is_empty() {
        let connections = network["denied_connections"].as_u64()?;
        if connections > 0 {
            return Some(format!(
                "network: {allowed} allowed{}{connections} denied {} (host names not recorded)",
                crate::cli_console::sep(),
                if connections == 1 {
                    "connection"
                } else {
                    "connections"
                }
            ));
        }
        connections
    } else {
        hosts.len() as u64
    };
    Some(format!(
        "network: {allowed} allowed{}{denied} denied {}",
        crate::cli_console::sep(),
        if denied == 1 { "host" } else { "hosts" }
    ))
}

/// Local-only lines below the receipt: which hosts were denied (names stay on this machine,
/// never in metrics) with the way to approve them.
fn network_notes(hosts: &[werk_worker::runtime::network_notes::NoteHost]) -> Vec<String> {
    let mut notes = Vec::new();
    if !hosts.is_empty() {
        // The names come from the sandbox: at most 16 are shown, each already sanitised.
        let shown = &hosts[..hosts.len().min(MAX_DENIED_SHOWN)];
        let mut list = shown
            .iter()
            .map(|h| h.text.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if hosts.len() > shown.len() {
            list.push_str(&format!(" and {} more", hosts.len() - shown.len()));
        }
        notes.push(format!(
            "denied hosts (requested by the sandbox, not verified): {list}"
        ));
        // The names come from the code in the sandbox, so none of them is ever offered as a
        // ready-to-paste approval for every project. Only a host that survived sanitising
        // unchanged is offered, and only with the route that ends with the process.
        let mut exact = shown.iter().filter(|h| h.exact).peekable();
        if exact.peek().is_some() {
            notes.push(
                "to allow one for this run only, start it again with --net-allow (nothing is stored):"
                    .to_owned(),
            );
            notes.extend(exact.map(|h| format!("  `ww run --net-allow {}`", h.text)));
        }
        notes.push(
            "to approve hosts for every project, see `ww sandbox net allow --global` (check each name first: programs in the sandbox can send data to an approved host)"
                .to_owned(),
        );
    }
    notes
}

/// Create `path`, which must not exist, with `bytes`. The target itself is opened with
/// create-new (an existing file, whatever it is, is refused and left untouched); if writing it
/// fails, only the file this call just created is removed again, so no partial report is left.
#[cfg(windows)]
fn write_new_file(path: &Path, bytes: &[u8]) -> werk_worker::Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                werk_worker::WorkerError::new(
                    "audit_out_exists",
                    format!("{} already exists", path.display()),
                )
            } else {
                werk_worker::WorkerError::from(error)
            }
        })?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    written.map_err(|error| {
        let _ = std::fs::remove_file(path);
        werk_worker::WorkerError::from(error)
    })
}
/// `ww sandbox doctor --audit`: what the sandbox payload could write on this host, measured with
/// its real token. Read-only; the only file ever written is the JSON report given by `--out`,
/// and an existing file is never replaced.
pub fn audit(
    provisioning: Option<PathBuf>,
    json: bool,
    out: Option<&Path>,
) -> werk_worker::Result<()> {
    #[cfg(not(windows))]
    {
        let _ = (provisioning, json, out);
        Err(werk_worker::WorkerError::new(
            "audit_unsupported",
            "The audit measures the Windows process-tree sandbox",
        ))
    }
    #[cfg(windows)]
    {
        let provisioning = provisioning.ok_or_else(|| {
            werk_worker::WorkerError::new(
                "sandbox_unavailable",
                "No Windows process-tree sandbox is set up for this user",
            )
        })?;
        let report = werk_worker::runtime::windows_audit::audit(
            &provisioning,
            werk_worker::sandbox_audit::Limits::default(),
        )?;
        let value = report.to_json();
        if let Some(path) = out {
            write_new_file(path, serde_json::to_string_pretty(&value)?.as_bytes())?;
        }
        if json {
            println!("{}", serde_json::to_string_pretty(&value)?);
        } else {
            print!("{}", report.render());
            if let Some(path) = out {
                println!("Report written to {}.", path.display());
            }
        }
        Ok(())
    }
}

/// Run the doctor and render the summary; used by the CLI and the TUI.
pub async fn summary(sandbox: &Sandbox, verbose: bool, list_use: ListUse) -> (String, bool) {
    let ctx = context_for_blocking(sandbox, list_use).await;
    match sandbox.doctor().await {
        Ok(report) => (
            render_doctor(&report, &ctx, verbose),
            process_available(&report),
        ),
        Err(error) => (
            format!(
                "Sandbox check could not run.\n{}\n",
                error_guide::render_error(&error)
            ),
            false,
        ),
    }
}

#[derive(Default)]
struct PanelState {
    generation: u64,
    attention: bool,
    started: bool,
    text: String,
    finished: Option<Instant>,
}

/// Sandbox summary for the settings panel: computed once per open (and on request) on a
/// background task, never per frame.
#[derive(Clone)]
pub struct SandboxPanel {
    state: Arc<Mutex<PanelState>>,
}
impl Default for SandboxPanel {
    fn default() -> Self {
        Self {
            state: Arc::new(Mutex::new(PanelState::default())),
        }
    }
}
impl SandboxPanel {
    /// Forget the last result; the next `view()` call checks again.
    pub fn refresh(&self) {
        // A task still running carries the old generation and its result is dropped.
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *state = PanelState {
            generation: state.generation + 1,
            ..Default::default()
        };
    }

    /// Current state; starts the background check on first use.
    pub fn view(&self) -> PanelView {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.started {
            state.started = true;
            let generation = state.generation;
            let shared = self.state.clone();
            match tokio::runtime::Handle::try_current() {
                Ok(handle) => {
                    handle.spawn(async move {
                        let (text, available) =
                            summary(&host_sandbox(), false, host_list_use()).await;
                        let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
                        if state.generation == generation && state.finished.is_none() {
                            state.attention = !available || text.contains("\nProblems\n");
                            state.text = text;
                            state.finished = Some(Instant::now());
                        }
                    });
                }
                Err(_) => {
                    state.text = "Sandbox check unavailable here.".into();
                    state.attention = true;
                    state.finished = Some(Instant::now());
                }
            }
        }
        match state.finished {
            Some(at) => PanelView {
                word: if state.attention {
                    "needs attention"
                } else {
                    "ready"
                },
                attention: state.attention,
                age: Some(human_ms(at.elapsed().as_millis() as u64 / 1000 * 1000)),
                body: state.text.trim_end().to_string(),
            },
            None => PanelView {
                word: if crate::cli_console::ellipsis() == "..." {
                    "checking..."
                } else {
                    "checking…"
                },
                attention: false,
                age: None,
                body: "Checking the sandbox. This may start a small test program.".into(),
            },
        }
    }
}

/// What the Sandbox tab shows.
pub struct PanelView {
    pub word: &'static str,
    pub attention: bool,
    pub age: Option<String>,
    pub body: String,
}
impl PanelView {
    /// Header line: title, status word and check age.
    pub fn header(&self) -> String {
        match &self.age {
            Some(age) => format!(
                "Sandbox{sep}{}{sep}checked {age} ago",
                self.word,
                sep = crate::cli_console::sep()
            ),
            None => format!("Sandbox{}{}", crate::cli_console::sep(), self.word),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[cfg(windows)]
    #[test]
    fn the_audit_report_file_is_created_whole_and_never_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.json");
        write_new_file(&path, b"{\"a\":1}").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":1}");
        // A pre-existing target is refused and left untouched.
        let error = write_new_file(&path, b"other").unwrap_err();
        assert_eq!(error.code, "audit_out_exists");
        assert_eq!(std::fs::read(&path).unwrap(), b"{\"a\":1}");
        // A look-alike temporary name is never touched either (no temp files are used).
        let foreign = dir
            .path()
            .join(format!("fresh.json.{}.partial", std::process::id()));
        std::fs::write(&foreign, b"foreign").unwrap();
        write_new_file(&dir.path().join("fresh.json"), b"x").unwrap();
        assert_eq!(std::fs::read(&foreign).unwrap(), b"foreign");
        // A path that cannot be created (missing folder, or a folder in the way) leaves nothing.
        assert!(write_new_file(&dir.path().join("nope").join("audit.json"), b"x").is_err());
        std::fs::create_dir(dir.path().join("a-folder")).unwrap();
        assert!(write_new_file(&dir.path().join("a-folder"), b"x").is_err());
        assert!(dir.path().join("a-folder").is_dir());
        let mut names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "a-folder".to_string(),
                "audit.json".to_string(),
                format!("fresh.json.{}.partial", std::process::id()),
                "fresh.json".to_string()
            ]
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
        );
    }
    fn ctx(platform: &str) -> DoctorContext {
        DoctorContext {
            platform: platform.into(),
            ..Default::default()
        }
    }
    fn limits() -> Value {
        json!({"timeout_ms":600000,"memory_bytes":8589934592u64,"cpu_seconds":300,
            "processes":64,"output_bytes":1048576})
    }
    fn tree_report() -> Value {
        json!({"schema_version":2,"capabilities":{
            "files":{"implemented":true,"available":true,"probe_verified":true},
            "process":{"implemented":true,"available":true,"probe_verified":true,
                "contract":{"backend":"windows-account-job-tree","network":false,
                    "effective_process_limit":64,"account_sid":"S-1-5-21-1",
                    "appcontainer_sid":"S-1-15-2-1","workspace":"C:\\w"}}},
            "resource_limits":limits()})
    }

    #[test]
    fn doctor_summary_for_ready_process_tree() {
        let ctx = DoctorContext {
            platform: "windows".into(),
            manifest: Some(PathBuf::from("C:\\prov\\manifest.json")),
            manifest_exists: true,
            receipt_exists: false,
            ..Default::default()
        };
        let text = render_doctor(&tree_report(), &ctx, false);
        let expected = "Sandbox: ready

Profile
  Windows process tree (dedicated sandbox account; a whole program tree per run)

Files
  Programs can write only in the workspace and their private temp folder.
  Everything else is blocked.

Network
  Blocked for programs started by the agent.

Network approvals
  Hosts are reachable only when approved. Two routes:
    This run only:      ww run --net-allow <host> or ww tui --net-allow <host> (also --net-preset <name>; nothing is stored)
    Every project:      ww sandbox net allow --global <host> (stored in the user host list; asks you to confirm)

Processes and limits
  up to 64 processes, 8 GiB memory, 5 min CPU time, 10 min wall time, 1 MiB output per stream

Setup
  Provisioned: yes
  Manifest: C:\\prov\\manifest.json
  Unfinished-run receipt: none

Use --verbose for identifiers or --json for the full report.
";
        assert_eq!(text, expected);
        assert!(!text.contains("S-1-5"));
        assert!(render_doctor(&tree_report(), &ctx, true).contains("S-1-5-21-1"));
    }

    #[test]
    fn doctor_names_the_active_profile_outside_the_provisioned_workspace() {
        let report = json!({"schema_version":2,"capabilities":{
            "files":{"available":true},
            "process":{"implemented":true,"available":true,"probe_verified":true,
                "contract":{"backend":"windows-lpac-job","network":false}}},
            "resource_limits":limits()});
        let ctx = DoctorContext {
            platform: "windows".into(),
            outside_tree_workspace: Some(PathBuf::from(r"C:\ws\provisioned")),
            ..Default::default()
        };
        let text = render_doctor(&report, &ctx, false);
        assert!(
            text.contains("Active here: single-process profile."),
            "{text}"
        );
        assert!(
            text.contains(r#"--workspace "C:\ws\provisioned""#),
            "{text}"
        );
    }

    #[test]
    fn doctor_names_the_attached_folders_of_the_other_profile() {
        let report = json!({"schema_version":2,"capabilities":{
            "files":{"available":true},
            "process":{"implemented":true,"available":true,"probe_verified":true,
                "contract":{"backend":"windows-lpac-job","network":false}}},
            "resource_limits":limits()});
        let mut ctx = DoctorContext {
            platform: "windows".into(),
            outside_tree_workspace: Some(PathBuf::from(r"C:\ws\provisioned")),
            outside_tree_attached: vec![PathBuf::from(r"C:\Temp\proj")],
            ..Default::default()
        };
        let text = render_doctor(&report, &ctx, false);
        assert!(
            text.contains(
                r"set up only for C:\ws\provisioned and 1 attached folder: C:\Temp\proj."
            ),
            "{text}"
        );
        ctx.outside_tree_attached.push(PathBuf::from(r"D:\other"));
        let text = render_doctor(&report, &ctx, false);
        assert!(
            text.contains(r"and 2 attached folders: C:\Temp\proj, D:\other."),
            "{text}"
        );
        assert_eq!(provisioned_scope(Path::new(r"C:\ws"), &[]), r"C:\ws");
        assert!(
            text.contains(
                r#"run ww with --workspace "C:\ws\provisioned" or from an attached folder, or pass --native-sandbox-config."#
            ),
            "{text}"
        );
        // One line names at most two folders and counts the rest.
        let three = [r"C:\a", r"C:\b", r"C:\c"].map(PathBuf::from);
        assert_eq!(
            provisioned_scope(Path::new(r"C:\ws"), &three),
            r"C:\ws and 3 attached folders: C:\a, C:\b and 1 more"
        );
        // Only folders a run could use are named.
        let listed = [
            (
                PathBuf::from(r"C:\ok"),
                "attached".to_owned(),
                String::new(),
            ),
            (
                PathBuf::from(r"C:\drift"),
                "drift".to_owned(),
                String::new(),
            ),
            (
                PathBuf::from(r"C:\pending"),
                "journal pending".to_owned(),
                String::new(),
            ),
        ];
        assert_eq!(usable_attachments(&listed), [PathBuf::from(r"C:\ok")]);
    }

    #[test]
    fn doctor_explains_a_user_mismatch_with_the_next_step() {
        let report = json!({"schema_version":2,"capabilities":{
            "files":{"available":true},
            "process":{"implemented":true,"available":false,"probe_verified":false,
                "error":{"code":"sandbox_unavailable",
                    "message":"Provisioning belongs to a different Windows user"}}},
            "resource_limits":limits()});
        let text = render_doctor(&report, &ctx("windows"), false);
        assert!(text.contains("sign-in session of that user"), "{text}");
        assert!(
            text.contains("`ww sandbox remove` and then `ww sandbox setup`"),
            "{text}"
        );
        assert!(is_user_mismatch("x: different Windows user"));
        assert!(!is_user_mismatch("other"));
    }

    #[test]
    fn doctor_explains_an_older_provisioning_with_the_reprovision_step() {
        let report = json!({"schema_version":2,"capabilities":{
            "files":{"available":true},
            "process":{"implemented":true,"available":false,"probe_verified":false,
                "error":{"code":"sandbox_reprovision_required",
                    "message":"The sandbox was set up by an older version"}}},
            "resource_limits":limits()});
        let text = render_doctor(&report, &ctx("windows"), false);
        assert!(text.contains("Sandbox must be set up again"), "{text}");
        assert!(text.contains("[sandbox_reprovision_required]"), "{text}");
        assert!(text.contains("ww sandbox remove"), "{text}");
        assert!(text.contains("ww sandbox setup"), "{text}");
    }

    #[test]
    fn doctor_summary_lists_problems_with_next_steps() {
        let report = json!({"schema_version":2,"capabilities":{
            "files":{"available":true},
            "process":{"implemented":true,"available":false,"probe_verified":false,
                "error":{"code":"sandbox_unavailable","message":"no bwrap"}}},
            "resource_limits":limits()});
        let text = render_doctor(&report, &ctx("linux"), false);
        assert!(text.starts_with("Sandbox: process tools are NOT available\n"));
        assert!(text.contains("Linux bubblewrap (not running)"));
        assert!(text.contains("Problems\n  Processes: Sandbox not available [sandbox_unavailable]\n    Next step: Run `ww sandbox status`"));
        assert!(!text.contains("no bwrap"));
        assert!(render_doctor(&report, &ctx("linux"), true).contains("Details: no bwrap"));
    }

    #[test]
    fn doctor_summary_reports_crash_receipt() {
        let ctx = DoctorContext {
            platform: "windows".into(),
            manifest: Some(PathBuf::from("C:\\prov\\manifest.json")),
            manifest_exists: true,
            receipt_exists: true,
            run_active: Some(false),
            ..Default::default()
        };
        let text = render_doctor(&tree_report(), &ctx, false);
        assert!(text.starts_with("Sandbox: ready, with open issues\n"));
        assert!(text.contains("Unfinished-run receipt: PRESENT (blocks new runs)"));
        assert!(text.contains("Cleanup: Cleanup required first [cleanup_required]"));
        assert!(text.contains("`ww sandbox remove`"));
    }

    fn receipt_ctx(run_active: Option<bool>) -> DoctorContext {
        DoctorContext {
            platform: "windows".into(),
            manifest: Some(PathBuf::from("C:\\prov\\manifest.json")),
            manifest_exists: true,
            receipt_exists: true,
            run_active,
            ..Default::default()
        }
    }

    #[test]
    fn doctor_tells_an_active_run_from_a_crashed_one() {
        // Active: nothing to fix, no recovery advice.
        let text = render_doctor(&tree_report(), &receipt_ctx(Some(true)), false);
        assert!(text.starts_with("Sandbox: ready\n"), "{text}");
        assert!(
            text.contains("Unfinished-run receipt: present (a sandbox run is active right now; it is removed when the run ends)"),
            "{text}"
        );
        assert!(
            !text.contains("Problems") && !text.contains("Cleanup"),
            "{text}"
        );
        assert!(
            !text.contains("ww sandbox remove") && !text.contains("PRESENT"),
            "{text}"
        );
        // Unknown: the receipt is reported, a run may still be active, then the advice.
        let text = render_doctor(&tree_report(), &receipt_ctx(None), false);
        assert!(
            text.starts_with("Sandbox: ready, with open issues\n"),
            "{text}"
        );
        assert!(text.contains("Unfinished-run receipt: PRESENT"), "{text}");
        assert!(
            text.contains("A sandbox run may still be active right now"),
            "{text}"
        );
        assert!(
            text.contains("wait for it to finish, then run `ww sandbox doctor` again"),
            "{text}"
        );
        assert!(
            text.find("may still be active").unwrap() < text.find("Next step").unwrap(),
            "{text}"
        );
        assert!(text.contains("`ww sandbox remove`"), "{text}");
        // Not active: today's wording.
        let text = render_doctor(&tree_report(), &receipt_ctx(Some(false)), false);
        assert!(
            text.contains("Unfinished-run receipt: PRESENT (blocks new runs)"),
            "{text}"
        );
        assert!(!text.contains("may still be active"), "{text}");
    }

    #[test]
    fn receipt_texts_follow_the_run_state() {
        assert!(receipt_present_text(Some(true)).starts_with("present (a sandbox run is active"));
        assert_eq!(
            receipt_present_text(Some(false)),
            "PRESENT (blocks new runs)"
        );
        assert!(receipt_present_text(None).contains("could not be checked"));
        assert!(receipt_next_step(Some(true)).is_none());
        assert!(
            receipt_next_step(Some(false))
                .unwrap()
                .contains("did not finish cleanly")
        );
        assert!(
            receipt_next_step(None)
                .unwrap()
                .contains("wait for it to finish")
        );
        assert!(run_active_refusal("attach").contains("`sandbox_busy`"));
    }

    fn hosts_description(hosts: Value) -> Value {
        json!({"tool": "process.run", "reachable_hosts": hosts})
    }

    #[test]
    fn the_approval_lists_each_host_with_its_origins() {
        let text = reachable_hosts_text(&hosts_description(json!([
            {"host": "github.com:443", "from": ["user_list"]},
            {"host": "index.crates.io:443", "from": ["this_process"]},
            {"host": "a.example:8443", "from": ["session_policy"]},
            {"host": "b.example:443", "from": ["user_list", "this_process", "session_policy"]},
        ])))
        .unwrap();
        assert_eq!(
            text,
            "Reachable hosts (only these, through the local proxy):\n  \
             github.com:443       your user list (every project)\n  \
             index.crates.io:443  this process (--net-allow, --net-preset or --grants)\n  \
             a.example:8443       the session policy\n  \
             b.example:443        your user list (every project) + this process \
             (--net-allow, --net-preset or --grants) + the session policy"
        );
    }

    #[test]
    fn at_most_twenty_hosts_are_listed_then_a_count() {
        let hosts: Vec<Value> = (0..23)
            .map(|n| json!({"host": format!("h{n:02}.example:443"), "from": ["user_list"]}))
            .collect();
        let text = reachable_hosts_text(&hosts_description(Value::Array(hosts))).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1 + 20 + 1, "{text}");
        assert!(lines[20].contains("h19.example:443"));
        assert_eq!(lines[21], "  ... and 3 more (see the JSON below)");
        // Exactly twenty: no count line.
        let hosts: Vec<Value> = (0..20)
            .map(|n| json!({"host": format!("h{n:02}.example:443"), "from": ["user_list"]}))
            .collect();
        let text = reachable_hosts_text(&hosts_description(Value::Array(hosts))).unwrap();
        assert!(!text.contains("more"), "{text}");
    }

    /// An approval request as the engine builds it: `arguments.sandbox` and, for a proxy, the
    /// reachable hosts.
    fn request_description(sandbox: Value, hosts: Option<Value>) -> Value {
        let mut description = json!({"tool": "process.run", "arguments": {"sandbox": sandbox}});
        if let Some(hosts) = hosts {
            description["reachable_hosts"] = hosts;
        }
        description
    }

    /// Both approval prompts (`ww run` and the TUI) print this text above the JSON.
    #[test]
    fn the_approval_prompt_lines_hold_the_boundary_and_the_reachable_hosts() {
        let sandbox = json!({"backend":"windows-account-job-tree","network":"proxy",
            "network_proxy":{"hosts":2},"effective_process_limit":8,"limits":{"processes":8}});
        let description = request_description(
            sandbox.clone(),
            Some(json!([
                {"host": "a.example:443", "from": ["user_list"]},
                {"host": "b.example:8443", "from": ["this_process"]},
            ])),
        );
        let text = approval_prompt_lines(&description).unwrap();
        let boundary = boundary_line(&sandbox).unwrap();
        let hosts = reachable_hosts_text(&description).unwrap();
        assert_eq!(text, format!("{boundary}\n{hosts}"));
        assert!(text.contains("(2 hosts approved)"), "{text}");
        assert!(text.contains("  a.example:443"), "{text}");
    }

    #[test]
    fn an_offline_approval_has_only_the_boundary_line() {
        let sandbox = json!({"backend":"windows-account-job-tree","network":false,
            "effective_process_limit":8,"limits":{"processes":8}});
        let description = request_description(sandbox.clone(), None);
        assert_eq!(approval_prompt_lines(&description), boundary_line(&sandbox));
        assert!(
            !approval_prompt_lines(&description)
                .unwrap()
                .contains("Reachable hosts")
        );
        // Neither a boundary nor hosts: nothing to print.
        assert_eq!(approval_prompt_lines(&json!({"tool": "files.read"})), None);
    }

    #[test]
    fn only_canonical_host_entries_are_listed() {
        let text = reachable_hosts_text(&hosts_description(json!([
            {"host": "a.example:443", "from": ["user_list"]},
            {"host": "[::1]:443", "from": ["user_list"]},
            {"host": "A.example:443", "from": ["user_list"]},
            {"host": "a.example", "from": ["user_list"]},
            {"host": "a.example:443\u{202e}", "from": ["user_list"]},
            {"host": "a\u{7}.example:443", "from": ["user_list"]},
            {"host": " a.example:443", "from": ["user_list"]},
            {"host": "a.example:0443", "from": ["user_list"]},
        ])))
        .unwrap();
        assert_eq!(
            text,
            "Reachable hosts (only these, through the local proxy):\n  \
             a.example:443  your user list (every project)\n  \
             [::1]:443      your user list (every project)"
        );
        // Nothing canonical: no block.
        let none = hosts_description(json!([{"host": "A.example:443"}, {"host": "a.example"}]));
        assert_eq!(reachable_hosts_text(&none), None);
    }

    #[test]
    fn malformed_network_hosts_are_skipped_without_a_panic() {
        // Entries that are no object with a plain string `host` are skipped; `from` values that
        // are not known strings add no label.
        let text = reachable_hosts_text(&hosts_description(json!([
            7,
            null,
            "bare",
            {"from": ["user_list"]},
            {"host": 5, "from": ["user_list"]},
            {"host": {"x": 1}},
            {"host": "bad\u{1b}[31m.example:443", "from": ["user_list"]},
            {"host": "ok.example:443", "from": [1, null, "user_list", "unknown"]},
            {"host": "bare-host.example:443"},
        ])))
        .unwrap();
        assert_eq!(
            text,
            "Reachable hosts (only these, through the local proxy):\n  \
             ok.example:443         your user list (every project)\n  \
             bare-host.example:443"
        );
        // Nothing usable, or not a list, or absent: no block at all.
        for description in [
            hosts_description(json!([1, "x", {}])),
            hosts_description(json!([])),
            hosts_description(json!("github.com:443")),
            hosts_description(json!({"host": "a:1"})),
            json!({"tool": "process.run"}),
            Value::Null,
        ] {
            assert_eq!(reachable_hosts_text(&description), None, "{description}");
        }
    }

    #[test]
    fn doctor_summary_for_unconfigured_windows_and_missing_manifest() {
        let text = render_doctor(&tree_report(), &ctx("windows"), false);
        assert!(text.contains("Process tree not configured"));
        let ctx = DoctorContext {
            platform: "windows".into(),
            manifest: Some(PathBuf::from("C:\\gone.json")),
            ..Default::default()
        };
        let text = render_doctor(&tree_report(), &ctx, false);
        assert!(text.contains("Provisioned: no"));
        assert!(text.contains("Setup: Sandbox not available"));
    }

    #[test]
    fn context_checks_receipt_next_to_manifest() {
        let dir = std::env::temp_dir().join(format!("ww_ctx_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = dir.join("manifest.json");
        let mut sandbox = Sandbox::default();
        sandbox.native.windows_process_tree =
            Some(werk_worker::runtime::WindowsProcessTreeConfig {
                provisioning: manifest.clone(),
            });
        let none = context_for(&sandbox, ListUse::NoSession);
        assert!(!none.manifest_exists && !none.receipt_exists);
        #[cfg(windows)]
        assert_eq!(none.run_active, Some(false));
        std::fs::write(&manifest, "{}").unwrap();
        std::fs::write(dir.join(RECEIPT_FILE), "{}").unwrap();
        let some = context_for(&sandbox, ListUse::NoSession);
        assert_eq!(some.list_use, ListUse::NoSession);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(some.manifest_exists && some.receipt_exists);
    }

    #[test]
    fn boundary_line_snapshot() {
        let desc = json!({"backend":"windows-account-job-tree","network":false,
            "effective_process_limit":64,"limits":limits()});
        assert_eq!(
            boundary_line(&desc).unwrap(),
            "Runs as sandbox account \u{b7} no network \u{b7} max 64 processes \u{b7} 8 GiB \u{b7} 10 min"
        );
        let lpac = json!({"backend":"windows-lpac-job","network":false,
            "limits":{"processes":1,"memory_bytes":1073741824u64,"timeout_ms":30000}});
        assert_eq!(
            boundary_line(&lpac).unwrap(),
            "Runs in a restricted app container \u{b7} no network \u{b7} max 1 process \u{b7} 1 GiB \u{b7} 30 s"
        );
        assert_eq!(boundary_line(&json!({})), None);
    }

    #[test]
    fn boundary_line_for_an_attached_folder_names_the_real_checkout() {
        let attached = json!({"backend":"windows-account-job-tree","network":false,
            "effective_process_limit":64,"limits":limits(),
            "workspace_attached":true,"workspace_denied_dirs":[".git",".github\\workflows"]});
        let line = boundary_line(&attached).unwrap();
        assert!(
            line.contains(
                "Can modify and delete files in this folder; denied: .git, .github\\workflows, .env*, *.pem, *.key ..."
            ),
            "{line}"
        );
        // The primary workspace line is unchanged.
        let primary = json!({"backend":"windows-account-job-tree","network":false,
            "effective_process_limit":64,"limits":limits()});
        assert!(!boundary_line(&primary).unwrap().contains("Can modify"));
    }

    #[test]
    fn doctor_lists_attached_folders_with_their_state() {
        let ctx = DoctorContext {
            platform: "windows".into(),
            manifest: Some(PathBuf::from("C:\\prov\\manifest.json")),
            manifest_exists: true,
            attachments: vec![
                (PathBuf::from("C:\\a"), "attached".into(), "verified".into()),
                (PathBuf::from("C:\\b"), "drift".into(), "lost access".into()),
                (
                    PathBuf::from("C:\\c"),
                    "journal pending".into(),
                    "unfinished".into(),
                ),
            ],
            ..Default::default()
        };
        let text = render_doctor(&tree_report(), &ctx, false);
        assert!(
            text.contains("Attached folder: C:\\a - attached\n"),
            "{text}"
        );
        assert!(text.contains("C:\\b - drift (lost access)"), "{text}");
        assert!(
            text.contains("C:\\c - journal pending (unfinished)"),
            "{text}"
        );
    }

    #[test]
    fn receipt_line_snapshots() {
        let ok = json!({"sandbox_receipt":{"schema":1,"backend":"windows-account-job-tree",
            "duration_ms":3100,"exit_class":"zero","total_processes":7,"cleanup_confirmed":true}});
        assert_eq!(
            receipt_line(&ok).unwrap(),
            "sandbox: process tree \u{b7} 3.1 s \u{b7} exit 0 \u{b7} 7 processes \u{b7} cleaned up"
        );
        let limited = json!({"sandbox_receipt":{"schema":1,"backend":"bubblewrap",
            "duration_ms":420,"exit_class":"nonzero","limit":"process","cleanup_confirmed":false}});
        assert_eq!(
            receipt_line(&limited).unwrap(),
            "sandbox: bubblewrap \u{b7} 420 ms \u{b7} stopped at process limit \u{b7} cleanup not confirmed"
        );
        let minimal = json!({"sandbox_receipt":{"schema":1,"backend":"macos-seatbelt",
            "exit_class":"timeout"}});
        assert_eq!(
            receipt_line(&minimal).unwrap(),
            "sandbox: macOS sandbox \u{b7} timed out"
        );
        assert_eq!(
            receipt_line(&json!({"sandbox_receipt":{"schema":2,"backend":"x"}})),
            None
        );
        assert_eq!(receipt_line(&json!({"exit_code":0})), None);
    }

    #[test]
    fn receipt_notes_of_an_attached_folder_come_from_the_local_store() {
        let id = werk_worker::runtime::attach_notes::stash(&[
            "protected new repository metadata: C:/p/sub/.git".to_owned(),
        ])
        .unwrap();
        let data = json!({"attach_note": id, "sandbox_receipt":{"schema":1,
            "backend":"windows-account-job-tree","exit_class":"zero"}});
        assert_eq!(
            receipt_line(&data).unwrap(),
            "sandbox: process tree \u{b7} exit 0\n  protected new repository metadata: C:/p/sub/.git"
        );
        // An unknown id (another process) shows nothing extra.
        let gone = json!({"attach_note": "unknown", "sandbox_receipt":{"schema":1,
            "backend":"windows-account-job-tree","exit_class":"zero"}});
        assert_eq!(
            receipt_line(&gone).unwrap(),
            "sandbox: process tree \u{b7} exit 0"
        );
    }

    #[test]
    fn doctor_lists_metadata_the_sandbox_created_in_attached_folders() {
        let ctx = DoctorContext {
            platform: "windows".into(),
            manifest: Some(PathBuf::from(r"C:/prov/manifest.json")),
            manifest_exists: true,
            attachments: vec![(PathBuf::from(r"C:/a"), "attached".into(), "verified".into())],
            sandbox_owned_metadata: vec![(PathBuf::from(r"C:/a"), vec![r"C:\a\sub\.git".into()])],
            ..Default::default()
        };
        let text = render_doctor(&tree_report(), &ctx, false);
        assert!(
            text.contains("made by the sandbox") && text.contains(r"C:\a\sub\.git"),
            "{text}"
        );
        let quiet = DoctorContext {
            sandbox_owned_metadata: Vec::new(),
            ..ctx
        };
        assert!(!render_doctor(&tree_report(), &quiet, false).contains("made by the sandbox"));
    }

    #[test]
    fn doctor_warns_when_git_trusts_every_folder() {
        let folders = [PathBuf::from(r"C:\Work\proj"), PathBuf::from(r"D:\other")];
        let trust = |values: &str| safe_directory_trust(values, &folders);
        assert!(trust("C:/x\n*\n").every);
        assert!(trust("*\r\n").every);
        let reset = trust("*\n\nC:/x\n");
        assert!(
            !reset.every && reset.folders.is_empty(),
            "an empty value resets"
        );
        assert_eq!(trust(""), GitTrust::default());
        // Git 2.46+: a trailing `/*` trusts everything below; an exact entry trusts that folder.
        assert_eq!(
            trust("c:/work/*\n").folders,
            [PathBuf::from(r"C:\Work\proj")]
        );
        assert_eq!(trust("D:/other/\n").folders, [PathBuf::from(r"D:\other")]);
        assert!(trust("C:/Work/pro\nC:/Workshop/*\n").folders.is_empty());
        // A repository inside an attached folder trusted by name counts for that folder, and so
        // does a `/*` entry inside it.
        assert_eq!(
            trust("C:/Work/proj/sub/*\n").folders,
            [PathBuf::from(r"C:\Work\proj")]
        );
        assert_eq!(
            trust("C:/Work/proj/sub\n").folders,
            [PathBuf::from(r"C:\Work\proj")]
        );
        let ctx = DoctorContext {
            platform: "windows".into(),
            manifest: Some(PathBuf::from(r"C:/prov/manifest.json")),
            manifest_exists: true,
            attachments: vec![(PathBuf::from(r"C:/a"), "attached".into(), "verified".into())],
            git_trust: GitTrust {
                every: true,
                folders: Vec::new(),
            },
            ..Default::default()
        };
        let text = render_doctor(&tree_report(), &ctx, false);
        assert!(
            text.contains("safe.directory") && text.contains("NOT inert"),
            "{text}"
        );
        let listed = DoctorContext {
            git_trust: GitTrust {
                every: false,
                folders: vec![PathBuf::from(r"C:\a")],
            },
            ..ctx.clone()
        };
        let text = render_doctor(&tree_report(), &listed, false);
        assert!(
            text.contains("safe.directory") && text.contains(r"C:\a"),
            "{text}"
        );
        let quiet = DoctorContext {
            git_trust: GitTrust::default(),
            ..ctx
        };
        assert!(!render_doctor(&tree_report(), &quiet, false).contains("safe.directory"));
    }

    #[cfg(windows)]
    #[test]
    fn doctor_still_sees_a_star_next_to_a_value_git_cannot_expand() {
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("global.cfg");
        // `--type=path` makes git fail on `~nosuchuser/x` and print nothing at all.
        std::fs::write(
            &config,
            "[safe]\n\tdirectory = ~nosuchuser/x\n\tdirectory = *\n",
        )
        .unwrap();
        let values = safe_directory_values_with(&[
            ("GIT_CONFIG_GLOBAL", config.as_os_str()),
            ("GIT_CONFIG_NOSYSTEM", std::ffi::OsStr::new("1")),
        ])
        .unwrap();
        assert!(safe_directory_trust(&values, &[]).every, "{values:?}");
    }

    #[test]
    fn human_units() {
        assert_eq!(human_bytes(1_073_741_824), "1 GiB");
        assert_eq!(human_bytes(1_572_864), "1.5 MiB");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_ms(30_000), "30 s");
        assert_eq!(human_ms(125_000), "2 min 5 s");
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn panel_checks_once_in_background_and_can_refresh() {
        let panel = SandboxPanel::default();
        assert_eq!(panel.view().header(), "Sandbox · checking…");
        let mut view = panel.view();
        for _ in 0..600 {
            if view.age.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            view = panel.view();
        }
        assert!(view.age.is_some(), "check did not finish");
        assert!(view.header().starts_with("Sandbox · "));
        assert!(view.body.starts_with("Sandbox"));
        panel.refresh();
        assert_eq!(panel.view().word, "checking…");
    }
    #[test]
    fn receipt_line_shows_proxy_counts_and_local_denied_hosts() {
        let base = json!({"sandbox_receipt":{"schema":1,"backend":"windows-account-job-tree",
            "duration_ms":2100,"exit_class":"zero","cleanup_confirmed":true,
            "network":{"allowed_connections":3,"denied_connections":2}}});
        let line = receipt_line(&base).unwrap();
        assert!(line.starts_with("sandbox: process tree"), "{line}");
        assert!(line.contains("network: 3 allowed"), "{line}");
        // No local list: the count is of connections and the line says the names are unknown.
        assert!(
            line.contains("2 denied connections (host names not recorded)"),
            "{line}"
        );
        assert!(!line.contains("denied hosts"), "{line}");
        assert!(
            !line.contains('\n'),
            "no local notes without host names: {line}"
        );
        let one = json!({"sandbox_receipt":{"schema":1,"backend":"windows-account-job-tree",
            "network":{"allowed_connections":1,"denied_connections":1}}});
        assert!(
            receipt_line(&one)
                .unwrap()
                .contains("1 allowed \u{b7} 1 denied connection (host names not recorded)"),
        );
        // Nothing denied: no claim about names at all.
        let none = json!({"sandbox_receipt":{"schema":1,"backend":"windows-account-job-tree",
            "network":{"allowed_connections":4,"denied_connections":0}}});
        let line = receipt_line(&none).unwrap();
        assert!(
            line.contains("0 denied hosts") && !line.contains("not recorded"),
            "{line}"
        );
        // A note id this process no longer holds is the same case.
        let mut gone = base.clone();
        gone["net_note"] = json!("forgotten");
        assert!(
            receipt_line(&gone)
                .unwrap()
                .contains("host names not recorded")
        );
        // The local list wins for the number of hosts and adds the way to approve one.
        let mut with_hosts = base.clone();
        with_hosts["net_note"] = json!("note-1");
        let host = |text: &str, exact| werk_worker::runtime::network_notes::NoteHost {
            text: text.to_owned(),
            exact,
        };
        let lookup = |id: &str| (id == "note-1").then(|| vec![host("github.com:443", true)]);
        let line = receipt_line_with(&with_hosts, &lookup).unwrap();
        assert!(line.contains("1 denied host"), "{line}");
        assert!(!line.contains("1 denied hosts"), "{line}");
        assert!(
            line.contains(
                "\n  denied hosts (requested by the sandbox, not verified): github.com:443"
            ),
            "{line}"
        );
        // A name chosen by the sandbox is offered only with the route that ends with the
        // process; the global route is named without any host name.
        assert!(
            line.contains("`ww run --net-allow github.com:443`"),
            "{line}"
        );
        assert!(line.contains("ww sandbox net allow --global"), "{line}");
        assert!(!line.contains("--global github.com"), "{line}");
        assert!(!line.contains("net allow github.com"), "{line}");
        assert!(!line.contains("--project"), "{line}");
        // A name that was changed by sanitising is shown, but never offered as a command.
        let lossy = |id: &str| {
            (id == "note-1")
                .then(|| vec![host("evil?host.example", false), host("pypi.org:443", true)])
        };
        let line = receipt_line_with(&with_hosts, &lossy).unwrap();
        assert!(line.contains("evil?host.example, pypi.org:443"), "{line}");
        assert!(line.contains("net-allow pypi.org:443"), "{line}");
        assert!(!line.contains("net-allow evil"), "{line}");
        assert!(
            !line.contains("--global pypi") && !line.contains("--global evil"),
            "{line}"
        );
        let only_lossy =
            |id: &str| (id == "note-1").then(|| vec![host("evil?host.example", false)]);
        let line = receipt_line_with(&with_hosts, &only_lossy).unwrap();
        assert!(!line.contains("--net-allow"), "{line}");
        assert!(!line.contains("--global evil"), "{line}");
        // Every exact host gets its own command; the list is bounded and says what is left.
        let many = |id: &str| {
            (id == "note-1").then(|| {
                let mut list: Vec<_> = (0..20)
                    .map(|n| host(&format!("h{n}.example:443"), true))
                    .collect();
                list.insert(1, host("evil?host.example", false));
                list
            })
        };
        let line = receipt_line_with(&with_hosts, &many).unwrap();
        assert!(line.contains("21 denied hosts"), "{line}");
        assert!(line.contains("and 5 more"), "{line}");
        assert!(
            line.contains("`ww run --net-allow h0.example:443`"),
            "{line}"
        );
        assert!(
            line.contains("`ww run --net-allow h14.example:443`"),
            "{line}"
        );
        assert!(
            !line.contains("h15.example") && !line.contains("h19.example"),
            "{line}"
        );
        assert!(!line.contains("net-allow evil"), "{line}");
        assert!(
            !line.contains("--global h"),
            "no global approval of a chosen name: {line}"
        );
        assert!(line.lines().count() <= 2 + 2 * 16, "{line}");
        // An old stored result may still carry the removed `net_unavailable` note: nothing
        // reads it any more (task 7, M3), and no receipt line is made from it.
        let old = json!({"sandbox_receipt":{"schema":1,"backend":"windows-account-job-tree",
            "exit_class":"zero","cleanup_confirmed":true},
            "net_unavailable":"A loopback port outside the proxy range was reachable inside the sandbox. This run has no network."});
        let line = receipt_line(&old).unwrap();
        assert!(!line.contains("network not available"), "{line}");
        assert!(!line.contains("A loopback port"), "{line}");
        // Runs without the proxy are unchanged.
        let plain =
            json!({"sandbox_receipt":{"schema":1,"backend":"bubblewrap","exit_class":"zero"}});
        assert_eq!(
            receipt_line(&plain).unwrap(),
            "sandbox: bubblewrap \u{b7} exit 0"
        );
    }

    #[test]
    fn proxy_network_is_described_as_approved_hosts_only() {
        let tree = json!({"backend":"windows-account-job-tree","network":"proxy",
            "network_proxy":{"ports":"60080-60089","hosts":3},
            "effective_process_limit":8,"limits":{"processes":8}});
        assert_eq!(network_state(&tree), NetworkState::Proxy(3));
        let line = boundary_line(&tree).unwrap();
        assert!(
            line.contains(
                "Network: only approved hosts through the local proxy (3 hosts approved)"
            ),
            "{line}"
        );
        assert!(!line.contains("no network"), "{line}");
        let one = json!({"backend":"windows-account-job-tree","network":"proxy",
            "network_proxy":{"hosts":1}});
        assert!(boundary_line(&one).unwrap().contains("(1 host approved)"));
        // Provisioned but nothing approved: still "no network", and doctor says how to change that.
        let idle = json!({"backend":"windows-account-job-tree","network":false,
            "network_proxy":{"ports":"60080-60089","hosts":0}});
        assert_eq!(network_state(&idle), NetworkState::Blocked);
        assert!(boundary_line(&idle).unwrap().contains("no network"));
        let report = json!({"capabilities":{"files":{"available":true},"process":{"available":true,"contract":tree}},"resource_limits":limits()});
        let text = render_doctor(&report, &DoctorContext::default(), false);
        assert!(
            text.contains(
                "Network: only approved hosts through the local proxy (3 hosts approved)"
            ),
            "{text}"
        );
        let report = json!({"capabilities":{"files":{"available":true},"process":{"available":true,"contract":idle}},"resource_limits":limits()});
        let text = render_doctor(&report, &DoctorContext::default(), false);
        assert!(text.contains("Blocked for programs"), "{text}");
        assert!(
            text.contains("ww sandbox net allow --global <host>"),
            "{text}"
        );
        assert!(text.contains("ww run --net-allow <host>"), "{text}");
        assert!(text.contains("ww tui --net-allow <host>"), "{text}");
    }

    fn net_ctx(state: crate::cli_sandbox_net::HostListState) -> DoctorContext {
        DoctorContext {
            platform: "linux".into(),
            net_hosts: Some(crate::cli_sandbox_net::HostListView {
                path: Some(PathBuf::from("/cfg/werkworker/network-hosts.json")),
                state,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn doctor_names_both_routes_and_the_state_of_the_user_host_list() {
        use crate::cli_sandbox_net::{HostListState as S, ListedHost};
        // Both routes, and the resolved path, in every state.
        for state in [
            S::Missing,
            S::Loaded(vec![ListedHost {
                resource: "github.com:443".into(),
                expires_at_ms: None,
            }]),
        ] {
            let text = render_doctor(&tree_report(), &net_ctx(state), false);
            assert!(text.contains("\nNetwork approvals\n"), "{text}");
            for route in [
                "ww sandbox net allow --global <host>",
                "ww run --net-allow <host>",
                "ww tui --net-allow <host>",
            ] {
                assert!(text.contains(route), "{route}\n{text}");
            }
            assert!(
                text.contains("/cfg/werkworker/network-hosts.json"),
                "{text}"
            );
            assert!(!text.contains("\nProblems\n"), "{text}");
        }
        let text = render_doctor(&tree_report(), &net_ctx(S::Missing), false);
        assert!(text.contains("State: missing"), "{text}");
        let text = render_doctor(
            &tree_report(),
            &net_ctx(S::Loaded(vec![ListedHost {
                resource: "github.com:443".into(),
                expires_at_ms: None,
            }])),
            false,
        );
        assert!(text.contains("State: loaded, 1 host approved"), "{text}");
        assert!(text.contains("github.com:443  until revoked"), "{text}");
        // An unusable list: the full reason, the consequence, the fix, and a problem entry (so
        // the TUI panel asks for attention).
        for (state, code, word) in [
            (
                S::Untrusted("/cfg/werkworker/network-hosts.json is writable by others".into()),
                "network_hosts_untrusted",
                "writable by others",
            ),
            (
                S::Invalid("/cfg/werkworker/network-hosts.json: version 9 is not supported".into()),
                "network_hosts_invalid",
                "version 9 is not supported",
            ),
        ] {
            let text = render_doctor(&tree_report(), &net_ctx(state), false);
            assert!(text.contains("Sandbox: ready, with open issues"), "{text}");
            assert!(text.contains(word), "{text}");
            // The doctor starts no session: it names the processes that read the list.
            assert!(
                text.contains(&format!(
                    "`ww run`, `ww tui`, `ww resume` and `ww rpc --net-user-hosts` refuse every sandboxed process start ({code}), even one that needs no network"
                )),
                "{text}"
            );
            assert!(text.contains("Fix:"), "{text}");
            assert!(text.contains("\nProblems\n"), "{text}");
            assert!(text.contains(&format!("[{code}]")), "{text}");
            assert!(
                text.contains("`ww run`, `ww tui`, `ww resume` and `ww rpc --net-user-hosts` refuse every sandboxed process start until the user host list is fixed (the section above names the file and the reason)."),
                "{text}"
            );
        }
        // No bare environment: with no absolute configuration folder the list is unavailable.
        let text = render_doctor(&tree_report(), &net_ctx(S::Unavailable), false);
        assert!(text.contains("State: unavailable"), "{text}");
        assert!(!text.contains("\nProblems\n"), "{text}");
        // A context that did not look the list up shows the routes but no list state.
        let text = render_doctor(&tree_report(), &DoctorContext::default(), false);
        assert!(
            text.contains("ww sandbox net allow --global <host>"),
            "{text}"
        );
        assert!(!text.contains("User host list"), "{text}");
    }

    /// Review net-3 I-1: the Problem entry and the section say who refuses; a session that does
    /// not read the list has no Problem entry and says why.
    #[test]
    fn the_problem_entry_follows_how_the_process_uses_the_list() {
        use crate::cli_sandbox_net::HostListState as S;
        let broken = || S::Invalid("/cfg/werkworker/network-hosts.json: it does not parse".into());
        let with = |list_use| DoctorContext {
            list_use,
            ..net_ctx(broken())
        };
        // This session reads the list.
        let text = render_doctor(&tree_report(), &with(ListUse::Read), false);
        assert!(text.contains("Sandbox: ready, with open issues"), "{text}");
        assert!(text.contains("\nProblems\n"), "{text}");
        assert!(
            text.contains("This session refuses every sandboxed process start until the user host list is fixed (the section above names the file and the reason)."),
            "{text}"
        );
        assert!(
            text.contains("this session refuses every sandboxed process start (network_hosts_invalid), even one that needs no network."),
            "{text}"
        );
        assert!(!text.contains("does not read the list"), "{text}");
        // This session does not read it: the reason, no consequence for it, no Problem entry.
        let why = "its --grants file denies net.proxy";
        let text = render_doctor(&tree_report(), &with(ListUse::NotRead(why)), false);
        assert!(text.contains("Sandbox: ready\n"), "{text}");
        assert!(!text.contains("\nProblems\n"), "{text}");
        assert!(
            text.contains(&format!(
                "This session does not read the list ({why}): it neither adds hosts nor refuses process starts here."
            )),
            "{text}"
        );
        assert!(
            text.contains("Processes that read it (`ww run`, `ww tui`, `ww resume`, `ww rpc --net-user-hosts`) refuse every sandboxed process start (network_hosts_invalid) while it is in this state."),
            "{text}"
        );
        assert!(!text.contains("[network_hosts_invalid]"), "{text}");
        // The line is also there for a list that loaded.
        let loaded = DoctorContext {
            list_use: ListUse::NotRead(why),
            ..net_ctx(S::Loaded(vec![crate::cli_sandbox_net::ListedHost {
                resource: "github.com:443".into(),
                expires_at_ms: None,
            }]))
        };
        let text = render_doctor(&tree_report(), &loaded, false);
        assert!(
            text.contains("This session does not read the list"),
            "{text}"
        );
        assert!(text.contains("github.com:443"), "{text}");
    }

    // T7 (D13, M4): the doctor's "Network support" problem exists exactly when approved hosts
    // exist and the sandbox cannot serve them.

    fn without_support() -> Value {
        let mut report = tree_report();
        report["capabilities"]["network_proxy"] = json!({
            "available": false,
            "error": {"code": "network_unavailable", "message": "The approved network could not be set up for this run; the program did not start: this sandbox cannot serve approved hosts. Use --net-off."}
        });
        report
    }

    /// The stored cause is shown by the text form, after the fixed error text, and only when the
    /// report carries it (pure: runs on every platform).
    #[test]
    fn the_doctor_text_appends_the_stored_cause() {
        let ctx = DoctorContext {
            session_hosts: 2,
            ..Default::default()
        };
        let mut report = without_support();
        let plain = render_doctor(&report, &ctx, false);
        assert!(!plain.contains("Cause:"), "{plain}");
        report["capabilities"]["network_proxy"]["cause"] =
            json!("The permit filters changed since setup");
        let text = render_doctor(&report, &ctx, false);
        assert!(
            text.contains("\n    Cause: The permit filters changed since setup\n"),
            "{text}"
        );
        // The fixed text of the error is still the only text of the problem itself.
        assert!(text.contains("Network support: "), "{text}");
    }

    #[test]
    fn a_sandbox_that_cannot_serve_hosts_is_a_problem_only_when_hosts_exist() {
        let session = |n| DoctorContext {
            session_hosts: n,
            ..Default::default()
        };
        // Session hosts exist: a Problem with its own area, the code, the fix and the way out.
        let text = render_doctor(&without_support(), &session(2), false);
        assert!(text.contains("\nProblems\n"), "{text}");
        assert!(text.contains("Network support"), "{text}");
        assert!(text.contains("[network_unavailable]"), "{text}");
        assert!(text.contains("--net-off"), "{text}");
        assert!(text.contains("Sandbox: ready, with open issues"), "{text}");
        assert!(
            text.contains("cannot serve approved hosts"),
            "the network section says it: {text}"
        );
        // No host anywhere: nothing to fix, no Problem.
        let text = render_doctor(&without_support(), &session(0), false);
        assert!(!text.contains("\nProblems\n"), "{text}");
        assert!(!text.contains("[network_unavailable]"), "{text}");
        // A sandbox that can serve hosts has no Problem, with hosts or not.
        let mut served = tree_report();
        served["capabilities"]["network_proxy"] = json!({"available": true});
        let text = render_doctor(&served, &session(2), false);
        assert!(!text.contains("\nProblems\n"), "{text}");
        assert!(text.contains("can serve approved hosts"), "{text}");
        // A report without the key (an older host) says nothing about it.
        let text = render_doctor(&tree_report(), &session(2), false);
        assert!(!text.contains("approved hosts"), "{text}");
        assert!(!text.contains("Network support"), "{text}");
    }

    /// The user list counts when this process would read it (no session or a session that
    /// reads it), and not when the process does not (`--net-off`, a deny, `rpc`).
    #[test]
    fn listed_hosts_make_the_missing_support_a_problem_only_for_a_process_that_reads_them() {
        for (list_use, problem) in [
            (ListUse::NoSession, true),
            (ListUse::Read, true),
            (
                ListUse::NotRead(crate::cli_net_flags::REASON_NET_OFF),
                false,
            ),
            (ListUse::NotRead(crate::cli_net_flags::REASON_DENY), false),
            (ListUse::NotRead(crate::cli_net_flags::REASON_RPC), false),
        ] {
            let ctx = listed_ctx("linux", 1, list_use);
            let text = render_doctor(&without_support(), &ctx, false);
            assert_eq!(
                text.contains("[network_unavailable]"),
                problem,
                "{list_use:?}\n{text}"
            );
        }
        // `--net-off` is named as the reason the list is not read.
        let ctx = listed_ctx(
            "linux",
            1,
            ListUse::NotRead(crate::cli_net_flags::REASON_NET_OFF),
        );
        let text = render_doctor(&without_support(), &ctx, false);
        assert!(
            text.contains("This session does not read the list (it was started with --net-off)"),
            "{text}"
        );
    }

    fn proxy_tree(hosts: u64) -> Value {
        json!({"capabilities":{"files":{"available":true},"process":{"available":true,
            "contract":{"backend":"windows-account-job-tree","version":4,
                "network_enforcement":"zero-capability AppContainer with account-scoped WFP filters",
                "network_proxy":{"hosts":hosts,"ports":"47820-47829"},
                "effective_process_limit":64}}},
            "resource_limits":limits()})
    }

    fn macos_tree() -> Value {
        json!({"capabilities":{"files":{"available":true},"process":{"available":true,
            "contract":{"backend":"seatbelt-tree","network":false,
                "effective_process_limit":64}}},
            "resource_limits":limits()})
    }

    fn listed_ctx(platform: &str, count: usize, list_use: ListUse) -> DoctorContext {
        use crate::cli_sandbox_net::{HostListState, HostListView, ListedHost};
        DoctorContext {
            platform: platform.into(),
            list_use,
            net_hosts: Some(HostListView {
                path: Some(PathBuf::from("/cfg/werkworker/network-hosts.json")),
                state: HostListState::Loaded(
                    (0..count)
                        .map(|i| ListedHost {
                            resource: format!("h{i}.example.com:443"),
                            expires_at_ms: None,
                        })
                        .collect(),
                ),
            }),
            ..Default::default()
        }
    }

    /// Review net-3 M-1: the doctor runs without the user list, so it must not say that no host
    /// is approved while the list holds some.
    #[test]
    fn the_doctor_counts_no_host_while_the_list_has_some() {
        let said = "This check runs without the user host list, so it counts no approved host. `ww run`, `ww tui`, `ww resume` and `ww rpc --net-user-hosts` add the 2 hosts of that list (see Network approvals below).";
        for (report, platform) in [(proxy_tree(0), "windows"), (macos_tree(), "macos")] {
            let text = render_doctor(&report, &listed_ctx(platform, 2, ListUse::NoSession), false);
            assert!(text.contains(said), "{platform}: {text}");
            assert!(!text.contains("none is approved yet"), "{platform}: {text}");
            // One host is singular.
            let text = render_doctor(&report, &listed_ctx(platform, 1, ListUse::NoSession), false);
            assert!(text.contains("add the 1 host of that list"), "{text}");
            // An empty list: the old output.
            let empty = render_doctor(&report, &listed_ctx(platform, 0, ListUse::NoSession), false);
            assert!(!empty.contains("counts no approved host"), "{empty}");
            assert_eq!(
                empty.contains("none is approved yet"),
                platform == "windows",
                "{platform}: {empty}"
            );
            // A session that reads the list is not told this.
            let text = render_doctor(&report, &listed_ctx(platform, 2, ListUse::Read), false);
            assert!(!text.contains("counts no approved host"), "{text}");
        }
        // A session that does not read the list never gets the hint about approving.
        let text = render_doctor(
            &proxy_tree(0),
            &listed_ctx(
                "windows",
                0,
                ListUse::NotRead("its --grants file denies net.proxy"),
            ),
            false,
        );
        assert!(!text.contains("none is approved yet"), "{text}");
    }

    #[test]
    fn real_networked_descriptor_has_no_network_field() {
        let tree = |hosts: u64| {
            json!({"backend":"windows-account-job-tree","version":4,
            "network_enforcement":"zero-capability AppContainer with account-scoped WFP filters",
            "network_proxy":{"hosts":hosts,"ports":"47820-47829"},"effective_process_limit":64})
        };
        assert_eq!(network_state(&tree(3)), NetworkState::Proxy(3));
        assert_eq!(network_state(&tree(0)), NetworkState::Blocked);
        let doctor = |hosts| {
            let report = json!({"capabilities":{"files":{"available":true},
                "process":{"available":true,"contract":tree(hosts)}},"resource_limits":limits()});
            render_doctor(&report, &ctx("windows"), false)
        };
        let text = doctor(3);
        assert!(
            text.contains("only approved hosts through the local proxy (3 hosts approved)"),
            "{text}"
        );
        assert!(!text.contains("Blocked for programs"), "{text}");
        let text = doctor(0);
        assert!(text.contains("Blocked for programs"), "{text}");
        assert!(text.contains("none is approved yet"), "{text}");
    }

    #[test]
    fn network_state_for_real_descriptor_shapes() {
        // Raw process-tree descriptor as returned by its doctor: no `network` field.
        let tree = json!({"backend":"windows-account-job-tree","version":4,
            "network_enforcement":"zero-capability AppContainer with account-scoped WFP filters for IPv4, IPv6 and RPC",
            "effective_process_limit":64});
        assert_eq!(network_state(&tree), NetworkState::Blocked);
        let report = json!({"capabilities":{"files":{"available":true},
            "process":{"available":true,"contract":tree}},"resource_limits":limits()});
        let text = render_doctor(&report, &ctx("windows"), false);
        assert!(text.contains("Network\n  Blocked for programs"), "{text}");
        // execution_description adds `network:false` to every backend.
        for backend in [
            "windows-lpac-job",
            "bubblewrap",
            "bubblewrap-tree",
            "seatbelt-single-process",
        ] {
            assert_eq!(
                network_state(&json!({"backend":backend,"network":false})),
                NetworkState::Blocked
            );
        }
        // Raw backend values.
        assert_eq!(
            network_state(&json!({"network":"no-capabilities"})),
            NetworkState::Blocked
        );
        assert_eq!(
            network_state(&json!({"network":"denied"})),
            NetworkState::Blocked
        );
        assert_eq!(network_state(&json!({"network":true})), NetworkState::Open);
        // Missing or unrecognized: unknown, never "not blocked".
        assert_eq!(
            network_state(&json!({"backend":"bubblewrap"})),
            NetworkState::Unknown
        );
        assert_eq!(
            network_state(&json!({"network":"weird"})),
            NetworkState::Unknown
        );
        assert_eq!(
            network_state(&json!({"backend":"windows-account-job-tree"})),
            NetworkState::Unknown
        );
        let unknown = json!({"capabilities":{"process":{"available":true,
            "contract":{"backend":"bubblewrap"}}},"resource_limits":limits()});
        let text = render_doctor(&unknown, &ctx("linux"), false);
        assert!(text.contains("Network\n  Unknown"));
        assert!(!text.contains("Not blocked"));
        assert!(
            boundary_line(&json!({"backend":"bubblewrap"}))
                .unwrap()
                .contains("network unknown")
        );
    }

    #[test]
    fn the_macos_process_tree_backend_is_named_in_every_view() {
        let tree = json!({"backend":"seatbelt-tree","network":false,"limits":limits()});
        assert!(
            profile_label("seatbelt-tree", "macos").contains("macOS process tree"),
            "{}",
            profile_label("seatbelt-tree", "macos")
        );
        let line = boundary_line(&tree).unwrap();
        assert!(line.contains("process-tree budget"), "{line}");
        assert!(line.contains("no network"), "{line}");
        let receipt = json!({"sandbox_receipt":{"schema":1,"backend":"seatbelt-tree",
            "exit_class":"zero","cleanup_confirmed":true,"total_processes":4}});
        assert!(receipt_line(&receipt).unwrap().contains("process tree"));
        let report = json!({"capabilities":{"files":{"available":true},
            "process":{"available":true,"contract":tree}},"resource_limits":limits()});
        let text = render_doctor(&report, &ctx("macos"), false);
        assert!(
            text.contains("macOS process tree (Seatbelt fingerprint"),
            "{text}"
        );
        assert!(text.contains("every run is a job"), "{text}");
        assert!(!text.contains("No provisioning needed"), "{text}");
    }

    #[test]
    fn the_linux_process_tree_backend_is_named_in_every_view() {
        let tree = json!({"backend":"bubblewrap-tree","network":false,"limits":limits()});
        assert!(
            profile_label("bubblewrap-tree", "linux").contains("Linux process tree"),
            "{}",
            profile_label("bubblewrap-tree", "linux")
        );
        let line = boundary_line(&tree).unwrap();
        assert!(line.contains("process-tree budget"), "{line}");
        assert!(line.contains("no network"), "{line}");
        let receipt = json!({"sandbox_receipt":{"schema":1,"backend":"bubblewrap-tree",
            "exit_class":"zero","cleanup_confirmed":true,"total_processes":4}});
        let line = receipt_line(&receipt).unwrap();
        assert!(line.contains("process tree"), "{line}");
        let report = json!({"capabilities":{"files":{"available":true},
            "process":{"available":true,"contract":tree}},"resource_limits":limits()});
        let text = render_doctor(&report, &ctx("linux"), false);
        assert!(
            text.contains("Linux process tree (bubblewrap in a systemd scope"),
            "{text}"
        );
        assert!(
            text.contains(
                "Network
  Blocked for programs"
            ),
            "{text}"
        );
        assert!(text.contains("one systemd user scope per run"), "{text}");
        assert!(!text.contains("No provisioning needed"), "{text}");
    }
}
