//! Host side of the macOS process-tree profile (`seatbelt-tree`).
//!
//! The host validates the toolchain, the developer directory and the helper, creates the
//! host-only job directory, copies the helper into it and starts that copy with a fixed
//! descriptor contract. The helper (`ww-macos-tree-supervisor`) starts the sandboxed payload
//! behind a gate; the host verifies the gate process from outside before it writes `go`.
//! Every end of the job (also a dropped future) goes through the same host teardown, which
//! ends every process of the job's fingerprint and keeps the workspace lease until two
//! consecutive scans find nothing. See `docs/macos-process-tree-design.md`.
//!
//! The host never signals a process group: the fingerprint scan covers every member, and a
//! host-side `killpg` could hit a recycled process group id. Before every host scan and before
//! the directories are removed the identity of the job directory, canary and fence is checked;
//! a mismatch leaves the job unconfirmed (lease kept, nothing deleted).
//!
//! What the host can check about the gate process from outside: its parent chain (helper,
//! host), its own process group (reported and read from the kernel), the fingerprint, and the
//! `RLIMIT_NPROC` the helper read back (within `[budget, hard limit]`). macOS offers no call
//! that reads another process's other resource limits (CPU, file size, descriptors, core), so
//! those are set by the helper before `exec` and are not re-verified by the host.
//!
//! Residual risk (documented, not closed): when the whole tokio runtime shuts down while a
//! host teardown is still queued on the blocking pool, the queued `spawn_blocking` closure is
//! dropped without running. The host process is ending then; the helper ends the job itself
//! once its control pipe closes, but the host's second, independent scan does not run for that
//! job. Nothing here tries to outlive the runtime.
//!
//! Residual window (documented, not closed): the helper's descriptors are created close-on-exec
//! by `macos_tree_spawn` with `pipe` followed by `F_DUPFD_CLOEXEC` because macOS has no
//! `pipe2`; a foreign `Command::spawn` in another thread of the host between those two calls
//! could inherit a raw pipe end. The codebase has no process-wide spawn lock and none is
//! invented here; the inherited end would only keep a pipe open, never expose the token.
use super::{
    LiveOutput, MacosProcessTreeConfig, ProcessObservations, ProcessOutput, Sandbox, Workspace,
    drain_redacted,
    macos::{self, MachSetupError, review},
    macos_tree_membership::{self as membership, JobDir, WorkspaceId},
    macos_tree_profile::{self as profile, ProfileParams},
    macos_tree_spawn::{SpawnedHelper, spawn_helper},
    macos_tree_supervisor::{FileIdentity, JobDescription, unique_id},
    net_failure, run_redactor, workspace_macos,
};
use crate::{core::*, net_proxy, net_proxy::ProxyHandle, policy::relative_path};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::File,
    io::{self, BufRead, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant},
};
use tokio::io::AsyncWriteExt;
use tokio_util::sync::CancellationToken;

pub(super) const BACKEND: &str = profile::BACKEND;
const LAUNCHER: &str = "/usr/bin/sandbox-exec";
const HELPER_NAME: &str = "ww-macos-tree-supervisor";
/// The helper must report `ready` within this time, and the gate checks must pass within it.
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
/// After the control pipe closed the helper tears down within about 5 s plus its removal.
const HELPER_EXIT_WAIT: Duration = Duration::from_secs(15);
const TEARDOWN_LIMIT: Duration = Duration::from_secs(5);
/// Margin on top of the teardown limit for the host's wait for `done`.
const SUPERVISION_MARGIN: Duration = Duration::from_secs(5);
const TEARDOWN_STEP: Duration = Duration::from_millis(20);
/// A cleanup that failed is retried in the background this long; the lease stays held.
const RETRY_FOR: Duration = Duration::from_secs(600);
/// Largest executable that is hashed into the descriptor.
const HASH_LIMIT: u64 = 1 << 30;
const CA_DIR: &str = "/private/etc/ssl";
/// One report line from the helper may not be longer; a longer one is a helper failure.
const REPORT_LINE_LIMIT: u64 = 64 * 1024;

/// Seams for the end-to-end tests (never part of a production build).
#[cfg(any(test, feature = "test-support"))]
pub(super) mod hooks {
    use super::*;

    #[derive(Clone, Default)]
    pub struct TreeHooks {
        /// Replaces the 10 s admission timeout.
        pub admission_timeout: Option<Duration>,
        /// Replaces the slack the host adds to `timeout_ms` before it stops waiting for the
        /// helper's `done`.
        pub supervision_slack: Option<Duration>,
        /// Replaces the 15 s the host gives the helper to report and exit after the control
        /// pipe closed.
        pub helper_exit_wait: Option<Duration>,
        /// Replaces `timeout_ms` plus the slack as the host's supervision deadline (measured
        /// from the start of supervision).
        pub supervision_deadline: Option<Duration>,
        /// Delays the host's reading of the helper's `done` report by this long.
        pub report_delay: Option<Duration>,
        /// Makes the gate verification fail after it passed.
        pub fail_verification: bool,
        /// Called (on the verification thread) right after the gate check passed and before
        /// the host decides whether to write `go`.
        pub after_verified: Option<Arc<dyn Fn() + Send + Sync>>,
        /// Fake resolver: these names resolve to these addresses (any port), and loopback
        /// addresses are accepted.
        pub resolve: Vec<(String, std::net::IpAddr)>,
        /// Receives every generated proxy token.
        pub token_sink: Option<Arc<Mutex<Vec<String>>>>,
        /// Names another CA bundle file than the system one. The checks on it are the same, so
        /// it can only make the CA check fail (for example with a missing file), never skip it.
        pub ca_bundle: Option<PathBuf>,
        /// Makes the start of the proxy fail where the listeners are bound. Set only from
        /// `tests/macos_tree_run.rs` while its `SERIAL` lock is held (the hooks are
        /// process-global).
        pub fail_proxy_start: bool,
    }

    static HOOKS: Mutex<Option<TreeHooks>> = Mutex::new(None);

    pub fn set(hooks: Option<TreeHooks>) {
        *HOOKS.lock().unwrap_or_else(|e| e.into_inner()) = hooks;
    }

    pub(in crate::runtime) fn get() -> TreeHooks {
        HOOKS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_default()
    }

    pub(super) struct MapResolver(pub Vec<(String, std::net::IpAddr)>);

    #[async_trait::async_trait]
    impl net_proxy::Resolver for MapResolver {
        async fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<std::net::SocketAddr>> {
            self.0
                .iter()
                .find(|(name, _)| name == host)
                .map(|(_, ip)| vec![std::net::SocketAddr::new(*ip, port)])
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    }
}

fn admission_timeout() -> Duration {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(timeout) = hooks::get().admission_timeout {
        return timeout;
    }
    ADMISSION_TIMEOUT
}

/// How long past `timeout_ms` the host waits for the helper's `done` before it gives up on
/// the helper: the helper's own teardown limit plus a margin.
fn supervision_window(timeout_ms: u64) -> Duration {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(window) = hooks::get().supervision_deadline {
        return window;
    }
    Duration::from_millis(timeout_ms) + supervision_slack()
}

/// Test hook: how long the host holds back a `done` report before it can see it.
fn report_delay() -> Option<Duration> {
    #[cfg(any(test, feature = "test-support"))]
    return hooks::get().report_delay;
    #[cfg(not(any(test, feature = "test-support")))]
    None
}

fn supervision_slack() -> Duration {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(slack) = hooks::get().supervision_slack {
        return slack;
    }
    TEARDOWN_LIMIT + SUPERVISION_MARGIN
}

/// How long the helper may take to report and exit once the control pipe is closed.
fn helper_exit_wait() -> Duration {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(wait) = hooks::get().helper_exit_wait {
        return wait;
    }
    HELPER_EXIT_WAIT
}

fn proxy_resolver() -> (Arc<dyn net_proxy::Resolver>, fn(std::net::IpAddr) -> bool) {
    #[cfg(any(test, feature = "test-support"))]
    {
        let hooks = hooks::get();
        if !hooks.resolve.is_empty() {
            return (Arc::new(hooks::MapResolver(hooks.resolve)), |_| true);
        }
    }
    (Arc::new(net_proxy::SystemResolver), super::public_ip)
}

fn note_token(_token: &str) {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(sink) = hooks::get().token_sink {
        sink.lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(_token.to_owned());
    }
}

/// Test seam: a forced verification failure and the pause between check and `go`.
#[cfg(any(test, feature = "test-support"))]
fn verification_hooks() -> (bool, Option<Arc<dyn Fn() + Send + Sync>>) {
    let hooks = hooks::get();
    (hooks.fail_verification, hooks.after_verified)
}

#[cfg(not(any(test, feature = "test-support")))]
fn verification_hooks() -> (bool, Option<Arc<dyn Fn() + Send + Sync>>) {
    (false, None)
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn unavailable(message: impl Into<String>) -> WorkerError {
    WorkerError::new("sandbox_unavailable", message)
}

fn euid() -> u32 {
    unsafe { libc::geteuid() }
}

/// Owned by this user or root and not writable by group or others.
fn trusted_entry(owner: u32, mode: u32) -> bool {
    (owner == euid() || owner == 0) && mode & 0o022 == 0
}

/// Everything `validate` found out; all paths are canonical.
#[derive(Debug)]
pub(super) struct Validated {
    pub(super) toolchain: PathBuf,
    pub(super) developer_dir: PathBuf,
    pub(super) developer_root: PathBuf,
    pub(super) sdk_root: PathBuf,
    pub(super) helper: PathBuf,
    /// The opt-in `macos_toolchain_dirs`, canonical, sorted and checked against the workspace.
    pub(super) toolchain_dirs: Vec<PathBuf>,
    pub(super) launcher_sha256: String,
    pub(super) cargo_sha256: String,
    pub(super) rustc_sha256: String,
    pub(super) helper_sha256: String,
}

/// The configured path itself must be canonical: Seatbelt compares real paths, and a link in
/// a checked component could be re-pointed after the check.
fn no_links(path: &Path, what: &str) -> Result<()> {
    if !path.is_absolute() {
        return Err(unavailable(format!("{what} must be an absolute path")));
    }
    // `..` and `.` are resolved by the kernel only at use time and hide the real location from
    // the overlap check.
    if path.components().any(|component| {
        matches!(
            component,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return Err(unavailable(format!(
            "{what}: {} must not contain `.` or `..` components",
            path.display()
        )));
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        let metadata = std::fs::symlink_metadata(&current)
            .map_err(|_| unavailable(format!("{what}: {} does not exist", current.display())))?;
        if metadata.file_type().is_symlink() {
            return Err(unavailable(format!(
                "{what}: {} is a link; configure the resolved path",
                current.display()
            )));
        }
    }
    Ok(())
}

fn trusted_directory(path: &Path, what: &str) -> Result<()> {
    no_links(path, what)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_dir() || !trusted_entry(metadata.uid(), metadata.mode()) {
        return Err(unavailable(format!(
            "{what} {} must be a directory owned by this user or root and not writable by others",
            path.display()
        )));
    }
    Ok(())
}

fn trusted_file(path: &Path, what: &str) -> Result<()> {
    no_links(path, what)?;
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.mode() & 0o111 == 0
        || !trusted_entry(metadata.uid(), metadata.mode())
    {
        return Err(unavailable(format!(
            "{what} {} must be an executable regular file owned by this user or root and not writable by others",
            path.display()
        )));
    }
    Ok(())
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn sdk_path(developer_dir: &Path) -> PathBuf {
    let root = profile::developer_root(developer_dir);
    if root != developer_dir {
        developer_dir.join("Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk")
    } else {
        developer_dir.join("SDKs/MacOSX.sdk")
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    /// Changes with every write and cannot be set back by `utimes`.
    ctime: (i64, i64),
}

fn digest(path: &Path) -> Result<String> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, (Stamp, String)>>> = OnceLock::new();
    let stamp = |path: &Path| -> io::Result<Stamp> {
        let m = std::fs::metadata(path)?;
        Ok(Stamp {
            dev: m.dev(),
            ino: m.ino(),
            size: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        })
    };
    let before = stamp(path)?;
    let cache = CACHE.get_or_init(Default::default);
    if let Some((known, hash)) = cache.lock().unwrap().get(path)
        && *known == before
    {
        return Ok(hash.clone());
    }
    let hash = sha256_file(path)?;
    if stamp(path).is_ok_and(|after| after == before) {
        let mut entries = cache.lock().unwrap();
        if entries.len() >= 64 {
            entries.clear();
        }
        entries.insert(path.to_owned(), (before, hash.clone()));
    }
    Ok(hash)
}

fn sha256_file(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let file = File::open(path)?;
    if file.metadata()?.len() > HASH_LIMIT {
        return Err(unavailable(format!(
            "{} is unexpectedly large",
            path.display()
        )));
    }
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; 1 << 16];
    let mut reader = file.take(HASH_LIMIT);
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn helper_path(config: &MacosProcessTreeConfig) -> Result<PathBuf> {
    match &config.supervisor {
        Some(path) => Ok(path.clone()),
        None => {
            let exe = std::env::current_exe()
                .and_then(std::fs::canonicalize)
                .map_err(|_| unavailable("Cannot locate the running executable"))?;
            Ok(exe
                .parent()
                .ok_or_else(|| unavailable("Cannot locate the helper directory"))?
                .join(HELPER_NAME))
        }
    }
}

/// Check everything the launch relies on; refuses with `sandbox_unavailable` (or the
/// requirement errors of the single-process backend) and never weakens.
pub(super) fn validate(sandbox: &Sandbox, workspace: &Path) -> Result<Validated> {
    let config = sandbox
        .native
        .macos_process_tree
        .as_ref()
        .ok_or_else(|| unavailable("The macOS process-tree profile is not selected"))?;
    // Both acceptances, limits, platform, launcher and the Mach preflight, as for the
    // single-process backend.
    macos::requirements(sandbox)?;
    if !membership::available() {
        return Err(unavailable(
            "The process-tree profile needs sandbox_check, which this system does not provide",
        ));
    }
    let workspace = std::fs::canonicalize(workspace)
        .map_err(|_| unavailable("The workspace cannot be resolved"))?;
    let toolchain = config.toolchain.clone();
    trusted_directory(&toolchain, "toolchain")?;
    trusted_directory(&toolchain.join("bin"), "toolchain bin")?;
    for name in ["cargo", "rustc"] {
        trusted_file(&toolchain.join("bin").join(name), "toolchain")?;
    }
    let developer_dir = config.developer_dir.clone();
    trusted_directory(&developer_dir, "developer directory")?;
    let developer_root = profile::developer_root(&developer_dir);
    trusted_directory(&developer_root, "developer root")?;
    let sdk_link = sdk_path(&developer_dir);
    let sdk_root = std::fs::canonicalize(&sdk_link).map_err(|_| {
        unavailable(format!(
            "The macOS SDK {} does not exist; check `xcode-select -p`",
            sdk_link.display()
        ))
    })?;
    if !sdk_root.is_dir() || !sdk_root.starts_with(&developer_root) {
        return Err(unavailable(format!(
            "The macOS SDK {} is not inside the developer directory",
            sdk_root.display()
        )));
    }
    let helper = helper_path(config)?;
    trusted_file(&helper, "supervisor helper")?;
    if let Some(parent) = helper.parent() {
        trusted_directory(parent, "supervisor helper directory")?;
    }
    let tree_dir = membership::user_temp_dir()?.join(membership::DIRECTORY);
    if overlaps(&workspace, &tree_dir) {
        return Err(unavailable(
            "The workspace overlaps the job directory area; refused",
        ));
    }
    for (what, path) in [
        ("toolchain", &toolchain),
        ("developer directory", &developer_dir),
        ("developer root", &developer_root),
        ("SDK", &sdk_root),
        ("supervisor helper", &helper),
    ] {
        // Compared canonically (case and links resolved), not as configured.
        let real = std::fs::canonicalize(path).map_err(|_| {
            unavailable(format!("The {what} {} cannot be resolved", path.display()))
        })?;
        if overlaps(&real, &workspace) || overlaps(&real, &tree_dir) {
            return Err(unavailable(format!(
                "The {what} {} overlaps the workspace or the job directory area; refused",
                path.display()
            )));
        }
    }
    // Opt-in read/exec directories: re-validated at every launch (they may have changed or
    // been re-linked since they were saved), then checked against this workspace.
    let toolchain_dirs = super::toolchain_dirs::validate(&sandbox.native.macos_toolchain_dirs)
        .map_err(|error| unavailable(error.message))?;
    super::toolchain_dirs::check_against_workspace(&toolchain_dirs, &workspace, &[&tree_dir])?;
    Ok(Validated {
        toolchain_dirs,
        launcher_sha256: digest(Path::new(LAUNCHER))?,
        cargo_sha256: digest(&toolchain.join("bin/cargo"))?,
        rustc_sha256: digest(&toolchain.join("bin/rustc"))?,
        helper_sha256: digest(&helper)?,
        toolchain,
        developer_dir,
        developer_root,
        sdk_root,
        helper,
    })
}

/// Whether this run is offered the allowlist proxy. Approved hosts that cannot be served never
/// become an offline run: [`network_plan`] fails instead (design 3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Network {
    Offline,
    Proxy { hosts: usize, cargo: bool },
}

/// The CA bundle file this sandbox trusts. Test builds may name another path (it still goes
/// through every check of [`ca_bundle_ok`]).
fn ca_bundle_path() -> PathBuf {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(path) = hooks::get().ca_bundle {
        return path;
    }
    PathBuf::from(profile::CA_BUNDLE)
}

/// The CA check of the network option with the system bundle, as an error of the failure rule.
pub(super) fn ca_readiness() -> Result<()> {
    ca_bundle_ok(&ca_bundle_path(), Path::new(CA_DIR))
        .map_err(|problem| net_failure::ca_missing(net_failure::Detail::Fixed(problem)))
}

/// The CA bundle the sandbox trusts must be one a local user cannot have planted: inside
/// `/private/etc/ssl` after resolving links, a regular file owned by root, and neither it nor
/// any directory above it writable by group or others. A problem is one fixed sentence: it
/// reaches the model, so it names no path.
fn ca_bundle_ok(path: &Path, dir: &Path) -> std::result::Result<(), &'static str> {
    let real = std::fs::canonicalize(path).map_err(|_| "the CA bundle does not exist")?;
    let dir = std::fs::canonicalize(dir).map_err(|_| "the CA directory does not exist")?;
    if !real.starts_with(&dir) {
        return Err("the CA bundle does not resolve into the system certificate directory");
    }
    let root_private = |m: &std::fs::Metadata| m.uid() == 0 && m.mode() & 0o022 == 0;
    let metadata = std::fs::metadata(&real).map_err(|_| "the CA bundle cannot be read")?;
    if !metadata.is_file() {
        return Err("the CA bundle is not a regular file");
    }
    if !root_private(&metadata) {
        return Err("the CA bundle must be owned by root and not writable by others");
    }
    for directory in real.ancestors().skip(1) {
        let metadata = std::fs::metadata(directory).map_err(|_| "a CA directory cannot be read")?;
        if !root_private(&metadata) {
            return Err(
                "a directory above the CA bundle must be owned by root and not writable by others",
            );
        }
    }
    Ok(())
}

/// No hosts: offline. Hosts with a CA bundle that cannot be trusted: `sandbox_network_ca_missing`
/// (the run does not start).
fn network_plan(sandbox: &Sandbox) -> Result<Network> {
    let hosts = sandbox.native.net_allowlist.len();
    if hosts == 0 {
        return Ok(Network::Offline);
    }
    ca_readiness()?;
    Ok(Network::Proxy {
        hosts,
        cargo: net_proxy::cargo_online(&sandbox.native.net_allowlist),
    })
}

/// The `seatbelt-tree` approval descriptor (design section 10).
pub(super) fn description(
    sandbox: &Sandbox,
    workspace: &Workspace,
    writable: bool,
) -> Result<Value> {
    let validated = validate(sandbox, &workspace.path)?;
    // The workspace binding and the task-access exception are the single-process backend's.
    let single = macos::description(sandbox, workspace, writable)?;
    // A CA problem keeps the descriptor of the offline run (D7-5): such a run never starts, the
    // failure rule refuses it before approval and again at launch.
    let network = network_plan(sandbox).unwrap_or(Network::Offline);
    let mut description = json!({
        "backend": BACKEND, "version": profile::PROFILE_VERSION,
        "launcher": LAUNCHER, "launcher_sha256": validated.launcher_sha256,
        "profile_sha256": super::hash(profile::tree_profile().as_bytes()),
        "protected_paths": crate::protected_paths::POLICY_VERSION,
        "environment": profile::environment_entries(match network {
            Network::Proxy { cargo, .. } => Some(cargo),
            Network::Offline => None,
        }),
        "gate_sha256": super::hash(profile::GATE.as_bytes()),
        "supervisor": validated.helper, "supervisor_sha256": validated.helper_sha256,
        "toolchain": validated.toolchain,
        "toolchain_cargo_sha256": validated.cargo_sha256,
        "toolchain_rustc_sha256": validated.rustc_sha256,
        "developer_root": validated.developer_root,
        "sdk_root": validated.sdk_root,
        "workspace_binding": single["workspace_binding"],
        "requires_trusted_external_workspace_renames":
            single["requires_trusted_external_workspace_renames"],
        "task_access_exception": single["task_access_exception"],
        "membership": "seatbelt-fingerprint (host-only canary and fence)",
        "process_budget": "RLIMIT_NPROC per real user: baseline + limit, headroom checked; sampled per-job member count",
        "memory": "sampled phys_footprint, 250 ms (50 ms above 75 % of the limit)",
        "descendants": "helper: killpg, then fingerprint scan until two empty scans; host fallback: fingerprint scan only",
        "host_exit_cleanup": true,
        "helper_loss_cleanup": "host fallback scan",
        "network": false,
        "output_redaction": "proxy token",
        "resource_limits": sandbox.limits,
    });
    if !validated.toolchain_dirs.is_empty() {
        // Absent when empty, so the descriptor of a profile without the opt-in is unchanged.
        description["toolchain_dirs"] = json!(validated.toolchain_dirs);
    }
    if let Network::Proxy { hosts, cargo } = network {
        description["network_proxy"] = json!({
            "hosts": hosts,
            "listener": "host-owned 127.0.0.1 and [::1], ephemeral port",
            "cargo": cargo,
        });
    }
    Ok(description)
}

fn file_identity(file: &File) -> Result<FileIdentity> {
    let metadata = file.metadata()?;
    Ok(FileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

fn path_identity(path: &Path) -> Result<FileIdentity> {
    let metadata = std::fs::symlink_metadata(path)?;
    Ok(FileIdentity {
        dev: metadata.dev(),
        ino: metadata.ino(),
    })
}

fn text(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| WorkerError::new("path_denied", "Seatbelt requires UTF-8 paths"))
}

/// What the host sends to the helper and the helper's own arguments (there are none: nothing
/// secret may reach an argv).
struct Launch {
    description: JobDescription,
    helper_args: Vec<std::ffi::OsString>,
}

#[allow(clippy::too_many_arguments)]
fn build_launch(
    sandbox: &Sandbox,
    validated: &Validated,
    job: &JobDir,
    writable: bool,
    argv: &[String],
    root_path: &Path,
    cwd_path: &Path,
    root: &File,
    cwd: &File,
    network: Option<(&str, u16, bool)>,
    plan: &super::launch_scan::LaunchPlan,
) -> Result<Launch> {
    let params = ProfileParams {
        workspace: root_path.to_owned(),
        private_tmp: job.private.clone(),
        toolchain: validated.toolchain.clone(),
        developer_root: validated.developer_root.clone(),
        canary: job.canary.clone(),
        toolchain_dirs: validated.toolchain_dirs.clone(),
        writable,
        proxy_port: network.map_or(0, |(_, port, _)| port),
        plan: plan.clone(),
    };
    let sandbox_exec_argv = params.sandbox_exec_argv(argv)?;
    let mut environment = profile::environment(
        &job.private,
        &validated.toolchain,
        &validated.developer_dir,
        &validated.sdk_root,
        network,
    )?;
    environment.extend(
        super::payload_env::pairs(&text(root_path)?)
            .into_iter()
            .map(|(key, value)| format!("{key}={value}")),
    );
    // The whole sandbox-exec command line (profile text and every `-D` included) and the
    // environment must fit into `kern.argmax`: a plan that does not is refused, not left to
    // fail with E2BIG.
    macos::protect::check_payload_size(argv, &environment)?;
    macos::protect::check_full_size(&sandbox_exec_argv, &environment)?;
    Ok(Launch {
        description: JobDescription {
            host_pid: std::process::id() as i32,
            sandbox_exec_argv,
            environment,
            root_path: text(root_path)?,
            cwd_path: text(cwd_path)?,
            root_identity: file_identity(root)?,
            cwd_identity: file_identity(cwd)?,
            limits: sandbox.limits.clone(),
            canary: text(&job.canary)?,
            fence: text(&job.fence)?,
            job_root: text(&job.root)?,
            private_path: text(&job.private)?,
            job_identity: path_identity(&job.root)?,
            canary_identity: path_identity(&job.canary)?,
            fence_identity: path_identity(&job.fence)?,
        },
        helper_args: Vec::new(),
    })
}

/// What the host checks about the gate process (design section 5). `helper` and `host` are the
/// processes the gate must descend from.
struct GateCheck<'a> {
    gate: libc::pid_t,
    /// The process group the helper reported.
    pgid: libc::pid_t,
    helper: libc::pid_t,
    host: libc::pid_t,
    canary: &'a Path,
    fence: &'a Path,
    proxy_listeners: Option<usize>,
    /// The process budget that was requested.
    budget: u64,
    /// The `RLIMIT_NPROC` the helper read back.
    nproc_limit: Option<u64>,
}

/// The hard `RLIMIT_NPROC` of this process, `None` when unlimited.
fn hard_nproc() -> Option<u64> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut limit) } != 0
        || limit.rlim_max == libc::RLIM_INFINITY
    {
        return None;
    }
    Some(limit.rlim_max)
}

/// The helper's read-back process limit must be plausible: positive, at least the requested
/// budget (it is the user's current count plus the budget) and not above the hard limit it was
/// clamped to.
fn check_nproc(
    limit: Option<u64>,
    budget: u64,
    hard: Option<u64>,
) -> std::result::Result<(), String> {
    match limit {
        Some(limit) if limit > 0 && limit >= budget && hard.is_none_or(|hard| limit <= hard) => {
            Ok(())
        }
        _ => Err("the helper did not report a plausible process limit".into()),
    }
}

/// The process budget the job really has: the headroom between the user's process count at the
/// application of `RLIMIT_NPROC` (`baseline`, which already includes the payload root that
/// counts against the budget) and the limit in force: `limit - (baseline - 1)`. It must cover
/// the requested `budget`; otherwise the user is close to the per-user ceiling and the job
/// would be killed by fork failures long before its own budget. The message names the effective
/// budget and the clamp: the hard `RLIMIT_NPROC` when the limit equals it, otherwise
/// `kern.maxprocperuid`. Fails closed when the helper reported no baseline.
fn check_headroom(
    limit: Option<u64>,
    baseline: Option<u64>,
    budget: u64,
    hard: Option<u64>,
) -> std::result::Result<(), String> {
    let (Some(limit), Some(baseline)) = (limit, baseline) else {
        return Err(
            "the helper did not report the process limit and the user's process count".into(),
        );
    };
    let effective = limit.saturating_add(1).saturating_sub(baseline);
    if effective >= budget {
        return Ok(());
    }
    let clamp = if hard == Some(limit) {
        "the hard process limit (RLIMIT_NPROC)"
    } else {
        "the per-user process limit (kern.maxprocperuid)"
    };
    Err(format!(
        "the effective process budget is {effective}, below the requested {budget}: the user \
         already runs {baseline} processes and {clamp} allows {limit}; end other processes or \
         lower the process limit"
    ))
}

fn verify_gate(check: &GateCheck<'_>) -> std::result::Result<(), String> {
    verify_gate_with(check, &|pid| {
        membership::is_member(pid, check.canary, check.fence)
    })
}

/// [`verify_gate`] with the "is this process a member" test of the host injectable.
fn verify_gate_with(
    check: &GateCheck<'_>,
    is_member: &dyn Fn(libc::pid_t) -> bool,
) -> std::result::Result<(), String> {
    let GateCheck {
        gate,
        pgid,
        helper,
        host,
        ..
    } = *check;
    if pgid != gate || gate <= 1 {
        return Err("the sandbox process is not its own process group".into());
    }
    if unsafe { libc::kill(gate, 0) } != 0 {
        return Err("the sandbox process does not exist".into());
    }
    let helper_id = unique_id(helper).ok_or("the helper does not exist")?;
    let gate_info = membership::bsd_info(gate).ok_or("the sandbox process cannot be inspected")?;
    let helper_info = membership::bsd_info(helper).ok_or("the helper cannot be inspected")?;
    // The group is read from the kernel, not taken from the helper's report.
    if gate_info.pbi_pgid != gate as u32 {
        return Err("the sandbox process is not its own process group".into());
    }
    if gate_info.pbi_ppid != helper as u32 || helper_info.pbi_ppid != host as u32 {
        return Err("the sandbox process is not the helper's child".into());
    }
    membership::probe(gate, check.canary, check.fence)
        .map_err(|why| format!("the sandbox process: {why}"))?;
    if is_member(std::process::id() as libc::pid_t) {
        return Err("the host itself carries the job fingerprint".into());
    }
    if unique_id(helper) != Some(helper_id) {
        return Err("the helper changed during the check".into());
    }
    if let Some(count) = check.proxy_listeners
        && count != 2
    {
        return Err("the proxy does not hold both loopback listeners".into());
    }
    check_nproc(check.nproc_limit, check.budget, hard_nproc())
}

/// How the host looks at a job's processes; injectable so that tests can prove which
/// processes are signalled.
trait Scanner: Send {
    fn members(&self) -> io::Result<Vec<(libc::pid_t, u64)>>;
    fn is_member(&self, pid: libc::pid_t) -> bool;
    fn unique_id(&self, pid: libc::pid_t) -> Option<u64>;
    fn signal(&self, pid: libc::pid_t, signal: libc::c_int);
}

/// The real scan by fingerprint.
struct FingerprintScanner {
    canary: PathBuf,
    fence: PathBuf,
}

impl Scanner for FingerprintScanner {
    fn members(&self) -> io::Result<Vec<(libc::pid_t, u64)>> {
        // Without both files every process looks "not a member": the scan would be empty
        // whatever lives, so it is no scan at all.
        if !self.canary.exists() || !self.fence.exists() {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        membership::members(&self.canary, &self.fence)
    }
    fn is_member(&self, pid: libc::pid_t) -> bool {
        membership::is_member(pid, &self.canary, &self.fence)
    }
    fn unique_id(&self, pid: libc::pid_t) -> Option<u64> {
        unique_id(pid)
    }
    fn signal(&self, pid: libc::pid_t, signal: libc::c_int) {
        unsafe { libc::kill(pid, signal) };
    }
}

/// Host teardown of a job by fingerprint (design 6.3, the helper's algorithm): stop every
/// member, re-check its membership and `p_uniqueid`, kill it if it still is the same member and
/// continue it otherwise, until two consecutive scans find none. No process group is ever
/// signalled and a non-member only ever receives `SIGSTOP` followed by `SIGCONT`. `false` when
/// the processes did not go away within `limit`, a scan failed throughout, or `trusted` (the
/// identity of the fingerprint files) turned false.
fn host_teardown(
    scanner: &dyn Scanner,
    trusted: &dyn Fn() -> bool,
    limit: Duration,
    step: Duration,
) -> bool {
    let deadline = Instant::now() + limit;
    let mut empty = 0;
    while Instant::now() < deadline {
        if !trusted() {
            return false;
        }
        match scanner.members() {
            Ok(list) if list.is_empty() => {
                empty += 1;
                if empty >= 2 {
                    return true;
                }
            }
            Ok(list) => {
                empty = 0;
                for (pid, id) in list {
                    scanner.signal(pid, libc::SIGSTOP);
                    if scanner.is_member(pid) && scanner.unique_id(pid) == Some(id) {
                        scanner.signal(pid, libc::SIGKILL);
                    } else {
                        scanner.signal(pid, libc::SIGCONT);
                    }
                }
            }
            Err(_) => empty = 0,
        }
        std::thread::sleep(step);
    }
    false
}

/// Wait for `pid` (our child) to exit; kill it after `limit`. Returns its wait status.
fn reap(pid: libc::pid_t, limit: Duration) -> Option<i32> {
    let deadline = Instant::now() + limit;
    loop {
        let mut status = 0;
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if result == pid {
            return Some(status);
        }
        if result < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return None;
        }
        if Instant::now() >= deadline {
            unsafe { libc::kill(pid, libc::SIGKILL) };
            let mut status = 0;
            return (unsafe { libc::waitpid(pid, &mut status, 0) } == pid).then_some(status);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The job's fingerprint files are still the ones the host created. A missing or replaced
/// file is never trusted: for `sandbox_check` a missing path denies every process, so a scan
/// would find nothing whether or not the job lives.
fn job_trusted(job: &Option<JobDir>) -> bool {
    job.as_ref().is_none_or(|job| job.verify_identity().is_ok())
}

/// The whole job directory is gone.
fn job_root_missing(job: &JobDir) -> bool {
    matches!(
        std::fs::symlink_metadata(&job.root),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    )
}

/// The workspace lease as far as cleanup is concerned: only that it is held until released.
type Lease = Arc<dyn std::any::Any + Send + Sync>;

/// What must happen before a job's directories and workspace lease can go: the helper is
/// reaped and the host has seen two empty member scans on trusted fingerprint files.
struct Cleanup {
    job: Option<JobDir>,
    lease: Option<Lease>,
    helper: Option<libc::pid_t>,
    scanner: Box<dyn Scanner>,
    /// Set by the report reader when the helper's `done` said `cleanup_confirmed` and
    /// `dirs_removed`: only then may the job directory be missing.
    helper_removed: Arc<std::sync::atomic::AtomicBool>,
    /// How long one `run` may scan (tests shorten it).
    limit: Duration,
    /// How long `retain` retries, and the pause between tries.
    retry_for: Duration,
    retry_step: Duration,
    /// The post-run check of the run: it runs once the cleanup is confirmed, wherever that
    /// happens (design 13.2). Forgotten with the cleanup, so an unconfirmed one keeps the run
    /// file locked for the life of the process.
    review: Option<Arc<review::ReviewSlot>>,
    /// The slot whose check ran in this cleanup (its report is not collected yet).
    reported: Option<Arc<review::ReviewSlot>>,
}

impl Cleanup {
    fn new(job: JobDir, lease: Option<Lease>) -> Self {
        Self {
            scanner: Box::new(FingerprintScanner {
                canary: job.canary.clone(),
                fence: job.fence.clone(),
            }),
            job: Some(job),
            lease,
            helper: None,
            helper_removed: Arc::default(),
            limit: TEARDOWN_LIMIT,
            retry_for: RETRY_FOR,
            retry_step: Duration::from_secs(1),
            review: None,
            reported: None,
        }
    }

    /// Reap the helper and tear the job down. On success the directories are removed and the
    /// lease released; otherwise both stay in `self`.
    fn run(&mut self, helper_wait: Duration) -> bool {
        let confirmed = self.confirm(helper_wait);
        if confirmed && let Some(review) = self.review.take() {
            // Cleanup is confirmed: nothing of the run can write any more. The check runs now,
            // and its report waits for the launch (or goes to the log of a retained cleanup).
            review.finish_blocking();
            self.reported = Some(review);
        }
        confirmed
    }

    fn confirm(&mut self, helper_wait: Duration) -> bool {
        if let Some(pid) = self.helper.take() {
            reap(pid, helper_wait);
        }
        // The helper removed the directories itself after its own confirmed teardown (two empty
        // scans): nothing is left to scan or to delete. Any other missing directory is a
        // mismatch. The report may lag the exit of the helper by a moment.
        if self.job.as_ref().is_some_and(job_root_missing) {
            let until = Instant::now() + Duration::from_secs(2);
            while !self
                .helper_removed
                .load(std::sync::atomic::Ordering::SeqCst)
                && Instant::now() < until
            {
                std::thread::sleep(Duration::from_millis(10));
            }
            if !self
                .helper_removed
                .load(std::sync::atomic::Ordering::SeqCst)
            {
                return false;
            }
            self.job.take();
            self.lease.take();
            return true;
        }
        let trusted = || job_trusted(&self.job);
        if !host_teardown(&*self.scanner, &trusted, self.limit, TEARDOWN_STEP) {
            return false;
        }
        // Nothing is deleted unless the identities still match.
        if !job_trusted(&self.job) {
            return false;
        }
        if let Some(job) = self.job.take() {
            // The helper may already have removed either directory.
            let _ = job.remove();
        }
        self.lease.take();
        true
    }

    /// Retry in the background while holding the lease. The lease is never released for a job
    /// that may still have processes: when the retries end, or no thread can be started, the
    /// job is kept for the life of the process.
    fn retain(self) {
        background(
            self,
            "werk-macos-tree-cleanup",
            Self::retry,
            Self::keep_forever,
        );
    }

    /// A check that ran in a background thread has no launch to report to: the log gets it.
    fn log_report(&self) {
        if let Some(report) = self.reported.as_ref().and_then(|slot| slot.take_report()) {
            for note in report.notes {
                eprintln!("werk-worker: post-run check of a macOS tree run: {note}");
            }
        }
    }

    fn retry(mut self) {
        let deadline = Instant::now() + self.retry_for;
        while Instant::now() < deadline {
            if self.run(Duration::ZERO) {
                self.log_report();
                return;
            }
            std::thread::sleep(self.retry_step);
        }
        self.keep_forever();
    }

    fn keep_forever(self) {
        eprintln!(
            "werk-worker: macOS tree cleanup could not be confirmed; the workspace stays reserved"
        );
        std::mem::forget(self);
    }
}

/// Run `work` on a thread of its own. When no thread can be started `fallback` runs on the
/// calling thread instead: the cleanup is never dropped (which would release the lease).
fn background(cleanup: Cleanup, name: &str, work: fn(Cleanup), fallback: fn(Cleanup)) {
    let slot = Arc::new(Mutex::new(Some(cleanup)));
    let worker = slot.clone();
    let spawned = std::thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            if let Some(cleanup) = lock(&worker).take() {
                work(cleanup);
            }
        });
    if spawned.is_err()
        && let Some(cleanup) = lock(&slot).take()
    {
        fallback(cleanup);
    }
}

/// Owns everything of one job. Dropping it before `settle` (a dropped future) closes the
/// control pipe, so the helper tears down, and hands the rest to a thread.
struct JobGuard {
    cleanup: Option<Cleanup>,
    control: Option<File>,
    proxy: Option<ProxyHandle>,
}

impl JobGuard {
    fn stop(&mut self) {
        self.control.take();
    }

    fn cleanup(&mut self) -> &mut Cleanup {
        self.cleanup.as_mut().expect("cleanup is taken once")
    }

    /// Reap and tear down on a blocking thread; a failure keeps the lease in a retry thread.
    async fn settle(&mut self) -> bool {
        self.stop();
        let cleanup = self.cleanup.take().expect("settled once");
        // The cleanup stays in a slot outside the worker: whatever happens to the worker (a
        // panic, a runtime that is shutting down), the lease is never dropped with it.
        let slot = Arc::new(Mutex::new(Some(cleanup)));
        let worker = slot.clone();
        let wait = helper_exit_wait();
        // An unconfirmed cleanup is handed to the retry thread inside the blocking closure:
        // that closure still finishes when this future is dropped, so the lease can never be
        // released with a job that may still have processes.
        let joined = tokio::task::spawn_blocking(move || {
            let confirmed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                lock(&worker)
                    .as_mut()
                    .is_none_or(|cleanup| cleanup.run(wait))
            }))
            .unwrap_or(false);
            if !confirmed && let Some(cleanup) = lock(&worker).take() {
                cleanup.retain();
            }
            confirmed
        })
        .await;
        let ok = joined.unwrap_or(false);
        if let Some(cleanup) = lock(&slot).take() {
            // Only reachable when the worker did not run to its end (the worker's own result
            // was lost, e.g. a panic or a cancelled join).
            if ok {
                drop(cleanup);
            } else {
                cleanup.retain();
            }
        }
        if let Some(proxy) = &self.proxy {
            proxy.shutdown();
        }
        ok
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        self.stop();
        if let Some(proxy) = &self.proxy {
            proxy.shutdown();
        }
        if let Some(cleanup) = self.cleanup.take() {
            background(
                cleanup,
                "werk-macos-tree-reap",
                reap_and_retain,
                reap_and_retain,
            );
        }
    }
}

fn reap_and_retain(mut cleanup: Cleanup) {
    if cleanup.run(helper_exit_wait()) {
        cleanup.log_report();
    } else {
        cleanup.retain();
    }
}

/// Reads the helper's report lines on a thread of its own; the channel closes at EOF, and also
/// when a line is longer than [`REPORT_LINE_LIMIT`] or not text (a helper failure: the host
/// falls back to its own teardown).
#[cfg(test)]
fn report_events<R: Read + Send + 'static>(
    report: R,
) -> tokio::sync::mpsc::UnboundedReceiver<Value> {
    report_events_flagged(report, Arc::default())
}

/// [`report_events`] that also sets `removed` when a `done` event says the helper confirmed
/// its teardown and removed the job directories.
fn report_events_flagged<R: Read + Send + 'static>(
    report: R,
    removed: Arc<std::sync::atomic::AtomicBool>,
) -> tokio::sync::mpsc::UnboundedReceiver<Value> {
    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
    let _ = std::thread::Builder::new()
        .name("werk-macos-tree-report".into())
        .spawn(move || {
            let mut reader = io::BufReader::new(report);
            let mut line = String::new();
            loop {
                line.clear();
                // One byte more than the limit: a line that long still ends in a newline.
                let mut bounded = reader.by_ref().take(REPORT_LINE_LIMIT + 1);
                match bounded.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) if line.ends_with('\n') => {
                        if let Ok(value) = serde_json::from_str::<Value>(line.trim_end()) {
                            if let (true, Some(delay)) = (value["event"] == "done", report_delay())
                            {
                                std::thread::sleep(delay);
                            }
                            if value["event"] == "done"
                                && value["cleanup_confirmed"] == true
                                && value["dirs_removed"] == true
                            {
                                removed.store(true, std::sync::atomic::Ordering::SeqCst);
                            }
                            let _ = sender.send(value);
                        }
                    }
                    // Cut off (end of file) or too long: not a complete event.
                    Ok(_) => return,
                }
            }
        });
    receiver
}

/// The outcome of the start gate verification.
enum Gate {
    Verified,
    Cancelled,
    Failed(String),
}

fn setup_error(stage: u64, detail: i64) -> WorkerError {
    match stage {
        5 => WorkerError::new(
            "sandbox_requirement_unavailable",
            "Native launcher could not establish its required descriptors or resource limits",
        ),
        7..=31 => MachSetupError {
            stage: stage as u8,
            detail: detail as i32,
        }
        .into_worker_error(),
        _ => unavailable(format!(
            "The macOS tree helper refused to start the job (stage={stage}, detail={detail})"
        )),
    }
}

/// The error of a start gate check that failed with `why`. In a network run the text of `why`
/// never reaches the error (it can name host paths and the error goes to the model): a failure
/// that concerns the proxy becomes the `network_unavailable` of the failure rule, every other
/// one a fixed `sandbox_unavailable` sentence that points to `ww sandbox doctor`. Without the
/// network the text stays as it was.
fn gate_failure(network: bool, why: &str) -> WorkerError {
    if !network {
        return unavailable(format!(
            "The sandbox process failed the start gate check: {why}"
        ));
    }
    if why.contains("proxy") {
        return net_failure::unavailable(
            net_failure::Reason::ProxyStart,
            net_failure::Detail::Fixed("the sandbox process failed the start gate check"),
        );
    }
    unavailable(
        "The sandbox process failed the start gate check; run `ww sandbox doctor` and retry",
    )
}

/// Errors that a `done` event stands for, or `None` for an outcome that is a result.
fn done_error(done: &Value) -> Option<WorkerError> {
    let reason = done["reason"].as_str().unwrap_or("");
    match reason {
        "exit" | "cancelled" | "timed_out" => None,
        "workspace_conflict" => Some(WorkerError::new(
            "workspace_conflict",
            "Workspace or working-directory identity changed during execution",
        )),
        "cleanup_failed" => Some(WorkerError::new(
            "cleanup_failed",
            "The macOS tree helper could not verify process cleanup",
        )),
        "supervision_failed" => Some(unavailable(
            "The macOS tree helper's supervision failed (its event wait broke); the job was ended",
        )),
        "setup_failed" => Some(setup_error(
            done["setup"]["stage"].as_u64().unwrap_or(0),
            done["setup"]["detail"].as_i64().unwrap_or(0),
        )),
        _ => Some(unavailable(format!(
            "The macOS tree helper ended the job without a result ({reason})"
        ))),
    }
}

fn limit_name(done: &Value) -> Option<&'static str> {
    match done["limit"].as_str()? {
        "memory" => Some("memory"),
        "cpu" => Some("cpu"),
        "process" => Some("process"),
        _ => None,
    }
}

/// Wait for the next event; `None` at EOF. `cancelled` is set (and the control pipe closed)
/// when `cancel` fires meanwhile.
async fn next_event(
    events: &mut tokio::sync::mpsc::UnboundedReceiver<Value>,
    cancel: &CancellationToken,
    guard: &mut JobGuard,
    cancelled: &mut bool,
    deadline: Option<tokio::time::Instant>,
) -> Option<Option<Value>> {
    loop {
        let timeout = async {
            match deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            event = events.recv() => return Some(event),
            _ = cancel.cancelled(), if !*cancelled => {
                *cancelled = true;
                guard.stop();
            }
            _ = timeout => return None,
        }
    }
}

/// Create the job directories on a blocking thread. When the future is dropped meanwhile, the
/// thread removes what it created instead of leaving it as an orphan.
async fn create_job() -> Result<JobDir> {
    create_job_with(JobDir::create).await
}

async fn create_job_with(create: fn() -> Result<JobDir>) -> Result<JobDir> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    // The handle is not needed: the result travels through the channel.
    drop(tokio::task::spawn_blocking(move || {
        if let Err(Ok(job)) = sender.send(create()) {
            // Nobody is waiting any more; nothing was started in these directories.
            let _ = job.remove();
        }
    }));
    receiver
        .await
        .map_err(|_| unavailable("Job directory worker failed"))?
}

/// The job description the helper reads may hold [`MAX_JOB_BYTES`]; JSON escaping makes it
/// larger than the raw command line (design 13.5 M4). The message names the cause.
fn job_size_error(total: usize, paths: usize) -> Option<WorkerError> {
    let limit = super::macos_tree_supervisor::MAX_JOB_BYTES;
    if total <= limit {
        return None;
    }
    let own = total.saturating_sub(paths);
    let cause = if own > limit {
        "the command's own arguments and environment, which JSON escaping makes longer \
         (control characters, quotes and backslashes), are too large; use fewer or shorter \
         arguments"
            .to_owned()
    } else {
        "the workspace has too many protected paths".to_owned()
    };
    Some(WorkerError::new(
        "sandbox_scan_limit",
        format!(
            "The job description for the sandbox helper needs {total} bytes, more than the \
             {limit} bytes it may hold: {cause}"
        ),
    ))
}

fn check_job_size(total: usize, params: &[(String, String)]) -> Result<()> {
    let paths = serde_json::to_vec(params).map_or(0, |bytes| bytes.len());
    job_size_error(total, paths).map_or(Ok(()), Err)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    sandbox: &Sandbox,
    workspace: &Workspace,
    writable: bool,
    argv: &[String],
    cwd: &str,
    cancel: CancellationToken,
    live: Option<Arc<LiveOutput>>,
    stdin: Option<&str>,
    lease: Option<Arc<crate::parallel::WorkspaceLease>>,
) -> Result<ProcessOutput> {
    if cancel.is_cancelled() {
        return Err(WorkerError::new(
            "cancelled",
            "Process was cancelled before start",
        ));
    }
    if argv.is_empty()
        || argv.len() > 128
        || argv.iter().any(|a| a.len() > 8192 || a.contains('\0'))
    {
        return Err(WorkerError::new("invalid_argv", "Invalid program/argv"));
    }
    relative_path(cwd)?;
    let validated = {
        let (sandbox, path) = (sandbox.clone(), workspace.path.clone());
        tokio::task::spawn_blocking(move || validate(&sandbox, &path))
            .await
            .map_err(|_| unavailable("Validation worker failed"))??
    };
    workspace.revalidate().await?;
    let directory = workspace_macos::Opened::open(&workspace.root, cwd, true)?;
    directory.validate()?;
    let root_path = workspace_macos::descriptor_path(&workspace.root)?;
    let cwd_path = workspace_macos::descriptor_path(&directory.file)?;
    // A workspace whose earlier run left processes behind (host and helper both lost) is not
    // handed to a new run: the old payload may still write to it.
    let root_id = file_identity(&workspace.root)?;
    let workspace_id = WorkspaceId {
        path: text(&root_path)?,
        dev: root_id.dev,
        ino: root_id.ino,
    };
    {
        let id = workspace_id.clone();
        tokio::task::spawn_blocking(move || membership::ensure_workspace_free(&id))
            .await
            .map_err(|_| unavailable("Workspace check worker failed"))??;
    }
    // The review guard after the liveness check: findings or a pending check refuse the launch
    // here, before any job directory exists. From here on every path ends in the post-run
    // check, which may block up to the lock wait of the review store; a cancellation therefore
    // waits for it as well (the run is already over by then).
    // The network is decided before anything exists: approved hosts whose CA bundle cannot be
    // trusted fail here (no review run file, no job directory, the lease stays free).
    let network = network_plan(sandbox)?;
    let reviewed = review::begin(sandbox, &workspace.root, &root_path, writable).await?;
    let result = run_launched(
        sandbox,
        network,
        workspace,
        writable,
        argv,
        cancel,
        live,
        stdin,
        lease,
        &validated,
        &directory,
        &root_path,
        &cwd_path,
        &workspace_id,
        &reviewed,
    )
    .await;
    reviewed.conclude(result).await
}

/// The launch proper: everything after the review guard began.
#[allow(clippy::too_many_arguments)]
async fn run_launched(
    sandbox: &Sandbox,
    plan: Network,
    workspace: &Workspace,
    writable: bool,
    argv: &[String],
    cancel: CancellationToken,
    live: Option<Arc<LiveOutput>>,
    stdin: Option<&str>,
    lease: Option<Arc<crate::parallel::WorkspaceLease>>,
    validated: &Validated,
    directory: &workspace_macos::Opened,
    root_path: &Path,
    cwd_path: &Path,
    workspace_id: &WorkspaceId,
    reviewed: &review::Reviewed,
) -> Result<ProcessOutput> {
    let job = create_job().await?;
    let mut guard = JobGuard {
        cleanup: Some(Cleanup::new(job, lease.map(|lease| lease as Lease))),
        control: None,
        proxy: None,
    };

    // The workspace identity goes into the host-only job directory before the helper starts.
    guard
        .cleanup()
        .job
        .as_ref()
        .unwrap()
        .record_workspace(workspace_id)?;

    // The helper copy: host-only, hashed after the copy, and exactly this file is started.
    let helper_copy = {
        let target = guard.cleanup().job.as_ref().unwrap().root.join(HELPER_NAME);
        let source = validated.helper.clone();
        let expected = validated.helper_sha256.clone();
        let copy = target.clone();
        tokio::task::spawn_blocking(move || -> Result<PathBuf> {
            let mut from = File::open(&source)?;
            let mut to = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o700)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&copy)?;
            io::copy(&mut from, &mut to)?;
            to.flush()?;
            drop(to);
            std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o700))?;
            if sha256_file(&copy)? != expected {
                return Err(unavailable(
                    "The supervisor helper changed while it was copied",
                ));
            }
            Ok(copy)
        })
        .await
        .map_err(|_| unavailable("Helper copy worker failed"))??;
        target
    };

    // Network: both loopback listeners or no run at all.
    let mut network = None;
    let mut hosts = 0;
    let mut token = None;
    match plan {
        Network::Offline => {}
        Network::Proxy {
            hosts: count,
            cargo,
        } => {
            #[cfg(any(test, feature = "test-support"))]
            if hooks::get().fail_proxy_start {
                return Err(net_failure::unavailable(
                    net_failure::Reason::ProxyStart,
                    net_failure::Detail::Fixed("forced by a test hook"),
                ));
            }
            let listeners = net_proxy::server::bind_loopback_dual_strict().map_err(|_| {
                net_failure::unavailable(
                    net_failure::Reason::Listener,
                    net_failure::Detail::Fixed(
                        "the IPv4 and IPv6 loopback addresses could not both be bound",
                    ),
                )
            })?;
            let port = listeners[0]
                .local_addr()
                .map_err(|error| {
                    net_failure::unavailable(
                        net_failure::Reason::Listener,
                        net_failure::Detail::of(&error),
                    )
                })?
                .port();
            let secret = net_proxy::server::generate_token();
            note_token(&secret);
            let (resolver, address_ok) = proxy_resolver();
            let handle = net_proxy::start_on_many(
                listeners,
                net_proxy::ProxyConfig {
                    token: Some(secret.clone()),
                    address_ok,
                    ..Default::default()
                },
                sandbox.native.net_allowlist.clone(),
                resolver,
            )
            .await
            .map_err(|_| {
                net_failure::unavailable(net_failure::Reason::ProxyStart, net_failure::Detail::None)
            })?;
            guard.proxy = Some(handle);
            network = Some((port, cargo));
            hosts = count;
            token = Some(secret);
        }
    }
    let launch = build_launch(
        sandbox,
        validated,
        guard.cleanup().job.as_ref().unwrap(),
        writable,
        argv,
        root_path,
        cwd_path,
        &workspace.root,
        &directory.file,
        token
            .as_deref()
            .zip(network)
            .map(|(token, (port, cargo))| (token, port, cargo)),
        &reviewed.plan,
    )?;
    let job_bytes = serde_json::to_vec(&launch.description)
        .map_err(|_| unavailable("Cannot encode the job description"))?;
    if let Err(error) = check_job_size(job_bytes.len(), &reviewed.params) {
        // Nothing started: remove the job directories before returning.
        guard.settle().await;
        return Err(error);
    }
    directory.validate()?;
    guard.cleanup().job.as_ref().unwrap().verify_identity()?;
    // From the spawn on, the post-run check belongs to the cleanup: it runs when the teardown
    // is confirmed (design 13.2).
    guard.cleanup().review = Some(reviewed.hand_over());
    let mut helper: SpawnedHelper = spawn_helper(
        &helper_copy,
        &launch.helper_args,
        &workspace.root,
        &directory.file,
        guard.cleanup().job.as_ref().unwrap().lock_file(),
    )
    .map_err(|error| unavailable(format!("Cannot start the supervisor helper: {error}")))?;
    guard.cleanup().helper = Some(helper.pid);
    guard.control = helper.control.take();
    let helper_pid = helper.pid;
    // The helper's stamp goes into the run file: while the helper lives, the run is live for
    // every other process, even when this one is gone. A record that cannot be made ends the
    // run through the normal teardown below.
    let mut admission_error: Option<WorkerError> = None;
    if let Some(stamp) = super::review_store::ProcStamp::of(helper_pid)
        && let Err(error) = reviewed.record_processes(vec![stamp]).await
    {
        guard.stop();
        admission_error = Some(error);
    }
    let mut job_pipe = helper.job.take().expect("job pipe");
    let write_job = tokio::task::spawn_blocking(move || job_pipe.write_all(&job_bytes));
    let mut events = report_events_flagged(helper.report, guard.cleanup().helper_removed.clone());
    let mut gate = helper.gate.take();

    let out_task = tokio::spawn(drain_redacted(
        tokio::fs::File::from_std(helper.stdout),
        sandbox.limits.output_bytes,
        live.clone(),
        false,
        run_redactor(token.as_deref()),
    ));
    let err_task = tokio::spawn(drain_redacted(
        tokio::fs::File::from_std(helper.stderr),
        sandbox.limits.output_bytes,
        live,
        true,
        run_redactor(token.as_deref()),
    ));
    let input = {
        let mut pipe = helper.stdin.take().map(tokio::fs::File::from_std);
        let bytes = stdin.unwrap_or_default().as_bytes().to_vec();
        tokio::spawn(async move {
            if let Some(pipe) = pipe.as_mut() {
                if let Err(error) = pipe.write_all(&bytes).await
                    && error.kind() != io::ErrorKind::BrokenPipe
                {
                    return Err(WorkerError::new(
                        "process_io",
                        "Failed to deliver standard input",
                    ));
                }
                let _ = pipe.shutdown().await;
            }
            Ok::<_, WorkerError>(())
        })
    };

    // Admission: the helper reports `ready`, the host checks the gate process, then opens it.
    let deadline = tokio::time::Instant::now() + admission_timeout();
    let mut cancelled = false;
    let mut done: Option<Value> = None;
    if !matches!(write_job.await, Ok(Ok(()))) {
        admission_error = Some(unavailable("Cannot deliver the job to the helper"));
    }
    while admission_error.is_none() && done.is_none() {
        match next_event(
            &mut events,
            &cancel,
            &mut guard,
            &mut cancelled,
            Some(deadline),
        )
        .await
        {
            None => {
                admission_error = Some(unavailable(
                    "The supervisor helper did not become ready in time",
                ));
            }
            Some(None) => break,
            Some(Some(event)) => match event["event"].as_str() {
                Some("ready") => {
                    let gate_pid = event["gate_pid"].as_i64().unwrap_or(0) as libc::pid_t;
                    let group = event["pgid"].as_i64().unwrap_or(0) as libc::pid_t;
                    let nproc_limit = event["nproc_limit"].as_u64();
                    let nproc_baseline = event["nproc_baseline"].as_u64();
                    if cancelled || cancel.is_cancelled() {
                        cancelled = true;
                        guard.stop();
                        break;
                    }
                    // Fail closed before the gate: no headroom is no start, and no retry helps.
                    if let Err(why) = check_headroom(
                        nproc_limit,
                        nproc_baseline,
                        sandbox.limits.processes,
                        hard_nproc(),
                    ) {
                        admission_error = Some(unavailable(format!(
                            "The process budget cannot be guaranteed: {why}"
                        )));
                        break;
                    }
                    let (canary, fence) = {
                        let job = guard.cleanup().job.as_ref().unwrap();
                        (job.canary.clone(), job.fence.clone())
                    };
                    let listeners = guard.proxy.as_ref().map(|proxy| proxy.addrs.len());
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    let budget = sandbox.limits.processes;
                    let watch = cancel.clone();
                    // `ready` means `sandbox-exec` was executed; the profile is applied a
                    // moment later, so the check is repeated until it holds or time is up.
                    // A cancellation ends the loop at once: the gate then stays closed.
                    let verdict = tokio::task::spawn_blocking(move || {
                        let until = Instant::now() + remaining;
                        loop {
                            if watch.is_cancelled() {
                                return Gate::Cancelled;
                            }
                            let result = verify_gate(&GateCheck {
                                gate: gate_pid,
                                pgid: group,
                                helper: helper_pid,
                                host: std::process::id() as libc::pid_t,
                                canary: &canary,
                                fence: &fence,
                                proxy_listeners: listeners,
                                budget,
                                nproc_limit,
                            });
                            match result {
                                Ok(()) => break,
                                Err(why) if Instant::now() >= until => return Gate::Failed(why),
                                Err(_) => std::thread::sleep(Duration::from_millis(10)),
                            }
                        }
                        let (fail, after) = verification_hooks();
                        if fail {
                            return Gate::Failed("verification refused by the test".into());
                        }
                        if let Some(after) = after {
                            after();
                        }
                        Gate::Verified
                    })
                    .await
                    .unwrap_or_else(|_| Gate::Failed("the gate check failed".into()));
                    match verdict {
                        // A cancellation seen right before `go` keeps the gate closed too.
                        Gate::Verified if !cancel.is_cancelled() => {
                            let mut opened = gate.take();
                            let written = opened
                                .as_mut()
                                .is_some_and(|pipe| pipe.write_all(b"go\n").is_ok());
                            drop(opened);
                            if !written {
                                admission_error = Some(unavailable("Cannot open the start gate"));
                            }
                        }
                        Gate::Verified | Gate::Cancelled => {
                            cancelled = true;
                            guard.stop();
                        }
                        Gate::Failed(why) => {
                            admission_error = Some(gate_failure(network.is_some(), &why));
                        }
                    }
                    break;
                }
                Some("done") => done = Some(event),
                _ => {}
            },
        }
    }
    // Nothing starts from here on unless the gate was written: a closed pipe keeps it shut.
    drop(gate);
    if admission_error.is_some() {
        guard.stop();
    }
    // Supervision: the helper ends the job (exit, timeout, limits) and reports `done`. The
    // host does not wait for ever: a helper that stops answering (suspended, wedged) is given
    // up on after the job's own time limit plus the teardown allowance.
    let mut deadline_hit = false;
    let supervision_deadline =
        tokio::time::Instant::now() + supervision_window(sandbox.limits.timeout_ms);
    while done.is_none() && admission_error.is_none() {
        match next_event(
            &mut events,
            &cancel,
            &mut guard,
            &mut cancelled,
            Some(supervision_deadline),
        )
        .await
        {
            Some(Some(event)) if event["event"] == "done" => done = Some(event),
            Some(Some(_)) => {}
            // The deadline passed: the control pipe closes (below), the helper gets a bounded
            // time to report, and the host's own teardown follows.
            None => {
                deadline_hit = true;
                admission_error = Some(unavailable(
                    "The supervisor helper did not report the end of the job in time",
                ));
            }
            Some(None) => break,
        }
    }
    if admission_error.is_some() || (done.is_none() && cancelled) {
        guard.stop();
        // Wait for the helper's own teardown report, bounded; the host teardown follows.
        let waited = tokio::time::timeout(helper_exit_wait(), async {
            while let Some(event) = events.recv().await {
                if event["event"] == "done" {
                    return Some(event);
                }
            }
            None
        })
        .await;
        if let Ok(Some(event)) = waited {
            // A report that arrives during the bounded wait after the supervision deadline is
            // the real result: it wins over the deadline error. Other admission errors stay.
            let mut event = event;
            if deadline_hit {
                admission_error = None;
                // The host closed the control pipe itself, so the helper calls its end a
                // cancellation; the host's deadline was a timeout.
                if event["reason"] == "cancelled" && !cancelled {
                    event["reason"] = Value::from("timed_out");
                }
            }
            done = Some(event);
        }
    }
    let confirmed_by_helper = done
        .as_ref()
        .is_some_and(|done| done["cleanup_confirmed"] == true);
    let clean = guard.settle().await;
    if !clean {
        out_task.abort();
        err_task.abort();
        return Err(WorkerError::new(
            "cleanup_failed",
            "Process cleanup could not be verified; the workspace stays reserved until it is",
        ));
    }
    if let Some(error) = admission_error {
        out_task.abort();
        err_task.abort();
        return Err(error);
    }
    let Some(done) = done else {
        out_task.abort();
        err_task.abort();
        if cancelled {
            return Err(WorkerError::new(
                "cancelled",
                "Process was cancelled before start",
            ));
        }
        return Err(unavailable(
            "Native supervisor failed before reporting a completed invocation",
        ));
    };
    if !confirmed_by_helper || done["reason"] == "cleanup_failed" {
        out_task.abort();
        err_task.abort();
        return Err(WorkerError::new(
            "cleanup_failed",
            "The macOS tree helper could not verify process cleanup",
        ));
    }
    let stdout = out_task
        .await
        .map_err(|_| WorkerError::new("process_io", "Output worker failed"))?;
    let stderr = err_task
        .await
        .map_err(|_| WorkerError::new("process_io", "Output worker failed"))?;
    if let Some(error) = done_error(&done) {
        return Err(error);
    }
    input
        .await
        .map_err(|_| WorkerError::new("process_io", "Input worker failed"))??;
    let (stdout, stdout_truncated) = stdout?;
    let (stderr, stderr_truncated) = stderr?;
    directory.validate()?;
    workspace.revalidate().await?;
    let status = done["status"].as_i64().map(|status| status as i32);
    let network_observation = match (&guard.proxy, hosts) {
        (Some(proxy), hosts) if hosts > 0 => Some(super::network_observation(proxy, hosts)),
        _ => None,
    };
    Ok(ProcessOutput {
        exit_code: status
            .filter(|status| libc::WIFEXITED(*status))
            .map(|status| libc::WEXITSTATUS(status)),
        stdout: String::from_utf8_lossy(&stdout).into(),
        stderr: String::from_utf8_lossy(&stderr).into(),
        truncated: stdout_truncated || stderr_truncated,
        cancelled: done["reason"] == "cancelled",
        timed_out: done["reason"] == "timed_out",
        observations: ProcessObservations {
            total_processes: done["peak_processes"].as_u64(),
            limit: limit_name(&done),
        },
        network: network_observation,
        attachment_notes: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::NativeSandboxConfig;

    fn command_output(program: &str, args: &[&str]) -> PathBuf {
        let out = std::process::Command::new(program)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{program} failed");
        PathBuf::from(String::from_utf8(out.stdout).unwrap().trim())
    }

    fn real_toolchain() -> PathBuf {
        let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
        std::fs::canonicalize(command_output(
            rustc.to_str().unwrap(),
            &["--print", "sysroot"],
        ))
        .unwrap()
    }

    fn real_developer_dir() -> PathBuf {
        std::fs::canonicalize(command_output("/usr/bin/xcode-select", &["-p"])).unwrap()
    }

    /// A trusted executable stand-in for the helper (validation only hashes it).
    fn fake_helper(dir: &Path) -> PathBuf {
        let path = dir.join("helper");
        std::fs::write(&path, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn base() -> tempfile::TempDir {
        // Real directory path: /var is a link and `no_links` refuses links.
        let dir =
            tempfile::tempdir_in(std::fs::canonicalize(std::env::temp_dir()).unwrap()).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn sandbox(helper: &Path) -> Sandbox {
        Sandbox {
            native: NativeSandboxConfig {
                macos_path_based_workspace: true,
                macos_system_task_access: true,
                macos_process_tree: Some(MacosProcessTreeConfig {
                    toolchain: real_toolchain(),
                    developer_dir: real_developer_dir(),
                    supervisor: Some(helper.to_owned()),
                }),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn refusal(result: Result<Validated>) -> String {
        let error = result.expect_err("must be refused");
        format!("{}: {}", error.code, error.message)
    }

    #[test]
    fn validation_accepts_the_real_environment() {
        let base = base();
        let helper = fake_helper(base.path());
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let validated = validate(&sandbox(&helper), &workspace).unwrap();
        assert!(validated.sdk_root.is_dir());
        assert!(validated.sdk_root.starts_with(&validated.developer_root));
        assert_eq!(validated.helper, helper);
        assert_eq!(validated.helper_sha256.len(), 64);
    }

    #[test]
    fn validation_refuses_overlaps_in_both_directions() {
        let base = base();
        let helper = fake_helper(base.path());
        let toolchain = real_toolchain();
        // The workspace inside the toolchain, and the toolchain inside the workspace.
        for workspace in [
            toolchain.join("bin"),
            toolchain.parent().unwrap().to_owned(),
        ] {
            let message = refusal(validate(&sandbox(&helper), &workspace));
            assert!(message.contains("overlaps"), "{message}");
        }
        // The helper inside the workspace.
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let inside = fake_helper(&workspace);
        let message = refusal(validate(&sandbox(&inside), &workspace));
        assert!(message.contains("overlaps"), "{message}");
        // The job directory area.
        let area = membership::user_temp_dir()
            .unwrap()
            .join(membership::DIRECTORY);
        let message = refusal(validate(&sandbox(&helper), &area));
        assert!(message.contains("overlaps"), "{message}");
    }

    #[test]
    fn validation_refuses_a_writable_or_linked_helper() {
        let base = base();
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let helper = fake_helper(base.path());
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(refusal(validate(&sandbox(&helper), &workspace)).contains("not writable"));
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&helper, &link).unwrap();
        assert!(refusal(validate(&sandbox(&link), &workspace)).contains("is a link"));
        // A group-writable directory around it is refused as well.
        let loose = base.path().join("loose");
        std::fs::create_dir(&loose).unwrap();
        let inner = fake_helper(&loose);
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(refusal(validate(&sandbox(&inner), &workspace)).contains("not writable"));
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn validation_refuses_a_missing_sdk_and_missing_acceptances() {
        let base = base();
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let helper = fake_helper(base.path());
        let empty = base.path().join("developer");
        std::fs::create_dir(&empty).unwrap();
        let mut broken = sandbox(&helper);
        broken
            .native
            .macos_process_tree
            .as_mut()
            .unwrap()
            .developer_dir = empty;
        assert!(refusal(validate(&broken, &workspace)).contains("SDK"));
        for flag in 0..2 {
            let mut denied = sandbox(&helper);
            if flag == 0 {
                denied.native.macos_path_based_workspace = false;
            } else {
                denied.native.macos_system_task_access = false;
            }
            let error = validate(&denied, &workspace).expect_err("acceptance missing");
            assert_eq!(error.code, "sandbox_requirement_unavailable");
        }
    }

    #[tokio::test]
    async fn the_descriptor_has_the_design_fields_and_the_single_process_one_is_unchanged() {
        let base = base();
        let helper = fake_helper(base.path());
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let workspace = Workspace::open(&workspace).await.unwrap();
        let tree = sandbox(&helper);
        let described = tree.execution_description(&workspace, false).await.unwrap();
        for key in [
            "backend",
            "version",
            "launcher",
            "launcher_sha256",
            "profile_sha256",
            "gate_sha256",
            "supervisor",
            "supervisor_sha256",
            "toolchain",
            "toolchain_cargo_sha256",
            "toolchain_rustc_sha256",
            "developer_root",
            "sdk_root",
            "workspace_binding",
            "requires_trusted_external_workspace_renames",
            "task_access_exception",
            "membership",
            "process_budget",
            "memory",
            "descendants",
            "host_exit_cleanup",
            "helper_loss_cleanup",
            "output_redaction",
            "resource_limits",
        ] {
            assert!(!described[key].is_null(), "{key} missing");
        }
        assert_eq!(described["backend"], "seatbelt-tree");
        assert_eq!(described["version"], 4);
        assert_eq!(
            described["protected_paths"],
            crate::protected_paths::POLICY_VERSION
        );
        assert_eq!(described["network"], false);
        assert!(described["network_proxy"].is_null());
        assert_eq!(
            described["native_configuration"]["macos_process_tree"]["developer_dir"],
            json!(real_developer_dir())
        );
        // Without the tree selection the descriptor is the single-process one, field for field.
        let mut single = tree.clone();
        single.native.macos_process_tree = None;
        let before = macos::description(&single, &workspace, false).unwrap();
        let after = single
            .execution_description(&workspace, false)
            .await
            .unwrap();
        assert_eq!(after["backend"], "seatbelt-single-process");
        assert_eq!(after["configuration_version"], 10);
        for (key, value) in before.as_object().unwrap() {
            // The shared contract rewrites `network` from the proxy facts.
            if key == "network" {
                continue;
            }
            assert_eq!(&after[key], value, "{key}");
        }
        assert!(after["native_configuration"]["macos_process_tree"].is_null());
        // The tree descriptor reuses these single-process facts verbatim.
        for key in [
            "workspace_binding",
            "requires_trusted_external_workspace_renames",
            "task_access_exception",
        ] {
            assert_eq!(described[key], before[key], "{key}");
        }
    }

    /// D4b-2: the descriptor binds the exact host set (`hosts_digest`), not only its number.
    /// Two sandboxes with one host each give descriptions that differ in the digest, and
    /// verifying the `{a}` description against the `{b}` sandbox ends `sandbox_contract_changed`.
    /// A proxy needs the CA bundle to pass `ca_bundle_ok`; where it does not, the test says so
    /// and returns, unless `REQUIRE_MACOS_TREE` is set (CI), where it fails.
    #[tokio::test]
    async fn the_descriptor_binds_the_exact_hosts_not_their_number() {
        if let Err(reason) = ca_bundle_ok(Path::new(profile::CA_BUNDLE), Path::new(CA_DIR)) {
            assert!(
                std::env::var_os("REQUIRE_MACOS_TREE").is_none(),
                "REQUIRE_MACOS_TREE is set but the CA bundle is not usable: {reason}"
            );
            eprintln!("SKIP hosts_digest descriptor test: {reason}");
            return;
        }
        let base = base();
        let helper = fake_helper(base.path());
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let workspace = Workspace::open(&workspace).await.unwrap();
        let with_hosts = |entry: &str| {
            let mut sandbox = sandbox(&helper);
            sandbox.native.net_allowlist = crate::net_proxy::Allowlist::from_entries([entry]);
            sandbox
        };
        let a = with_hosts("a.example:443");
        let b = with_hosts("b.example:443");
        let described_a = a.execution_description(&workspace, false).await.unwrap();
        let described_b = b.execution_description(&workspace, false).await.unwrap();
        for described in [&described_a, &described_b] {
            assert_eq!(described["network"], "proxy");
            assert_eq!(described["network_proxy"]["hosts"], 1);
        }
        assert_eq!(
            described_a["hosts_digest"],
            json!(a.native.net_allowlist.digest())
        );
        assert_eq!(
            described_b["hosts_digest"],
            json!(b.native.net_allowlist.digest())
        );
        assert_ne!(described_a["hosts_digest"], described_b["hosts_digest"]);
        // The same sandbox verifies its own description; the other host set does not.
        a.verify_execution_description(&workspace, false, &described_a)
            .await
            .unwrap();
        let error = b
            .verify_execution_description(&workspace, false, &described_a)
            .await
            .unwrap_err();
        assert_eq!(error.code, "sandbox_contract_changed");
    }

    #[tokio::test]
    async fn the_toolchain_dirs_change_the_descriptor_and_are_checked_at_every_launch() {
        let base = base();
        crate::runtime::toolchain_dirs::allow_root_for_tests(base.path());
        let helper = fake_helper(base.path());
        let workspace_dir = base.path().join("ws");
        std::fs::create_dir(&workspace_dir).unwrap();
        let workspace = Workspace::open(&workspace_dir).await.unwrap();
        let (a, b) = (base.path().join("tools-a"), base.path().join("tools-b"));
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        let describe = |dirs: Vec<PathBuf>| {
            let mut sandbox = sandbox(&helper);
            sandbox.native.macos_toolchain_dirs = dirs;
            let workspace = &workspace;
            async move { sandbox.execution_description(workspace, false).await }
        };
        let none = describe(vec![]).await.unwrap();
        assert!(none["toolchain_dirs"].is_null());
        let with_a = describe(vec![a.clone()]).await.unwrap();
        let with_both = describe(vec![b.clone(), a.clone()]).await.unwrap();
        assert_eq!(with_a["toolchain_dirs"], json!([a]));
        assert_eq!(with_both["toolchain_dirs"], json!([a, b]));
        // Another list is another approval; the same list in another order is the same one.
        assert_ne!(none, with_a);
        assert_ne!(with_a, with_both);
        let reordered = describe(vec![a.clone(), b.clone()]).await.unwrap();
        assert_eq!(with_both["toolchain_dirs"], reordered["toolchain_dirs"]);
        // Refused at launch: an invalid list, and a directory that overlaps the workspace.
        let mut bad = sandbox(&helper);
        bad.native.macos_toolchain_dirs = vec![base.path().join("missing")];
        let message = refusal(validate(&bad, &workspace_dir));
        assert!(message.contains("does not exist"), "{message}");
        let mut overlapping = sandbox(&helper);
        overlapping.native.macos_toolchain_dirs = vec![base.path().to_owned()];
        let message = refusal(validate(&overlapping, &workspace_dir));
        assert!(message.contains("overlaps the workspace"), "{message}");
        overlapping.native.macos_toolchain_dirs = vec![workspace_dir.join("inside")];
        std::fs::create_dir(workspace_dir.join("inside")).unwrap();
        let message = refusal(validate(&overlapping, &workspace_dir));
        assert!(message.contains("overlaps the workspace"), "{message}");
    }

    fn check<'a>(
        gate: libc::pid_t,
        helper: libc::pid_t,
        host: libc::pid_t,
        job: &'a JobDir,
    ) -> GateCheck<'a> {
        GateCheck {
            gate,
            pgid: gate,
            helper,
            host,
            canary: &job.canary,
            fence: &job.fence,
            proxy_listeners: None,
            budget: 8,
            nproc_limit: Some(16),
        }
    }

    #[test]
    fn the_gate_check_refuses_a_process_that_is_not_a_member() {
        use std::os::unix::process::CommandExt;
        let job = JobDir::create().unwrap();
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("30")
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        let me = std::process::id() as libc::pid_t;
        // The family chain and the group are right, so the fingerprint is what fails.
        let result = verify_gate(&check(pid, me, unsafe { libc::getppid() }, &job));
        let _ = child.kill();
        let _ = child.wait();
        let _ = job.remove();
        let reason = result.expect_err("a plain child is not a member");
        assert!(reason.contains("not sandboxed"), "{reason}");
    }

    #[test]
    fn the_gate_check_refuses_a_wrong_group_a_wrong_parent_and_a_missing_process() {
        let job = JobDir::create().unwrap();
        let me = std::process::id() as libc::pid_t;
        let mut wrong_group = check(me, me, me, &job);
        wrong_group.pgid = 1;
        assert!(verify_gate(&wrong_group).is_err());
        assert!(verify_gate(&check(me, me, me, &job)).is_err());
        assert!(verify_gate(&check(i32::MAX - 1, me, me, &job)).is_err());
        let _ = job.remove();
    }

    /// A sandboxed process that looks like the gate: its own process group, the profile
    /// applied, the start gate left closed. Returns the child and the pipe's write end.
    fn gate_standin(job: &JobDir, workspace: &Path) -> (std::process::Child, libc::c_int) {
        use std::os::unix::process::CommandExt;
        let params = ProfileParams {
            workspace: std::fs::canonicalize(workspace).unwrap(),
            private_tmp: job.private.clone(),
            toolchain: real_toolchain(),
            developer_root: profile::developer_root(&real_developer_dir()),
            canary: job.canary.clone(),
            toolchain_dirs: Vec::new(),
            writable: false,
            proxy_port: 0,
            plan: Default::default(),
        };
        let argv = params
            .sandbox_exec_argv(&["/bin/sleep".to_owned(), "30".to_owned()])
            .unwrap();
        let (read_fd, write_fd) = profile::test_support::cloexec_pipe();
        let mut command = std::process::Command::new(&argv[0]);
        command
            .args(&argv[1..])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .process_group(0);
        profile::test_support::gate_on_fd3(&mut command, read_fd);
        let child = command.spawn().unwrap();
        unsafe { libc::close(read_fd) };
        (child, write_fd)
    }

    #[test]
    fn the_gate_check_accepts_a_sandboxed_gate_and_refuses_a_host_that_is_a_member() {
        let base = base();
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let job = JobDir::create().unwrap();
        let (mut child, write_fd) = gate_standin(&job, &workspace);
        let pid = child.id() as libc::pid_t;
        let me = std::process::id() as libc::pid_t;
        let parent = unsafe { libc::getppid() };
        // The profile is applied a moment after the process exists.
        let until = Instant::now() + Duration::from_secs(10);
        let positive = loop {
            let result = verify_gate(&check(pid, me, parent, &job));
            if result.is_ok() || Instant::now() >= until {
                break result;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        // The negatives share the one live gate.
        let host_member = verify_gate_with(&check(pid, me, parent, &job), &|_| true);
        let mut wrong_group = check(pid, me, parent, &job);
        wrong_group.pgid = pid + 1;
        let wrong_group = verify_gate(&wrong_group);
        let mut no_limit = check(pid, me, parent, &job);
        no_limit.nproc_limit = None;
        let no_limit = verify_gate(&no_limit);
        let wrong_helper = verify_gate(&check(pid, parent, parent, &job));
        unsafe {
            libc::killpg(pid, libc::SIGKILL);
            libc::close(write_fd);
        }
        let _ = child.wait();
        let _ = job.remove();
        positive.expect("a sandboxed gate passes");
        assert!(
            host_member
                .expect_err("host member")
                .contains("host itself")
        );
        assert!(wrong_group.is_err());
        assert!(no_limit.expect_err("no limit").contains("process limit"));
        assert!(wrong_helper.is_err());
    }

    #[test]
    fn the_process_limit_must_be_plausible() {
        assert!(check_nproc(Some(20), 10, Some(100)).is_ok());
        assert!(check_nproc(Some(20), 10, None).is_ok());
        assert!(check_nproc(None, 10, Some(100)).is_err());
        assert!(check_nproc(Some(0), 0, Some(100)).is_err());
        assert!(check_nproc(Some(5), 10, Some(100)).is_err());
        assert!(check_nproc(Some(101), 10, Some(100)).is_err());
    }

    #[test]
    fn the_gate_stays_closed_without_the_requested_headroom() {
        // limit - (baseline - 1) is the budget the job really has (the root is counted).
        assert!(check_headroom(Some(427), Some(300), 128, None).is_ok());
        assert!(check_headroom(Some(500), Some(300), 128, None).is_ok());
        let tight = check_headroom(Some(400), Some(300), 128, None).unwrap_err();
        assert!(tight.contains("effective process budget is 101"), "{tight}");
        assert!(tight.contains("requested 128"), "{tight}");
        assert!(tight.contains("kern.maxprocperuid"), "{tight}");
        // A limit equal to the hard limit names the hard limit, not the kernel ceiling.
        let hard = check_headroom(Some(400), Some(300), 128, Some(400)).unwrap_err();
        assert!(hard.contains("RLIMIT_NPROC"), "{hard}");
        assert!(!hard.contains("kern.maxprocperuid"), "{hard}");
        // A limit below the baseline is no headroom at all, not an underflow.
        let below = check_headroom(Some(10), Some(300), 128, None).unwrap_err();
        assert!(below.contains("effective process budget is 0"), "{below}");
        // A helper that does not report both numbers is not trusted.
        assert!(check_headroom(None, Some(1), 1, None).is_err());
        assert!(check_headroom(Some(100), None, 1, None).is_err());
    }

    #[test]
    fn the_token_reaches_the_environment_only() {
        let base = base();
        let helper = fake_helper(base.path());
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let sandbox = sandbox(&helper);
        let validated = validate(&sandbox, &workspace).unwrap();
        let job = JobDir::create().unwrap();
        let root = File::open(&workspace).unwrap();
        let token = net_proxy::server::generate_token();
        let launch = build_launch(
            &sandbox,
            &validated,
            &job,
            true,
            &["/usr/bin/true".to_owned()],
            &std::fs::canonicalize(&workspace).unwrap(),
            &std::fs::canonicalize(&workspace).unwrap(),
            &root,
            &root,
            Some((token.as_str(), 4242, true)),
            &crate::runtime::launch_scan::LaunchPlan::default(),
        )
        .unwrap();
        let _ = job.remove();
        assert!(launch.helper_args.is_empty());
        assert!(
            launch
                .description
                .sandbox_exec_argv
                .iter()
                .all(|arg| !arg.contains(&token))
        );
        assert!(
            launch
                .description
                .environment
                .iter()
                .any(|entry| entry.contains(&token))
        );
        assert!(
            launch
                .description
                .sandbox_exec_argv
                .contains(&"PROXY_PORT=4242".to_owned())
        );
    }

    #[tokio::test]
    async fn live_and_final_output_never_hold_the_token_even_split_or_capped() {
        use tokio::io::AsyncWriteExt;
        let token = net_proxy::server::generate_token();
        let (mut writer, reader) = tokio::io::duplex(64);
        let live = Arc::new(LiveOutput::default());
        let task = tokio::spawn(drain_redacted(
            reader,
            // Small cap: a cap applied before redaction would cut the token in half.
            40,
            Some(live.clone()),
            false,
            run_redactor(Some(&token)),
        ));
        let (first, second) = token.split_at(20);
        let basic = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD.encode(format!("run:{token}"))
        };
        writer
            .write_all(format!("a {first}").as_bytes())
            .await
            .unwrap();
        writer.flush().await.unwrap();
        writer
            .write_all(format!("{second} b {basic} c").as_bytes())
            .await
            .unwrap();
        drop(writer);
        let (bytes, truncated) = task.await.unwrap().unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains(&token) && !text.contains(&basic), "{text}");
        assert!(text.starts_with("a <redacted> b <redacted>"), "{text}");
        assert!(!truncated);
        let log = live.stdout.lock().await;
        let live_text = String::from_utf8_lossy(&log.bytes).into_owned();
        assert!(
            !live_text.contains(&token) && !live_text.contains(&basic),
            "{live_text}"
        );
        assert!(live_text.contains("<redacted>"));
    }

    /// The network plan is a decision, not a downgrade (design 3.8): no hosts is `Offline`
    /// whatever the CA looks like, and hosts with a CA problem are an error with the CA code,
    /// never an offline plan. Pure: it does not install the process-global hooks.
    #[test]
    fn the_network_plan_is_offline_without_hosts_and_an_error_without_a_trusted_ca() {
        let none = Sandbox::default();
        assert_eq!(network_plan(&none).unwrap(), Network::Offline);
        let mut hosts = Sandbox::default();
        hosts.native.net_allowlist = crate::net_proxy::Allowlist::from_entries(["example.com"]);
        let ca = ca_bundle_ok(Path::new(profile::CA_BUNDLE), Path::new(CA_DIR));
        match (network_plan(&hosts), ca) {
            (Ok(Network::Proxy { hosts, .. }), Ok(())) => assert_eq!(hosts, 1),
            (Err(error), Err(_)) => assert_eq!(error.code, "sandbox_network_ca_missing"),
            (plan, ca) => panic!("the plan {plan:?} does not follow the CA check {ca:?}"),
        }
        // A bundle that does not exist is an error of the rule, with this platform's fix.
        let reason = ca_bundle_ok(Path::new("/nonexistent/ca.pem"), Path::new(CA_DIR))
            .expect_err("a missing bundle is not trusted");
        let error = net_failure::ca_missing(net_failure::Detail::Fixed(reason));
        assert_eq!(error.code, "sandbox_network_ca_missing");
        assert!(!error.message.contains("nonexistent"), "{}", error.message);
        assert!(
            error.message.contains("/private/etc/ssl/cert.pem"),
            "{}",
            error.message
        );
    }

    /// A start gate failure in a network run reaches the model: no part of its text may be in
    /// the error. Outside a network run the text stays as it was.
    #[test]
    fn a_gate_failure_in_a_network_run_carries_no_text_of_the_check() {
        let proxy = "the proxy listener of /Users/someone/x proxy is not owned by the helper";
        let error = gate_failure(true, proxy);
        assert_eq!(error.code, "network_unavailable", "{}", error.message);
        assert!(error.message.contains("the program did not start"));
        let other = "the canary of /Users/someone/x leaked";
        let error = gate_failure(true, other);
        assert_eq!(error.code, "sandbox_unavailable", "{}", error.message);
        assert!(
            error.message.contains("ww sandbox doctor"),
            "{}",
            error.message
        );
        for (why, error) in [(proxy, gate_failure(true, proxy)), (other, error)] {
            for part in [why, "/Users", "someone", "canary", "listener of"] {
                assert!(!error.message.contains(part), "{part}: {}", error.message);
            }
        }
        // Without the network the text stays: the general audit of tool errors is out of scope.
        let error = gate_failure(false, other);
        assert_eq!(error.code, "sandbox_unavailable");
        assert!(error.message.contains(other), "{}", error.message);
        let error = gate_failure(false, proxy);
        assert_eq!(error.code, "sandbox_unavailable");
        assert!(error.message.contains(proxy), "{}", error.message);
    }

    #[test]
    fn the_strict_dual_stack_bind_fails_closed_without_ipv6() {
        use std::net::{SocketAddr, TcpListener};
        let both = net_proxy::server::bind_loopback_dual_strict().unwrap();
        assert_eq!(both.len(), 2);
        assert_eq!(
            both[0].local_addr().unwrap().port(),
            both[1].local_addr().unwrap().port()
        );
        drop(both);
        let inject = |addr: SocketAddr| -> io::Result<TcpListener> {
            if addr.is_ipv6() {
                Err(io::Error::from(io::ErrorKind::AddrNotAvailable))
            } else {
                TcpListener::bind(addr)
            }
        };
        let error = net_proxy::server::bind_dual_strict_with(&inject).expect_err("no IPv6");
        assert_eq!(error.code, "proxy_bind_failed");
        assert!(error.message.contains("[::1]"), "{}", error.message);
    }

    /// A scanner that reports what the test says and records every signal.
    #[derive(Clone, Default)]
    struct Fake {
        members: Arc<Mutex<Vec<(libc::pid_t, u64)>>>,
        member: Arc<std::sync::atomic::AtomicBool>,
        id: Arc<std::sync::atomic::AtomicU64>,
        signals: Arc<Mutex<Vec<(libc::pid_t, libc::c_int)>>>,
        scans: Arc<std::sync::atomic::AtomicUsize>,
        /// A SIGKILL empties the list.
        kill_empties: bool,
    }

    impl Scanner for Fake {
        fn members(&self) -> io::Result<Vec<(libc::pid_t, u64)>> {
            self.scans.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(lock(&self.members).clone())
        }
        fn is_member(&self, _pid: libc::pid_t) -> bool {
            self.member.load(std::sync::atomic::Ordering::SeqCst)
        }
        fn unique_id(&self, _pid: libc::pid_t) -> Option<u64> {
            Some(self.id.load(std::sync::atomic::Ordering::SeqCst))
        }
        fn signal(&self, pid: libc::pid_t, signal: libc::c_int) {
            lock(&self.signals).push((pid, signal));
            if self.kill_empties && signal == libc::SIGKILL {
                lock(&self.members).clear();
            }
        }
    }

    const SHORT: Duration = Duration::from_millis(300);
    const STEP: Duration = Duration::from_millis(5);

    #[test]
    fn the_host_teardown_of_an_empty_job_succeeds_quickly() {
        let started = Instant::now();
        let fake = Fake::default();
        assert!(host_teardown(&fake, &|| true, Duration::from_secs(2), STEP));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(fake.scans.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(lock(&fake.signals).is_empty());
    }

    #[test]
    fn the_host_teardown_never_signals_a_non_member_with_anything_but_stop_and_continue() {
        // The scan listed a pid that is no longer (or never was) a member: a recycled pid.
        let fake = Fake {
            members: Arc::new(Mutex::new(vec![(4242, 7)])),
            ..Default::default()
        };
        assert!(!host_teardown(&fake, &|| true, SHORT, STEP));
        let signals = lock(&fake.signals).clone();
        assert!(!signals.is_empty());
        for (pid, signal) in &signals {
            assert_eq!(*pid, 4242);
            assert!(
                *signal == libc::SIGSTOP || *signal == libc::SIGCONT,
                "signal {signal}"
            );
        }
        // A member whose unique id changed is a recycled pid as well.
        let fake = Fake {
            members: Arc::new(Mutex::new(vec![(4243, 7)])),
            member: Arc::new(true.into()),
            id: Arc::new(8.into()),
            ..Default::default()
        };
        assert!(!host_teardown(&fake, &|| true, SHORT, STEP));
        assert!(
            lock(&fake.signals)
                .iter()
                .all(|(_, signal)| *signal != libc::SIGKILL)
        );
    }

    #[test]
    fn the_host_teardown_kills_a_confirmed_member_and_ends_after_two_empty_scans() {
        let fake = Fake {
            members: Arc::new(Mutex::new(vec![(4244, 9)])),
            member: Arc::new(true.into()),
            id: Arc::new(9.into()),
            kill_empties: true,
            ..Default::default()
        };
        assert!(host_teardown(&fake, &|| true, Duration::from_secs(2), STEP));
        assert_eq!(
            *lock(&fake.signals),
            vec![(4244, libc::SIGSTOP), (4244, libc::SIGKILL)]
        );
    }

    #[test]
    fn an_untrusted_fingerprint_stops_the_scan_before_it_starts() {
        let fake = Fake::default();
        assert!(!host_teardown(
            &fake,
            &|| false,
            Duration::from_secs(2),
            STEP
        ));
        assert_eq!(fake.scans.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn the_host_side_has_no_process_group_signal() {
        let source = include_str!("macos_tree.rs");
        let production = source.split("#[cfg(test)]\nmod tests").next().unwrap();
        for line in production
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
        {
            assert!(!line.contains("killpg("), "{line}");
        }
    }

    /// Removes the temporary base of a test job when the test ends, also when it fails.
    struct BaseGuard(std::path::PathBuf);

    impl Drop for BaseGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn cleanup_with(fake: Fake, lease: &Arc<()>) -> (Cleanup, BaseGuard) {
        let base = base();
        let path = std::fs::canonicalize(base.path()).unwrap();
        let job = JobDir::create_in(&path).unwrap();
        // The base outlives the `TempDir` handle on purpose: a retained cleanup may keep using
        // the job after the test body ended its assertions; the guard removes it at the end.
        let guard = BaseGuard(base.keep());
        let mut cleanup = Cleanup::new(job, Some(lease.clone() as Lease));
        cleanup.scanner = Box::new(fake);
        cleanup.limit = SHORT;
        cleanup.retry_step = Duration::from_millis(10);
        (cleanup, guard)
    }

    #[tokio::test]
    async fn a_dropped_settle_with_an_unconfirmed_cleanup_keeps_the_lease() {
        let lease = Arc::new(());
        let fake = Fake {
            members: Arc::new(Mutex::new(vec![(4245, 1)])),
            member: Arc::new(true.into()),
            id: Arc::new(1.into()),
            ..Default::default()
        };
        let members = fake.members.clone();
        let (mut cleanup, _base) = cleanup_with(fake, &lease);
        cleanup.retry_for = Duration::from_secs(30);
        let root = cleanup.job.as_ref().unwrap().root.clone();
        let base = root.parent().unwrap().parent().unwrap().to_owned();
        let mut guard = JobGuard {
            cleanup: Some(cleanup),
            control: None,
            proxy: None,
        };
        // The scan takes 300 ms; the future is dropped long before it ends.
        let settled = tokio::time::timeout(Duration::from_millis(50), guard.settle()).await;
        assert!(settled.is_err(), "the settle must still have been running");
        drop(guard);
        std::thread::sleep(Duration::from_millis(900));
        assert_eq!(Arc::strong_count(&lease), 2, "the lease was released");
        assert!(root.exists());
        // The retry thread releases it once two scans find nothing.
        lock(&members).clear();
        let until = Instant::now() + Duration::from_secs(10);
        while Arc::strong_count(&lease) > 1 {
            assert!(Instant::now() < until, "the lease was never released");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!root.exists());
        let _ = std::fs::remove_dir_all(base);
    }

    static JOB_BASE: Mutex<Option<PathBuf>> = Mutex::new(None);

    fn slow_create() -> Result<JobDir> {
        std::thread::sleep(Duration::from_millis(300));
        let base = lock(&JOB_BASE).clone().unwrap();
        JobDir::create_in(&base)
    }

    #[tokio::test]
    async fn a_dropped_job_creation_removes_what_it_created() {
        let base = base();
        let path = std::fs::canonicalize(base.path()).unwrap();
        *lock(&JOB_BASE) = Some(path.clone());
        let created =
            tokio::time::timeout(Duration::from_millis(50), create_job_with(slow_create)).await;
        assert!(
            created.is_err(),
            "the creation must still have been running"
        );
        // The creation finishes after about 300 ms and the thread then removes the result.
        std::thread::sleep(Duration::from_millis(1200));
        let area = path.join("werk_tree");
        let left: Vec<_> = std::fs::read_dir(&area)
            .map(|entries| entries.flatten().map(|e| e.file_name()).collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "left in {}: {left:?}", area.display());
        // A kept future gets its job.
        let job = create_job_with(slow_create).await.unwrap();
        assert!(job.root.exists());
        job.remove().unwrap();
        *lock(&JOB_BASE) = None;
    }

    fn run_files(store: &Path) -> usize {
        std::fs::read_dir(store)
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| e.file_name().to_string_lossy().contains(".run-"))
                    .count()
            })
            .unwrap_or(0)
    }

    /// Review P3 I2: the post-run check runs only once the cleanup is confirmed. While a
    /// survivor can still write, the run file stays (locked) and nothing is walked; the check
    /// runs in the retry that confirms, and then sees what the survivor wrote.
    #[tokio::test]
    async fn the_post_run_check_waits_for_a_confirmed_cleanup() {
        use crate::runtime::review_guard::{self, Settings};
        use std::os::fd::AsFd;
        let lease = Arc::new(());
        let fake = Fake {
            members: Arc::new(Mutex::new(vec![(4245, 1)])),
            member: Arc::new(true.into()),
            id: Arc::new(1.into()),
            ..Default::default()
        };
        let members = fake.members.clone();
        let (mut cleanup, _base) = cleanup_with(fake, &lease);
        cleanup.retry_for = Duration::from_secs(30);
        let work = base();
        let root = std::fs::canonicalize(work.path()).unwrap().join("ws");
        std::fs::create_dir(&root).unwrap();
        let store = root.parent().unwrap().join("store");
        let mut settings = Settings::at(&store);
        settings.hard_dirs = Some(Vec::new());
        let handle = File::open(&root).unwrap();
        let (_plan, guard) =
            review_guard::begin(settings.clone(), handle.as_fd(), root.clone(), true, false)
                .await
                .unwrap();
        let reviewed = review::Reviewed::with_slot(review::ReviewSlot::new(guard));
        cleanup.review = Some(reviewed.hand_over());
        assert_eq!(run_files(&store), 1);
        // Unconfirmed: nothing walked, the run file stays, and the check has not run.
        assert!(!cleanup.run(Duration::ZERO));
        assert_eq!(run_files(&store), 1, "the run file went before the cleanup");
        // The survivor writes something only a post-run walk can find.
        std::fs::create_dir(root.join(".vscode")).unwrap();
        cleanup.retain();
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(run_files(&store), 1, "the check ran before confirmation");
        lock(&members).clear();
        let until = Instant::now() + Duration::from_secs(10);
        while run_files(&store) > 0 {
            assert!(Instant::now() < until, "the check never ran");
            std::thread::sleep(Duration::from_millis(20));
        }
        let opened = settings.open_existing_store().unwrap().unwrap();
        let listing = crate::runtime::review_ops::list_all(&opened).unwrap();
        assert!(
            listing
                .workspaces
                .iter()
                .any(|w| w.findings.iter().any(|f| f.path.ends_with(".vscode"))),
            "{listing:?}"
        );
    }

    #[test]
    fn an_oversized_job_is_named_by_its_cause() {
        let limit = crate::runtime::macos_tree_supervisor::MAX_JOB_BYTES;
        assert!(job_size_error(limit, 10).is_none());
        let own = job_size_error(limit + 100, 10).unwrap();
        assert_eq!(own.code, "sandbox_scan_limit");
        assert!(own.message.contains("arguments"), "{}", own.message);
        let paths = job_size_error(limit + 1, limit / 2).unwrap();
        assert!(
            paths.message.contains("protected paths"),
            "{}",
            paths.message
        );
    }

    #[test]
    fn a_failed_cleanup_keeps_the_lease_and_the_directories_and_a_retry_releases_them() {
        let lease = Arc::new(());
        let fake = Fake {
            members: Arc::new(Mutex::new(vec![(4245, 1)])),
            member: Arc::new(true.into()),
            id: Arc::new(1.into()),
            ..Default::default()
        };
        let members = fake.members.clone();
        let (mut cleanup, _base) = cleanup_with(fake, &lease);
        let root = cleanup.job.as_ref().unwrap().root.clone();
        assert!(!cleanup.run(Duration::ZERO));
        assert_eq!(Arc::strong_count(&lease), 2, "the lease is still held");
        assert!(root.exists() && cleanup.job.is_some());
        // In the background the same job is retried while the member exists...
        cleanup.retry_for = Duration::from_secs(30);
        let base = root.parent().unwrap().parent().unwrap().to_owned();
        cleanup.retain();
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(
            Arc::strong_count(&lease),
            2,
            "still held while a member exists"
        );
        assert!(root.exists());
        // ...and released once two scans find nothing.
        lock(&members).clear();
        let until = Instant::now() + Duration::from_secs(10);
        while Arc::strong_count(&lease) > 1 {
            assert!(Instant::now() < until, "the lease was never released");
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!root.exists());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn a_replaced_canary_leaves_the_job_unconfirmed_and_deletes_nothing() {
        let lease = Arc::new(());
        let (mut cleanup, _base) = cleanup_with(Fake::default(), &lease);
        let (root, canary) = {
            let job = cleanup.job.as_ref().unwrap();
            (job.root.clone(), job.canary.clone())
        };
        // A new file takes the canary's place (created first, so its inode differs).
        let other = root.join("other");
        std::fs::write(&other, b"").unwrap();
        std::fs::rename(&other, &canary).unwrap();
        assert!(!cleanup.run(Duration::ZERO));
        assert_eq!(Arc::strong_count(&lease), 2, "the lease is still held");
        assert!(root.exists() && canary.exists(), "nothing was deleted");
    }

    #[test]
    fn directories_removed_by_the_helper_after_its_confirmed_done_release_the_lease() {
        let lease = Arc::new(());
        let (mut cleanup, _base) = cleanup_with(Fake::default(), &lease);
        let (root, private) = {
            let job = cleanup.job.as_ref().unwrap();
            (job.root.clone(), job.private.clone())
        };
        let base = root.parent().unwrap().parent().unwrap().to_owned();
        std::fs::remove_dir_all(&private).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        // The report reader saw `done` with cleanup_confirmed and dirs_removed.
        let (read_fd, write_fd) = profile::test_support::cloexec_pipe();
        let read = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(read_fd) };
        let mut write = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(write_fd) };
        let mut events = report_events_flagged(read, cleanup.helper_removed.clone());
        write
            .write_all(b"{\"event\":\"done\",\"cleanup_confirmed\":true,\"dirs_removed\":true}\n")
            .unwrap();
        drop(write);
        assert!(cleanup.run(Duration::ZERO));
        assert_eq!(Arc::strong_count(&lease), 1, "the lease is released");
        let _ = events.try_recv();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn a_job_directory_removed_by_someone_else_is_unconfirmed_and_keeps_the_lease() {
        let lease = Arc::new(());
        // Even a scanner that would report "empty" must not be believed.
        let (mut cleanup, _base) = cleanup_with(Fake::default(), &lease);
        let (root, private) = {
            let job = cleanup.job.as_ref().unwrap();
            (job.root.clone(), job.private.clone())
        };
        let base = root.parent().unwrap().parent().unwrap().to_owned();
        std::fs::remove_dir_all(&private).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        // A `done` that did not claim the removal does not help either.
        let (read_fd, write_fd) = profile::test_support::cloexec_pipe();
        let read = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(read_fd) };
        let mut write = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(write_fd) };
        let mut events = report_events_flagged(read, cleanup.helper_removed.clone());
        write
            .write_all(b"{\"event\":\"done\",\"cleanup_confirmed\":true,\"dirs_removed\":false}\n")
            .unwrap();
        drop(write);
        assert!(!cleanup.run(Duration::ZERO));
        assert_eq!(Arc::strong_count(&lease), 2, "the lease is still held");
        assert!(cleanup.job.is_some());
        let _ = events.try_recv();
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn the_real_scan_is_refused_without_the_canary() {
        let job = JobDir::create().unwrap();
        let scanner = FingerprintScanner {
            canary: job.canary.clone(),
            fence: job.fence.clone(),
        };
        assert!(scanner.members().is_ok());
        std::fs::remove_file(&job.canary).unwrap();
        assert_eq!(
            scanner.members().unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let _ = job.remove();
    }

    #[test]
    fn a_clean_run_removes_the_directories_and_releases_the_lease_at_once() {
        let lease = Arc::new(());
        let (mut cleanup, _base) = cleanup_with(Fake::default(), &lease);
        let root = cleanup.job.as_ref().unwrap().root.clone();
        let base = root.parent().unwrap().parent().unwrap().to_owned();
        assert!(cleanup.run(Duration::ZERO));
        assert_eq!(Arc::strong_count(&lease), 1);
        assert!(!root.exists());
        let _ = std::fs::remove_dir_all(base);
    }

    #[test]
    fn an_oversized_report_line_is_a_helper_failure() {
        let (read_fd, write_fd) = profile::test_support::cloexec_pipe();
        let read = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(read_fd) };
        let mut write = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(write_fd) };
        let mut events = report_events(read);
        let writer = std::thread::spawn(move || {
            write.write_all(b"{\"event\":\"ok\"}\n").unwrap();
            // Longer than the limit, newline included, then a valid line that must not count.
            let long = vec![b'x'; REPORT_LINE_LIMIT as usize + 10];
            let _ = write.write_all(&long);
            let _ = write.write_all(b"\n{\"event\":\"late\"}\n");
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert_eq!(events.recv().await.unwrap()["event"], "ok");
            assert!(events.recv().await.is_none(), "the channel closes");
        });
        let _ = writer.join();
        // The longest accepted line still passes.
        let (read_fd, write_fd) = profile::test_support::cloexec_pipe();
        let read = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(read_fd) };
        let mut write = unsafe { <File as std::os::fd::FromRawFd>::from_raw_fd(write_fd) };
        let mut events = report_events(read);
        let padding =
            "y".repeat(REPORT_LINE_LIMIT as usize - "{\"event\":\"big\",\"p\":\"\"}".len());
        let line = format!("{{\"event\":\"big\",\"p\":\"{padding}\"}}\n");
        assert_eq!(line.len() as u64, REPORT_LINE_LIMIT + 1);
        let writer = std::thread::spawn(move || {
            write.write_all(line.as_bytes()).unwrap();
        });
        runtime.block_on(async {
            assert_eq!(events.recv().await.unwrap()["event"], "big");
        });
        let _ = writer.join();
    }

    #[test]
    fn paths_with_dot_components_are_refused_and_overlap_is_checked_canonically() {
        let base = base();
        let helper = fake_helper(base.path());
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let mut dotted = sandbox(&helper);
        let tree = dotted.native.macos_process_tree.as_mut().unwrap();
        tree.toolchain = tree.toolchain.join("bin/..");
        assert!(refusal(validate(&dotted, &workspace)).contains("`.` or `..`"));
        let mut dotted = sandbox(&helper);
        let tree = dotted.native.macos_process_tree.as_mut().unwrap();
        tree.developer_dir = tree.developer_dir.join("usr/..");
        assert!(refusal(validate(&dotted, &workspace)).contains("`.` or `..`"));
        let mut dotted = sandbox(&helper);
        dotted
            .native
            .macos_process_tree
            .as_mut()
            .unwrap()
            .supervisor = Some(base.path().join("sub/../helper"));
        assert!(refusal(validate(&dotted, &workspace)).contains("`.` or `..`"));
        // A workspace given with `..` is canonicalised before the overlap check.
        let sneaky = real_toolchain().join("bin").join("..").join("bin");
        let message = refusal(validate(&sandbox(&helper), &sneaky));
        assert!(message.contains("overlaps"), "{message}");
    }

    #[test]
    fn the_digest_cache_notices_a_rewrite_that_keeps_size_and_mtime() {
        let base = base();
        let path = base.path().join("binary");
        std::fs::write(&path, b"aaaa").unwrap();
        let first = digest(&path).unwrap();
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        // Same inode, same size, same mtime: only the ctime moves.
        std::thread::sleep(Duration::from_millis(20));
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at_for_test(b"bbbb");
        file.set_modified(mtime).unwrap();
        drop(file);
        let second = digest(&path).unwrap();
        assert_ne!(first, second);
    }

    trait WriteAtForTest {
        fn write_all_at_for_test(&self, bytes: &[u8]);
    }
    impl WriteAtForTest for File {
        fn write_all_at_for_test(&self, bytes: &[u8]) {
            std::os::unix::fs::FileExt::write_all_at(self, bytes, 0).unwrap();
        }
    }
}
