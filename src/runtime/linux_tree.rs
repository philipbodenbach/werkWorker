//! Linux process-tree profile (`bubblewrap-tree`).
//!
//! The default Linux backend bounds every process with rlimits and relies on the PID
//! namespace for cleanup. This opt-in profile adds what a build needs: one transient systemd
//! user scope per job whose cgroup v2 limits (`pids.max`, `memory.max`, no swap) bound the
//! whole program tree, a read-only Rust toolchain at `/opt/toolchain`, and teardown of the
//! whole tree through `cgroup.kill`.
//!
//! The scope is created by `systemd-run --user --scope`, which moves itself into the new
//! scope and then executes bubblewrap, so the sandbox lives in the scope from its first
//! instruction. Bubblewrap is started with `--block-fd`: it holds the payload back until the
//! host has found the scope, checked its limits and written one byte to the gate pipe. A
//! scope that systemd did not create, or created with other limits, never runs the payload.
//! All cgroup management happens here in the host, outside the sandbox.
use super::*;
use std::ffi::OsString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;

pub(super) const BACKEND: &str = "bubblewrap-tree";
/// Bump when the launch contract of this profile changes.
const PROFILE_VERSION: u32 = 1;
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
/// `PATH` inside the sandbox: the toolchain first, then the read-only system.
pub(super) const TREE_PATH: &str = "/opt/toolchain/bin:/usr/bin:/bin";
const RESOURCE_SCOPE: &str = "per-job cgroup v2 (pids.max, memory.max, no swap) in a systemd user scope; per-process rlimits";
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
const TEARDOWN_TIMEOUT: Duration = Duration::from_secs(5);
const SAMPLE_INTERVAL: Duration = Duration::from_millis(250);
/// Largest toolchain executable that is hashed into the descriptor.
const HASH_LIMIT: u64 = 1 << 30;
/// Directories that are never accepted as a toolchain, whatever they contain.
const FORBIDDEN_TOOLCHAINS: &[&str] = &[
    "/", "/usr", "/etc", "/home", "/root", "/proc", "/sys", "/dev", "/run", "/tmp", "/var", "/bin",
    "/lib", "/boot",
];

fn unavailable(message: impl Into<String>) -> WorkerError {
    WorkerError::new("sandbox_unavailable", message)
}

fn session_error(detail: impl std::fmt::Display) -> WorkerError {
    unavailable(format!(
        "The Linux process-tree profile needs a systemd user session with cgroup v2 (pids and memory delegated): {detail}. Check `systemctl --user status` and `cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers`"
    ))
}

fn toolchain_error(detail: impl std::fmt::Display) -> WorkerError {
    unavailable(format!("Linux process-tree toolchain rejected: {detail}"))
}

fn euid() -> u32 {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

/// An entry the profile may rely on: owned by this user or root and not writable by group
/// or others.
fn trusted_entry(owner: u32, mode: u32, euid: u32) -> bool {
    (owner == euid || owner == 0) && mode & 0o022 == 0
}

/// Facts about the systemd user session that the launch and the doctor share.
pub struct Session {
    pub uid: u32,
    pub runtime_dir: PathBuf,
    pub systemd_run: PathBuf,
    /// Delegated controllers of the user manager (`cgroup.controllers`), e.g. `memory pids`.
    pub controllers: String,
}

impl Session {
    pub fn check(config: &LinuxProcessTreeConfig) -> Result<Self> {
        let uid = euid();
        let systemd_run = std::fs::canonicalize(SYSTEMD_RUN)
            .map_err(|_| session_error(format!("{SYSTEMD_RUN} is missing")))?;
        let metadata = std::fs::metadata(&systemd_run)?;
        if !metadata.is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(session_error(format!(
                "{} is not a root-owned executable",
                systemd_run.display()
            )));
        }
        if !Path::new(CGROUP_ROOT).join("cgroup.controllers").is_file() {
            return Err(session_error("cgroup v2 is not mounted"));
        }
        let runtime_dir = config
            .runtime_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from(format!("/run/user/{uid}")));
        let runtime = std::fs::symlink_metadata(&runtime_dir)
            .map_err(|_| session_error(format!("{} does not exist", runtime_dir.display())))?;
        if !runtime.is_dir() || runtime.uid() != uid || runtime.mode() & 0o777 != 0o700 {
            return Err(session_error(format!(
                "{} is not a private directory of this user",
                runtime_dir.display()
            )));
        }
        if std::fs::symlink_metadata(runtime_dir.join("bus")).is_err() {
            return Err(session_error("the user bus is not running"));
        }
        let controllers =
            std::fs::read_to_string(user_manager_cgroup(uid).join("cgroup.controllers"))
                .map_err(|_| session_error("the user manager cgroup is not delegated"))?;
        for needed in ["pids", "memory"] {
            if !controllers.split_whitespace().any(|name| name == needed) {
                return Err(session_error(format!(
                    "the {needed} controller is not delegated"
                )));
            }
        }
        Ok(Self {
            uid,
            runtime_dir,
            systemd_run,
            controllers: controllers.trim().to_owned(),
        })
    }
}

fn user_manager_cgroup(uid: u32) -> PathBuf {
    Path::new(CGROUP_ROOT)
        .join("user.slice")
        .join(format!("user-{uid}.slice"))
        .join(format!("user@{uid}.service"))
}

/// Validate the configured toolchain directory and return its canonical path.
///
/// `home` is the invoking user's home directory (never an acceptable toolchain);
/// `workspace` is the workspace of the run, if any. Everything fails closed.
pub(super) fn validate_toolchain(
    configured: &Path,
    workspace: Option<&Path>,
    home: Option<&Path>,
    euid: u32,
) -> Result<PathBuf> {
    if !configured.is_absolute() {
        return Err(toolchain_error("the path must be absolute"));
    }
    let root = std::fs::canonicalize(configured)
        .map_err(|_| toolchain_error("the directory does not exist"))?;
    if FORBIDDEN_TOOLCHAINS
        .iter()
        .any(|path| root == Path::new(path))
        || home.is_some_and(|home| root == home)
    {
        return Err(toolchain_error(format!(
            "{} is too broad to be a toolchain",
            root.display()
        )));
    }
    if let Some(workspace) = workspace {
        let workspace = std::fs::canonicalize(workspace)
            .map_err(|_| toolchain_error("the workspace cannot be resolved"))?;
        if root.starts_with(&workspace) || workspace.starts_with(&root) {
            return Err(toolchain_error(
                "the directory overlaps the workspace (it is the workspace, inside it or above it)",
            ));
        }
    }
    let bin = root.join("bin");
    for directory in [&root, &bin] {
        let metadata =
            std::fs::symlink_metadata(directory).map_err(|_| toolchain_error("bin/ is missing"))?;
        if !metadata.is_dir() {
            return Err(toolchain_error(format!(
                "{} is not a directory",
                directory.display()
            )));
        }
        if !trusted_entry(metadata.uid(), metadata.mode(), euid) {
            return Err(toolchain_error(format!(
                "{} must be owned by this user or root and not writable by others",
                directory.display()
            )));
        }
    }
    for name in ["cargo", "rustc"] {
        let file = bin.join(name);
        let metadata = std::fs::symlink_metadata(&file)
            .map_err(|_| toolchain_error(format!("bin/{name} is missing")))?;
        if !metadata.is_file() {
            return Err(toolchain_error(format!("bin/{name} is not a regular file")));
        }
        if !trusted_entry(metadata.uid(), metadata.mode(), euid) {
            return Err(toolchain_error(format!(
                "bin/{name} must be owned by this user or root and not writable by others"
            )));
        }
    }
    Ok(root)
}

/// Validate a toolchain directory for `ww sandbox setup` and `status` (no workspace known
/// yet; every launch validates again against its workspace). Returns the canonical path.
pub fn check_toolchain(dir: &Path) -> Result<PathBuf> {
    let home = std::env::var_os("HOME").and_then(|home| std::fs::canonicalize(home).ok());
    validate_toolchain(dir, None, home.as_deref(), euid())
}

fn current_toolchain(config: &LinuxProcessTreeConfig, workspace: &Workspace) -> Result<PathBuf> {
    let home = std::env::var_os("HOME").and_then(|home| std::fs::canonicalize(home).ok());
    validate_toolchain(
        &config.toolchain,
        Some(&workspace.path),
        home.as_deref(),
        euid(),
    )
}

/// Identity of a file's content as far as the file system tells: a changed file has a new
/// size, modification time or (always) change time, and a replaced one a new inode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileStamp {
    fn of(path: &Path) -> std::io::Result<Self> {
        let metadata = std::fs::metadata(path)?;
        Ok(Self {
            dev: metadata.dev(),
            ino: metadata.ino(),
            size: metadata.len(),
            mtime: (metadata.mtime(), metadata.mtime_nsec()),
            ctime: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

/// Digests of the large, rarely changing executables. Hashing cargo takes a few hundred
/// milliseconds and the descriptor is rebuilt for every tool call, so a digest is reused
/// while the canonical path still names the same unchanged file.
#[derive(Default)]
struct DigestCache(std::sync::Mutex<std::collections::HashMap<PathBuf, (FileStamp, String)>>);

impl DigestCache {
    fn get(&self, path: &Path, compute: impl FnOnce(&Path) -> Result<String>) -> Result<String> {
        let before = FileStamp::of(path)?;
        if let Some((stamp, digest)) = self.0.lock().unwrap().get(path)
            && *stamp == before
        {
            return Ok(digest.clone());
        }
        let digest = compute(path)?;
        // A file that changed while it was read is not remembered.
        if FileStamp::of(path).is_ok_and(|after| after == before) {
            let mut entries = self.0.lock().unwrap();
            if entries.len() >= 64 {
                entries.clear();
            }
            entries.insert(path.to_owned(), (before, digest.clone()));
        }
        Ok(digest)
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    static CACHE: std::sync::OnceLock<DigestCache> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(DigestCache::default)
        .get(path, sha256_uncached)
}

fn sha256_uncached(path: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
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

/// The linux part of `Sandbox::execution_description` for this profile.
pub(super) async fn description(
    sandbox: &Sandbox,
    workspace: &Workspace,
    launcher: &Path,
    launcher_sha256: String,
) -> Result<Value> {
    let config = sandbox
        .native
        .linux_process_tree
        .clone()
        .ok_or_else(|| unavailable("The Linux process-tree profile is not selected"))?;
    let workspace_path = workspace.path.clone();
    let launcher = launcher.to_owned();
    tokio::task::spawn_blocking(move || {
        let session = Session::check(&config)?;
        let home = std::env::var_os("HOME").and_then(|home| std::fs::canonicalize(home).ok());
        let toolchain =
            validate_toolchain(&config.toolchain, Some(&workspace_path), home.as_deref(), euid())?;
        Ok(json!({
            "backend":BACKEND, "version":PROFILE_VERSION,
            "launcher":launcher, "launcher_sha256":launcher_sha256,
            "scope_launcher":session.systemd_run, "scope_launcher_sha256":sha256_file(&session.systemd_run)?,
            "toolchain":toolchain,
            "toolchain_cargo_sha256":sha256_file(&toolchain.join("bin/cargo"))?,
            "toolchain_rustc_sha256":sha256_file(&toolchain.join("bin/rustc"))?,
            "workspace_view":"/workspace", "network":false, "ipc":"private namespaces",
            "host_home":false,
            "runtime_resources":[
                {"path":"/usr","access":"read-only"},
                {"path":"/etc/alternatives","access":"read-only"},
                {"path":"/opt/toolchain","access":"read-only"}],
            "temporary_resources":"private /tmp",
            "descendants":"cgroup.kill of the per-job scope, then PID namespace teardown",
            "host_exit_cleanup":true, "inode_bound_workspace":true,
            "resource_scope":RESOURCE_SCOPE
        }))
    })
    .await
    .map_err(|_| unavailable("Process-tree description worker failed"))?
}

/// Arguments of `systemd-run` up to and including `--`; the bubblewrap program follows.
fn systemd_run_args(unit: &str, processes: u64, memory_bytes: u64) -> Vec<String> {
    vec![
        "--user".into(),
        "--scope".into(),
        "--quiet".into(),
        "--collect".into(),
        format!("--unit={unit}"),
        "-p".into(),
        format!("TasksMax={processes}"),
        "-p".into(),
        format!("MemoryMax={memory_bytes}"),
        "-p".into(),
        "MemorySwapMax=0".into(),
        "--".into(),
    ]
}

/// Bubblewrap arguments this profile adds to the shared list (before the `--` of the payload).
fn extra_bwrap_args(toolchain: &Path, gate: RawFd) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec![
        "--ro-bind".into(),
        toolchain.into(),
        "/opt/toolchain".into(),
    ];
    args.extend(
        [
            "--ro-bind-try",
            "/etc/alternatives",
            "/etc/alternatives",
            "--setenv",
            "CARGO_HOME",
            "/tmp/cargo-home",
            "--block-fd",
        ]
        .map(OsString::from),
    );
    args.push(gate.to_string().into());
    args
}

/// Move a descriptor out of the stdio range so no redirection can collide with it.
fn raised(fd: OwnedFd) -> std::io::Result<OwnedFd> {
    // SAFETY: duplicates a descriptor this function owns; the result is wrapped at once.
    let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Gate pipe: (read end for bubblewrap, write end for the host).
fn gate_pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` has room for the two descriptors pipe2 writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors are fresh and owned here.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((raised(read)?, raised(write)?))
}

/// Everything a launch needs before the process exists.
pub(super) struct TreePlan {
    unit: String,
    uid: u32,
    systemd_run: PathBuf,
    runtime_dir: PathBuf,
    toolchain: PathBuf,
    gate_read: Option<OwnedFd>,
    gate_write: Option<OwnedFd>,
}

/// Check the session and the toolchain and prepare the launch of one job.
pub(super) fn prepare(sandbox: &Sandbox, workspace: &Workspace) -> Result<TreePlan> {
    let config = sandbox
        .native
        .linux_process_tree
        .as_ref()
        .ok_or_else(|| unavailable("The Linux process-tree profile is not selected"))?;
    let session = Session::check(config)?;
    let toolchain = current_toolchain(config, workspace)?;
    let (read, write) = gate_pipe().map_err(|_| unavailable("Cannot create the start gate"))?;
    Ok(TreePlan {
        unit: format!("ww-job-{}", uuid::Uuid::new_v4().simple()),
        uid: session.uid,
        systemd_run: session.systemd_run,
        runtime_dir: session.runtime_dir,
        toolchain,
        gate_read: Some(read),
        gate_write: Some(write),
    })
}

impl TreePlan {
    pub(super) fn program(&self) -> &Path {
        &self.systemd_run
    }
    pub(super) fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }
    pub(super) fn systemd_args(&self, limits: &ProcessLimits) -> Vec<String> {
        systemd_run_args(&self.unit, limits.processes, limits.memory_bytes)
    }
    pub(super) fn bwrap_args(&self) -> Vec<OsString> {
        extra_bwrap_args(&self.toolchain, self.gate_fd().unwrap_or(-1))
    }
    /// Descriptor number of the gate's read end, inherited by bubblewrap.
    pub(super) fn gate_fd(&self) -> Option<RawFd> {
        self.gate_read.as_ref().map(AsRawFd::as_raw_fd)
    }
    /// The host keeps only the write end once the child has been spawned.
    pub(super) fn close_read_end(&mut self) {
        self.gate_read = None;
    }

    /// Wait for systemd to put the child into its job scope, verify the scope and open the
    /// gate. On any failure the payload never ran: the child is killed and reaped.
    pub(super) async fn admit(
        &mut self,
        child: &mut tokio::process::Child,
        limits: &ProcessLimits,
        cancel: &CancellationToken,
        stderr: &mut tokio::process::ChildStderr,
    ) -> Result<TreeScope> {
        let Some(pid) = child.id() else {
            return Err(unavailable("systemd did not create the job scope"));
        };
        let deadline = tokio::time::Instant::now() + ADMISSION_TIMEOUT;
        let found: Result<PathBuf> = loop {
            match child.try_wait() {
                Ok(None) => {}
                _ => {
                    let hint = stderr_hint(stderr).await;
                    break Err(unavailable(format!(
                        "systemd did not create the job scope; the launcher exited early{hint}"
                    )));
                }
            }
            if cancel.is_cancelled() {
                break Err(WorkerError::new(
                    "cancelled",
                    "Process was cancelled before start",
                ));
            }
            if let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/cgroup")) {
                match parse_scope_path(&text, self.uid, &self.unit) {
                    Ok(Some(path)) => break Ok(path),
                    Ok(None) => {}
                    Err(error) => break Err(error),
                }
            }
            if tokio::time::Instant::now() >= deadline {
                break Err(unavailable("systemd did not create the job scope in time"));
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        let dir = match found {
            Ok(dir) => dir,
            Err(error) => {
                reap(child, None).await;
                return Err(error);
            }
        };
        if let Err(error) = verify_scope(&dir, limits, self.uid) {
            reap(child, Some(&dir)).await;
            return Err(error);
        }
        let mut scope = TreeScope {
            dir,
            samples: std::sync::Mutex::new(Samples::default()),
            gate: self.gate_write.take(),
        };
        if cancel.is_cancelled() {
            scope.kill();
            reap(child, None).await;
            return Err(WorkerError::new(
                "cancelled",
                "Process was cancelled before start",
            ));
        }
        if scope.release().is_err() {
            reap(child, Some(&scope.dir)).await;
            return Err(unavailable("Cannot open the start gate"));
        }
        scope.sample();
        Ok(scope)
    }
}

async fn reap(child: &mut tokio::process::Child, scope: Option<&Path>) {
    if let Some(dir) = scope {
        let _ = std::fs::write(dir.join("cgroup.kill"), "1");
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
}

/// A short, printable excerpt of what the launcher said, for the error message.
async fn stderr_hint(stderr: &mut tokio::process::ChildStderr) -> String {
    use tokio::io::AsyncReadExt;
    let mut bytes = vec![0u8; 512];
    let read = tokio::time::timeout(Duration::from_millis(200), stderr.read(&mut bytes)).await;
    let Ok(Ok(n)) = read else {
        return String::new();
    };
    let text: String = String::from_utf8_lossy(&bytes[..n])
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let text = text.trim();
    if text.is_empty() {
        String::new()
    } else {
        format!(" ({text})")
    }
}

/// Parse `/proc/<pid>/cgroup`. `Ok(None)`: the process is not (yet) in the job's scope.
/// `Err`: it claims to be but the path is not exactly the user's own scope of this job.
fn parse_scope_path(text: &str, uid: u32, unit: &str) -> Result<Option<PathBuf>> {
    let Some(path) = text.lines().find_map(|line| line.strip_prefix("0::")) else {
        return Ok(None);
    };
    let suffix = format!("/{unit}.scope");
    if !path.ends_with(&suffix) {
        return Ok(None);
    }
    let prefix = format!("/user.slice/user-{uid}.slice/user@{uid}.service/");
    let relative = path.strip_prefix(prefix.as_str()).ok_or_else(|| {
        unavailable("The job scope is outside the user's systemd manager; refusing to run")
    })?;
    let components: Vec<&str> = relative.split('/').collect();
    if components.len() < 2
        || components
            .iter()
            .any(|part| part.is_empty() || *part == "." || *part == "..")
    {
        return Err(unavailable(
            "The job scope path is not a plain user scope; refusing to run",
        ));
    }
    Ok(Some(
        Path::new(CGROUP_ROOT).join(path.trim_start_matches('/')),
    ))
}

fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).max(1) as u64
}

/// The kernel rounds `memory.max` down to whole pages.
fn expected_memory_max(bytes: u64, page: u64) -> u64 {
    bytes - bytes % page
}

fn read_limit(dir: &Path, file: &str) -> Option<String> {
    std::fs::read_to_string(dir.join(file))
        .ok()
        .map(|text| text.trim().to_owned())
}

/// The scope must be a directory of this user that carries exactly the requested limits.
fn verify_scope(dir: &Path, limits: &ProcessLimits, uid: u32) -> Result<()> {
    let bad = |what: &str| {
        unavailable(format!(
            "The job scope was not set up as requested ({what}); refusing to run"
        ))
    };
    let metadata = std::fs::symlink_metadata(dir).map_err(|_| bad("scope directory"))?;
    if !metadata.is_dir() || metadata.uid() != uid {
        return Err(bad("scope directory"));
    }
    if !dir.join("cgroup.kill").exists() {
        return Err(unavailable(
            "The kernel offers no cgroup.kill (Linux 5.14 or newer is required for the process-tree profile)",
        ));
    }
    let expect = |file: &str, value: u64| {
        if read_limit(dir, file).as_deref() == Some(value.to_string().as_str()) {
            Ok(())
        } else {
            Err(bad(file))
        }
    };
    expect("pids.max", limits.processes)?;
    expect(
        "memory.max",
        expected_memory_max(limits.memory_bytes, page_size()),
    )?;
    expect("memory.swap.max", 0)?;
    Ok(())
}

/// `key value` line of a flat-keyed cgroup file such as `pids.events`.
fn keyed(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == key).then(|| value.trim().parse().ok())?
    })
}

/// What the sampler saw; the scope may vanish right after the job ends, so only the last
/// good values are kept.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Samples {
    peak: Option<u64>,
    current_peak: Option<u64>,
    process_limit_hits: u64,
    oom_kills: u64,
}

impl Samples {
    fn absorb(
        &mut self,
        pids_peak: Option<&str>,
        pids_current: Option<&str>,
        pids_events: Option<&str>,
        memory_events: Option<&str>,
    ) {
        let number = |text: Option<&str>| text.and_then(|t| t.trim().parse::<u64>().ok());
        if let Some(peak) = number(pids_peak) {
            self.peak = Some(self.peak.map_or(peak, |old| old.max(peak)));
        }
        if let Some(current) = number(pids_current) {
            self.current_peak = Some(self.current_peak.map_or(current, |old| old.max(current)));
        }
        if let Some(hits) = pids_events.and_then(|t| keyed(t, "max")) {
            self.process_limit_hits = self.process_limit_hits.max(hits);
        }
        if let Some(kills) = memory_events.and_then(|t| keyed(t, "oom_kill")) {
            self.oom_kills = self.oom_kills.max(kills);
        }
    }

    fn observations(&self) -> ProcessObservations {
        ProcessObservations {
            total_processes: self.peak.or(self.current_peak),
            limit: if self.process_limit_hits > 0 {
                Some("process")
            } else if self.oom_kills > 0 {
                Some("memory")
            } else {
                None
            },
        }
    }
}

/// Host-side owner of one job scope. Dropping it ends everything in the scope.
pub(super) struct TreeScope {
    dir: PathBuf,
    samples: std::sync::Mutex<Samples>,
    /// Write end of the start gate until the scope has been admitted. Declared last so the
    /// `Drop` body kills the scope before the gate closes (a closed gate also releases bwrap).
    gate: Option<OwnedFd>,
}

impl TreeScope {
    fn release(&mut self) -> std::io::Result<()> {
        use std::io::Write;
        let Some(gate) = self.gate.take() else {
            return Ok(());
        };
        let mut file = File::from(gate);
        file.write_all(&[1])
    }

    /// Kill every process of the scope. Returns whether the request was delivered.
    pub(super) fn kill(&self) -> bool {
        std::fs::write(self.dir.join("cgroup.kill"), "1").is_ok()
    }

    pub(super) fn sample(&self) {
        let mut samples = self.samples.lock().unwrap();
        samples.absorb(
            read_limit(&self.dir, "pids.peak").as_deref(),
            read_limit(&self.dir, "pids.current").as_deref(),
            std::fs::read_to_string(self.dir.join("pids.events"))
                .ok()
                .as_deref(),
            std::fs::read_to_string(self.dir.join("memory.events"))
                .ok()
                .as_deref(),
        );
    }

    /// Sample periodically; never completes (used as a `select!` arm).
    pub(super) async fn sample_loop(scope: Option<&Self>) {
        let Some(scope) = scope else {
            return std::future::pending().await;
        };
        loop {
            tokio::time::sleep(SAMPLE_INTERVAL).await;
            scope.sample();
        }
    }

    pub(super) fn observations(&self) -> ProcessObservations {
        self.samples.lock().unwrap().observations()
    }

    /// Kill the whole scope and wait until it holds no process. The scope directory vanishing
    /// counts as empty.
    pub(super) async fn teardown(&self) -> Result<()> {
        self.teardown_within(TEARDOWN_TIMEOUT).await
    }

    async fn teardown_within(&self, timeout: Duration) -> Result<()> {
        self.sample();
        self.kill();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match std::fs::read_to_string(self.dir.join("cgroup.events")) {
                Ok(text) if keyed(&text, "populated") == Some(0) => return Ok(()),
                Err(_) if !self.dir.exists() => return Ok(()),
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(WorkerError::new(
                    "cleanup_failed",
                    "The job scope still holds processes after cgroup.kill",
                ));
            }
            // A scope that stays populated may still be forking; ask again.
            self.kill();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for TreeScope {
    fn drop(&mut self) {
        // Last resort for dropped futures and error paths; `teardown` already did the
        // waiting on the normal paths. The gate field closes after this body.
        self.kill();
    }
}

/// Doctor probe: run `cargo --version` of the mounted toolchain through the full launch path.
pub(super) async fn probe(sandbox: &Sandbox, workspace: &Workspace) -> Result<Value> {
    let config = sandbox
        .native
        .linux_process_tree
        .clone()
        .ok_or_else(|| unavailable("The Linux process-tree profile is not selected"))?;
    let session = Session::check(&config)?;
    let description = sandbox.execution_description(workspace, false).await?;
    let result = sandbox
        .run(
            workspace,
            false,
            &["/opt/toolchain/bin/cargo".into(), "--version".into()],
            ".",
            CancellationToken::new(),
        )
        .await?;
    if result.exit_code != Some(0) || result.timed_out || result.cancelled {
        return Err(unavailable(
            "The process-tree probe (`cargo --version` in the sandbox) failed",
        ));
    }
    Ok(json!({
        "backend":BACKEND, "network":false, "host_home":false, "root_mount":false,
        "toolchain":description["toolchain"],
        "cgroup":{"version":2, "delegated_controllers":session.controllers,
            "scope":"per-job systemd user scope", "limits":["pids.max","memory.max","memory.swap.max"]},
        "resource_limits":sandbox.limits
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn toolchain_in(base: &Path) -> PathBuf {
        let root = base.join("toolchain");
        std::fs::create_dir_all(root.join("bin")).unwrap();
        for name in ["cargo", "rustc"] {
            std::fs::write(root.join("bin").join(name), b"#!/bin/sh\n").unwrap();
            std::fs::set_permissions(
                root.join("bin").join(name),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
        }
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(root.join("bin"), std::fs::Permissions::from_mode(0o755)).unwrap();
        root
    }

    fn reason(result: Result<PathBuf>) -> String {
        let error = result.unwrap_err();
        assert_eq!(error.code, "sandbox_unavailable");
        error.message
    }

    #[test]
    fn a_plain_toolchain_is_accepted_and_canonicalized() {
        let base = tempfile::tempdir().unwrap();
        let root = toolchain_in(base.path());
        let workspace = base.path().join("ws");
        std::fs::create_dir(&workspace).unwrap();
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let checked = validate_toolchain(&link, Some(&workspace), None, euid()).unwrap();
        assert_eq!(checked, std::fs::canonicalize(&root).unwrap());
    }

    #[test]
    fn toolchain_validation_fails_closed() {
        let base = tempfile::tempdir().unwrap();
        let root = toolchain_in(base.path());
        let me = euid();
        assert!(
            reason(validate_toolchain(
                Path::new("relative/dir"),
                None,
                None,
                me
            ))
            .contains("absolute")
        );
        assert!(
            reason(validate_toolchain(
                &base.path().join("absent"),
                None,
                None,
                me
            ))
            .contains("does not exist")
        );
        // Not a toolchain: no cargo.
        std::fs::remove_file(root.join("bin/cargo")).unwrap();
        assert!(reason(validate_toolchain(&root, None, None, me)).contains("bin/cargo"));
        // A symlink is not a regular file.
        std::os::unix::fs::symlink("/bin/true", root.join("bin/cargo")).unwrap();
        assert!(reason(validate_toolchain(&root, None, None, me)).contains("regular file"));
        std::fs::remove_file(root.join("bin/cargo")).unwrap();
        std::fs::write(root.join("bin/cargo"), b"x").unwrap();
        std::fs::set_permissions(
            root.join("bin/cargo"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        validate_toolchain(&root, None, None, me).unwrap();
        // Group or other write bits on the directory, bin/ or an executable.
        for target in [root.clone(), root.join("bin"), root.join("bin/cargo")] {
            let original = std::fs::metadata(&target).unwrap().permissions();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o775)).unwrap();
            assert!(
                reason(validate_toolchain(&root, None, None, me)).contains("not writable"),
                "{}",
                target.display()
            );
            std::fs::set_permissions(&target, original).unwrap();
        }
        // Owned by somebody else (neither this user nor root).
        assert!(
            reason(validate_toolchain(&root, None, None, me.wrapping_add(7777)))
                .contains("owned by")
        );
    }

    #[test]
    fn toolchain_must_not_overlap_the_workspace_or_be_a_broad_directory() {
        let base = tempfile::tempdir().unwrap();
        let root = toolchain_in(base.path());
        let me = euid();
        // The toolchain is the workspace, inside it, or the workspace is inside it.
        for workspace in [root.clone(), root.join("bin"), base.path().to_owned()] {
            assert!(
                reason(validate_toolchain(&root, Some(&workspace), None, me)).contains("workspace"),
                "{}",
                workspace.display()
            );
        }
        for broad in ["/", "/usr", "/etc", "/home"] {
            assert!(
                reason(validate_toolchain(Path::new(broad), None, None, me)).contains("too broad")
            );
        }
        assert!(
            reason(validate_toolchain(
                &root,
                None,
                Some(&std::fs::canonicalize(&root).unwrap()),
                me
            ))
            .contains("too broad")
        );
    }

    #[test]
    fn trusted_entries_need_a_known_owner_and_no_group_or_other_write() {
        assert!(trusted_entry(1000, 0o755, 1000));
        assert!(trusted_entry(0, 0o755, 1000));
        assert!(!trusted_entry(1001, 0o755, 1000));
        assert!(!trusted_entry(1000, 0o775, 1000));
        assert!(!trusted_entry(1000, 0o757, 1000));
    }

    const UNIT: &str = "ww-job-0123456789abcdef0123456789abcdef";

    fn cgroup_line(path: &str) -> String {
        format!("0::{path}\n")
    }

    #[test]
    fn the_job_scope_path_is_accepted_only_in_the_users_own_manager() {
        let good = format!("/user.slice/user-1000.slice/user@1000.service/app.slice/{UNIT}.scope");
        assert_eq!(
            parse_scope_path(&cgroup_line(&good), 1000, UNIT).unwrap(),
            Some(PathBuf::from(format!("{CGROUP_ROOT}{good}")))
        );
        // Not yet moved: still in the host's own cgroup (or a v1 line only).
        assert_eq!(
            parse_scope_path(
                "0::/user.slice/user-1000.slice/session-3.scope\n",
                1000,
                UNIT
            )
            .unwrap(),
            None
        );
        assert_eq!(parse_scope_path("12:pids:/x\n", 1000, UNIT).unwrap(), None);
        // The unit name matches but the place is wrong.
        for bad in [
            format!("/user.slice/user-1001.slice/user@1001.service/app.slice/{UNIT}.scope"),
            format!("/system.slice/{UNIT}.scope"),
            format!("/user.slice/user-1000.slice/user@1000.service/../{UNIT}.scope"),
            format!("/user.slice/user-1000.slice/user@1000.service/app.slice/../../{UNIT}.scope"),
            format!("/user.slice/user-1000.slice/user@1000.service//{UNIT}.scope"),
            format!("/user.slice/user-1000.slice/user@1000.service/{UNIT}.scope"),
        ] {
            let error = parse_scope_path(&cgroup_line(&bad), 1000, UNIT).unwrap_err();
            assert_eq!(error.code, "sandbox_unavailable", "{bad}");
        }
        // A different job's scope is simply not ours.
        let other = "/user.slice/user-1000.slice/user@1000.service/app.slice/ww-job-ffff.scope";
        assert_eq!(
            parse_scope_path(&cgroup_line(other), 1000, UNIT).unwrap(),
            None
        );
    }

    #[test]
    fn systemd_run_arguments_carry_exactly_the_job_limits() {
        let args = systemd_run_args("ww-job-x", 128, 1_073_741_824);
        assert_eq!(
            args,
            [
                "--user",
                "--scope",
                "--quiet",
                "--collect",
                "--unit=ww-job-x",
                "-p",
                "TasksMax=128",
                "-p",
                "MemoryMax=1073741824",
                "-p",
                "MemorySwapMax=0",
                "--"
            ]
        );
    }

    #[test]
    fn bubblewrap_gets_the_toolchain_read_only_and_the_gate() {
        let args = extra_bwrap_args(Path::new("/home/u/.rustup/toolchains/stable"), 11);
        let text: Vec<_> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            &text[..3],
            [
                "--ro-bind",
                "/home/u/.rustup/toolchains/stable",
                "/opt/toolchain"
            ]
        );
        assert!(
            text.windows(3)
                .any(|w| w == ["--ro-bind-try", "/etc/alternatives", "/etc/alternatives"])
        );
        assert!(
            text.windows(3)
                .any(|w| w == ["--setenv", "CARGO_HOME", "/tmp/cargo-home"])
        );
        assert_eq!(&text[text.len() - 2..], ["--block-fd", "11"]);
        assert!(!text.iter().any(|a| a == "--"));
    }

    #[test]
    fn the_gate_pipe_stays_out_of_the_stdio_range_and_is_close_on_exec() {
        let (read, write) = gate_pipe().unwrap();
        for fd in [&read, &write] {
            assert!(fd.as_raw_fd() >= 10);
            // SAFETY: querying flags of a descriptor this test owns.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        }
    }

    #[test]
    fn counters_are_read_from_flat_keyed_files() {
        assert_eq!(keyed("max 3\n", "max"), Some(3));
        assert_eq!(
            keyed("low 0\nhigh 0\nmax 12\noom 4\noom_kill 2\n", "oom_kill"),
            Some(2)
        );
        assert_eq!(keyed("populated 0\nfrozen 0\n", "populated"), Some(0));
        assert_eq!(keyed("max 3\n", "oom_kill"), None);
        assert_eq!(keyed("max x\n", "max"), None);
    }

    #[test]
    fn observations_keep_the_largest_values_seen() {
        let mut samples = Samples::default();
        assert_eq!(samples.observations(), ProcessObservations::default());
        samples.absorb(None, Some("2\n"), Some("max 0\n"), Some("oom_kill 0\n"));
        // Without pids.peak the largest pids.current stands in.
        samples.absorb(None, Some("5\n"), None, None);
        samples.absorb(None, Some("1\n"), None, None);
        assert_eq!(samples.observations().total_processes, Some(5));
        assert_eq!(samples.observations().limit, None);
        samples.absorb(Some("9\n"), Some("1\n"), Some("max 2\n"), None);
        // The scope vanished: unreadable files change nothing.
        samples.absorb(None, None, None, None);
        let seen = samples.observations();
        assert_eq!(seen.total_processes, Some(9));
        assert_eq!(seen.limit, Some("process"));
        samples.absorb(None, None, Some("max 0\n"), Some("oom_kill 1\n"));
        assert_eq!(samples.observations().limit, Some("process"));
        let mut memory = Samples::default();
        memory.absorb(None, None, Some("max 0\n"), Some("oom_kill 1\n"));
        assert_eq!(memory.observations().limit, Some("memory"));
    }

    #[test]
    fn memory_max_is_compared_after_page_rounding() {
        assert_eq!(expected_memory_max(1_073_741_824, 4096), 1_073_741_824);
        assert_eq!(expected_memory_max(1_073_741_825, 4096), 1_073_741_824);
        assert_eq!(expected_memory_max(100, 4096), 0);
    }

    #[test]
    fn a_scope_with_other_limits_is_not_admitted() {
        let uid = euid();
        let dir = tempfile::tempdir().unwrap();
        let limits = ProcessLimits {
            processes: 8,
            memory_bytes: 64 << 20,
            ..Default::default()
        };
        let write = |file: &str, value: &str| std::fs::write(dir.path().join(file), value).unwrap();
        write("cgroup.kill", "");
        write("pids.max", "8\n");
        write("memory.max", &format!("{}\n", 64 << 20));
        write("memory.swap.max", "0\n");
        verify_scope(dir.path(), &limits, uid).unwrap();
        for (file, wrong) in [
            ("pids.max", "max\n"),
            ("memory.max", "max\n"),
            ("memory.swap.max", "max\n"),
        ] {
            let original = std::fs::read_to_string(dir.path().join(file)).unwrap();
            write(file, wrong);
            let error = verify_scope(dir.path(), &limits, uid).unwrap_err();
            assert_eq!(error.code, "sandbox_unavailable");
            assert!(error.message.contains(file), "{}", error.message);
            write(file, &original);
        }
        // Foreign owner.
        assert!(verify_scope(dir.path(), &limits, uid.wrapping_add(1)).is_err());
        // A missing limit file cannot be verified.
        std::fs::remove_file(dir.path().join("memory.swap.max")).unwrap();
        assert!(verify_scope(dir.path(), &limits, uid).is_err());
    }

    #[test]
    fn digests_are_reused_until_the_file_changes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("cargo");
        std::fs::write(&file, b"first").unwrap();
        let cache = DigestCache::default();
        let calls = std::cell::Cell::new(0);
        let digest = |cache: &DigestCache| {
            cache
                .get(&file, |path| {
                    calls.set(calls.get() + 1);
                    sha256_uncached(path)
                })
                .unwrap()
        };
        let first = digest(&cache);
        assert_eq!(first, hash(b"first"));
        assert_eq!(digest(&cache), first);
        assert_eq!(calls.get(), 1, "an unchanged file is hashed once");
        // Same size, new content: the change time moves even if the mtime were restored.
        std::fs::write(&file, b"other").unwrap();
        let second = digest(&cache);
        assert_eq!(second, hash(b"other"));
        assert_eq!(calls.get(), 2);
        // Replaced by another file under the same name: new inode.
        let replacement = dir.path().join("new");
        std::fs::write(&replacement, b"third!").unwrap();
        std::fs::rename(&replacement, &file).unwrap();
        assert_eq!(digest(&cache), hash(b"third!"));
        assert_eq!(calls.get(), 3);
        // A missing file is an error, never a stale digest.
        std::fs::remove_file(&file).unwrap();
        assert!(cache.get(&file, sha256_uncached).is_err());
    }

    #[tokio::test]
    async fn teardown_of_a_vanished_scope_succeeds() {
        let scope = TreeScope {
            dir: PathBuf::from("/nonexistent/ww-job-gone.scope"),
            samples: std::sync::Mutex::new(Samples::default()),
            gate: None,
        };
        scope.teardown().await.unwrap();
        assert_eq!(scope.observations(), ProcessObservations::default());
    }

    #[tokio::test]
    async fn teardown_waits_for_an_empty_scope_and_fails_when_it_stays_populated() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("cgroup.events"), "populated 0\nfrozen 0\n").unwrap();
        let scope = TreeScope {
            dir: dir.path().to_owned(),
            samples: std::sync::Mutex::new(Samples::default()),
            gate: None,
        };
        scope.teardown().await.unwrap();
        // cgroup.kill was requested.
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cgroup.kill")).unwrap(),
            "1"
        );
        std::fs::write(dir.path().join("cgroup.events"), "populated 1\n").unwrap();
        let error = scope
            .teardown_within(Duration::from_millis(100))
            .await
            .unwrap_err();
        assert_eq!(error.code, "cleanup_failed");
    }
}
