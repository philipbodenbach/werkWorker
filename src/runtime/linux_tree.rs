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
//! instruction. The payload is started as `/bin/sh /opt/ww-gate <argv...>`, where the gate
//! script is read by bubblewrap from a pipe (`--ro-bind-data`): the script stays empty (and
//! the payload never runs) until the host has found the scope, checked its limits and written
//! `unset PWD; exec "$@"` to the pipe. A scope that systemd did not create, or created with other
//! limits, never runs the payload; neither does a host that dies first.
//! All cgroup management happens here in the host, outside the sandbox.
use super::linux_net_env::{self, CA_DIR};
use super::linux_netns::{self, PROXY_PORT};
use super::*;
use crate::net_proxy::{self, Allowlist, ProxyConfig, ProxyHandle, SystemResolver};
use crate::trusted_file::trusted_entry;
use std::ffi::OsString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;

pub(super) const BACKEND: &str = "bubblewrap-tree";
/// Bump when the launch contract of this profile changes.
const PROFILE_VERSION: u32 = 4;
/// The start gate: bubblewrap reads this script from the gate pipe (`--ro-bind-data`) and the
/// payload is started as `/bin/sh /opt/ww-gate <argv...>`. Until the host writes it the script
/// is empty, the shell exits and the payload never runs, whatever happens to the host.
///
/// `unset PWD` keeps the environment exactly as documented: dash (Ubuntu's `/bin/sh`) exports
/// `PWD` even when it starts with an empty environment, and the descriptor does not list it.
pub(super) const GATE_SCRIPT: &[u8] = b"unset PWD; exec \"$@\"\n";
// One atomic pipe write (POSIX PIPE_BUF is at least 512 bytes).
const _: () = assert!(GATE_SCRIPT.len() <= 512);
pub(super) const GATE_PATH: &str = "/opt/ww-gate";
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
/// `PATH` inside the sandbox: the toolchain first, then the read-only system.
pub(super) const TREE_PATH: &str = "/opt/toolchain/bin:/usr/bin:/bin";
/// Fixed description of every job scope: no argv, no environment, no host names.
const SCOPE_DESCRIPTION: &str = "werkWorker job";
const RESOURCE_SCOPE: &str = "per-job cgroup v2 (pids.max, memory.max, no swap) in a systemd user scope; per-process rlimits";
pub(super) const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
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

/// Facts about the systemd user session that the launch and the doctor share.
pub struct Session {
    pub uid: u32,
    pub runtime_dir: PathBuf,
    pub systemd_run: PathBuf,
    /// Delegated controllers of the user manager (`cgroup.controllers`), e.g. `memory pids`.
    pub controllers: String,
    /// The scope can carry `OOMPolicy=continue` (systemd 253 or newer). Unknown: false.
    pub oom_policy_continue: bool,
}

/// Major version in the first line of `systemd-run --version` (`systemd 255 (255.4-1ubuntu8.4)`).
fn systemd_major(version_output: &str) -> Option<u32> {
    let mut words = version_output.lines().next()?.split_whitespace();
    if words.next()? != "systemd" {
        return None;
    }
    words.next()?.parse().ok()
}

/// Major systemd version of the checked launcher, asked once per process. Bounded: the child is
/// killed and reaped when it does not answer in time.
fn launcher_major(systemd_run: &Path) -> Option<u32> {
    static MAJOR: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *MAJOR.get_or_init(|| {
        let mut child = std::process::Command::new(systemd_run)
            .arg("--version")
            .env_clear()
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let success = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.success(),
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        };
        if !success {
            return None;
        }
        let mut text = String::new();
        std::io::Read::read_to_string(
            &mut std::io::Read::take(child.stdout.take()?, 4096),
            &mut text,
        )
        .ok()?;
        systemd_major(&text)
    })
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
        let oom_policy_continue = launcher_major(&systemd_run).is_some_and(|major| major >= 253);
        Ok(Self {
            uid,
            runtime_dir,
            systemd_run,
            controllers: controllers.trim().to_owned(),
            oom_policy_continue,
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
/// `homes` are the canonical home directories of the invoking user (`$HOME` and the account
/// database entry, see `toolchain_dirs::current_home_dirs`); none is an acceptable toolchain.
/// `workspace` is the workspace of the run, if any. Everything fails closed.
pub(super) fn validate_toolchain(
    configured: &Path,
    workspace: Option<&Path>,
    homes: &[PathBuf],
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
        || homes.contains(&root)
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
    validate_toolchain(
        dir,
        None,
        &super::toolchain_dirs::current_home_dirs(),
        euid(),
    )
}

fn current_toolchain(config: &LinuxProcessTreeConfig, workspace: &Workspace) -> Result<PathBuf> {
    validate_toolchain(
        &config.toolchain,
        Some(&workspace.path),
        &super::toolchain_dirs::current_home_dirs(),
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

/// The profile cannot run without the seccomp filter.
fn require_seccomp() -> Result<()> {
    if super::linux_seccomp::program().is_none() {
        return Err(unavailable(
            "The Linux process-tree profile needs the seccomp filter (x86_64 or aarch64)",
        ));
    }
    Ok(())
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
    require_seccomp()?;
    let workspace_path = workspace.path.clone();
    let launcher = launcher.to_owned();
    let hosts = sandbox.native.net_allowlist.len();
    let cargo = crate::net_proxy::cargo_online(&sandbox.native.net_allowlist);
    tokio::task::spawn_blocking(move || {
        let session = Session::check(&config)?;
        let toolchain = validate_toolchain(
            &config.toolchain,
            Some(&workspace_path),
            &super::toolchain_dirs::current_home_dirs(),
            euid(),
        )?;
        let mut description = json!({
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
            "seccomp":super::linux_seccomp::descriptor(),
            "start_gate":{"kind":"sh-script", "sha256":hash(GATE_SCRIPT)},
            "resource_scope":RESOURCE_SCOPE,
            "protected_paths":crate::protected_paths::POLICY_VERSION
        });
        // A CA problem keeps the descriptor of the offline run (D7-5): such a run never starts,
        // the failure rule refuses it before approval and again in `prepare`.
        let network = offers_network(hosts, &linux_net_env::ca_readiness());
        // Every variable the payload gets (design 13.5 M7): these entries, the payload
        // environment, and for a network run the proxy set named under `network_proxy`.
        let mut environment: Vec<String> = vec![
            format!("PATH={TREE_PATH}"),
            "HOME=/tmp".to_owned(),
            "LANG=C.UTF-8".to_owned(),
            "CARGO_HOME=/tmp/cargo-home".to_owned(),
        ];
        if !(network && cargo) {
            environment.push("CARGO_NET_OFFLINE=true".to_owned());
        }
        environment.extend(super::payload_env::descriptor_entries());
        description["environment"] = json!(environment);
        // Only a run that really gets the proxy says so; a host without a trusted CA bundle
        // describes itself as before (its run with hosts fails, see `prepare`).
        if network {
            description["network_proxy"] = json!({
                "hosts":hosts,
                "listener":"host-owned loopback in the job network namespace",
                "cargo":cargo,
                "environment":linux_net_env::build("<token>", PROXY_PORT, cargo)
                    .iter()
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>()
            });
            description["runtime_resources"]
                .as_array_mut()
                .expect("runtime_resources is an array")
                .push(json!({"path":CA_DIR,"access":"read-only"}));
        }
        Ok(description)
    })
    .await
    .map_err(|_| unavailable("Process-tree description worker failed"))?
}

/// Arguments of `systemd-run` up to and including `--`; the bubblewrap program follows.
/// With `oom_continue` (systemd 253 or newer) the scope keeps running after an OOM kill: newer
/// systemd stops a whole scope by default, older versions reject the property.
fn systemd_run_args(
    unit: &str,
    processes: u64,
    memory_bytes: u64,
    oom_continue: bool,
) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--user".into(),
        "--scope".into(),
        "--quiet".into(),
        "--collect".into(),
        format!("--unit={unit}"),
        // Without it systemd describes (and logs) the scope with the whole command line.
        format!("--description={SCOPE_DESCRIPTION}"),
        "-p".into(),
        format!("TasksMax={processes}"),
        "-p".into(),
        format!("MemoryMax={memory_bytes}"),
        "-p".into(),
        "MemorySwapMax=0".into(),
    ];
    if oom_continue {
        args.push("-p".into());
        args.push("OOMPolicy=continue".into());
    }
    args.push("--".into());
    args
}

/// Bubblewrap arguments this profile adds to the shared list (before the `--` of the payload).
fn extra_bwrap_args(toolchain: &Path, gate: RawFd, info: RawFd, network: bool) -> Vec<OsString> {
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
        ]
        .map(OsString::from),
    );
    // bubblewrap reports the sandbox's host pid on this descriptor while it waits for the gate.
    args.push("--info-fd".into());
    args.push(info.to_string().into());
    if network {
        // Validated by `ca_bundle_ok` before the launch, so a plain bind: no silent skip.
        args.extend(["--ro-bind", CA_DIR, CA_DIR].map(OsString::from));
    }
    args.push("--ro-bind-data".into());
    args.push(gate.to_string().into());
    args.push(GATE_PATH.into());
    args
}

/// Writes [`GATE_SCRIPT`] to the write end of a start gate, completely, and closes it (EOF ends
/// bubblewrap's read of the script). Shared by both Linux profiles. Closing the gate without
/// calling this leaves the script empty: the payload never runs.
pub(super) fn write_gate(gate: OwnedFd) -> std::io::Result<()> {
    use std::io::Write;
    File::from(gate).write_all(GATE_SCRIPT)
}

/// Move a descriptor out of the stdio range so no redirection can collide with it.
pub(super) fn raised(fd: OwnedFd) -> std::io::Result<OwnedFd> {
    // SAFETY: duplicates a descriptor this function owns; the result is wrapped at once.
    let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

/// Gate pipe: (read end for bubblewrap, write end for the host).
pub(super) fn gate_pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` has room for the two descriptors pipe2 writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors are fresh and owned here.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    Ok((raised(read)?, raised(write)?))
}

/// Info pipe: (read end for the host, write end for bubblewrap). The read end never blocks.
pub(super) fn info_pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` has room for the two descriptors pipe2 writes.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors are fresh and owned here.
    let (read, write) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let (read, write) = (raised(read)?, raised(write)?);
    // Only the host's read end is non-blocking; bubblewrap's write end stays blocking.
    // SAFETY: plain flag operations on a descriptor owned here.
    unsafe {
        let flags = libc::fcntl(read.as_raw_fd(), libc::F_GETFL);
        if flags < 0 || libc::fcntl(read.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok((read, write))
}

/// Most bytes accepted from bubblewrap's `--info-fd` report (it is a few dozen).
const INFO_LIMIT: usize = 4096;

/// The sandbox's host pid from bubblewrap's report (`{"child-pid": N}`). `Ok(None)`: the report
/// is not complete yet. Anything else that is not exactly a report with a pid is an error.
fn parse_info_pid(bytes: &[u8]) -> Result<Option<u32>> {
    let bad = || unavailable("bubblewrap reported the sandbox process in an unexpected way");
    if bytes.len() > INFO_LIMIT {
        return Err(bad());
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(value) => value["child-pid"]
            .as_u64()
            .filter(|pid| (1..=u64::from(u32::MAX)).contains(pid))
            .map(|pid| Some(pid as u32))
            .ok_or_else(bad),
        Err(error) if error.is_eof() => Ok(None),
        Err(_) => Err(bad()),
    }
}

/// The network offered to one run: the proxy is started at admission, with this token.
pub(super) struct TreeNetwork {
    pub token: String,
    pub hosts: usize,
    pub cargo: bool,
}

/// Whether a run with `hosts` approved hosts and this CA verdict gets the network.
fn offers_network(hosts: usize, ca: &Result<()>) -> bool {
    hosts > 0 && ca.is_ok()
}

/// A network failure that keeps the payload from running at all.
fn network_unavailable(
    reason: super::net_failure::Reason,
    detail: super::net_failure::Detail,
) -> WorkerError {
    super::net_failure::unavailable(reason, detail)
}

/// Everything a launch needs before the process exists.
pub(super) struct TreePlan {
    unit: String,
    uid: u32,
    systemd_run: PathBuf,
    oom_policy_continue: bool,
    runtime_dir: PathBuf,
    toolchain: PathBuf,
    gate_read: Option<OwnedFd>,
    gate_write: Option<OwnedFd>,
    info_read: Option<OwnedFd>,
    info_write: Option<OwnedFd>,
    /// The proxy variables as bubblewrap `--args` bytes: they never appear in a command line;
    /// the launch puts them, after the protection mounts, into one sealed memfd. Cleared in
    /// the host right after the spawn.
    net_args: Vec<u8>,
    network: Option<TreeNetwork>,
    allowlist: Allowlist,
    /// The job scope once the launcher was seen in it: what an unconfirmed cleanup has to wait
    /// for (design 15.3).
    scope_dir: Option<PathBuf>,
}

impl TreePlan {
    /// The proxy token of a network run, for output redaction.
    pub(super) fn token(&self) -> Option<&str> {
        self.network.as_ref().map(|network| network.token.as_str())
    }
}

/// Check the session and the toolchain and prepare the launch of one job.
pub(super) fn prepare(sandbox: &Sandbox, workspace: &Workspace) -> Result<TreePlan> {
    let config = sandbox
        .native
        .linux_process_tree
        .as_ref()
        .ok_or_else(|| unavailable("The Linux process-tree profile is not selected"))?;
    let allowlist = sandbox.native.net_allowlist.clone();
    let hosts = allowlist.len();
    // Approved hosts whose CA bundle cannot be trusted fail here: `sandbox_network_ca_missing`,
    // before the review guard began and before anything exists, not even a pipe (design 3.8).
    // It is the first check, so the outcome does not depend on the systemd session of the host.
    if hosts > 0 {
        linux_net_env::ca_readiness()?;
    }
    require_seccomp()?;
    let session = Session::check(config)?;
    let toolchain = current_toolchain(config, workspace)?;
    let (read, write) = gate_pipe().map_err(|_| unavailable("Cannot create the start gate"))?;
    let (info_read, info_write) =
        info_pipe().map_err(|_| unavailable("Cannot create the sandbox report pipe"))?;
    let mut net_args = Vec::new();
    let network = if hosts > 0 {
        let network = TreeNetwork {
            token: net_proxy::server::generate_token(),
            hosts,
            cargo: crate::net_proxy::cargo_online(&allowlist),
        };
        let env = linux_net_env::build(&network.token, PROXY_PORT, network.cargo);
        net_args = linux_net_env::setenv_args(&env);
        Some(network)
    } else {
        None
    };
    Ok(TreePlan {
        unit: format!("ww-job-{}", uuid::Uuid::new_v4().simple()),
        uid: session.uid,
        systemd_run: session.systemd_run,
        oom_policy_continue: session.oom_policy_continue,
        runtime_dir: session.runtime_dir,
        toolchain,
        gate_read: Some(read),
        gate_write: Some(write),
        info_read: Some(info_read),
        info_write: Some(info_write),
        net_args,
        network,
        allowlist,
        scope_dir: None,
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
        systemd_run_args(
            &self.unit,
            limits.processes,
            limits.memory_bytes,
            self.oom_policy_continue,
        )
    }
    /// The payload argv starts with these two entries: the shell runs the gate script.
    pub(super) fn payload_prefix(&self) -> [&'static str; 2] {
        ["/bin/sh", GATE_PATH]
    }
    pub(super) fn bwrap_args(&self) -> Vec<OsString> {
        extra_bwrap_args(
            &self.toolchain,
            self.gate_fd().unwrap_or(-1),
            self.info_fd().unwrap_or(-1),
            self.network.is_some(),
        )
    }
    /// Descriptor number of the write end of the sandbox report, inherited by bubblewrap.
    pub(super) fn info_fd(&self) -> Option<RawFd> {
        self.info_write.as_ref().map(AsRawFd::as_raw_fd)
    }
    /// The proxy variables of a network run as bubblewrap `--args` bytes (empty offline).
    pub(super) fn net_args(&self) -> &[u8] {
        &self.net_args
    }
    /// Cargo stays offline unless the run was explicitly offered Cargo access.
    pub(super) fn cargo_offline(&self) -> bool {
        self.network.as_ref().is_none_or(|n| !n.cargo)
    }
    /// Descriptor number of the gate's read end, inherited by bubblewrap.
    pub(super) fn gate_fd(&self) -> Option<RawFd> {
        self.gate_read.as_ref().map(AsRawFd::as_raw_fd)
    }
    /// The host keeps only the write end of the gate and the read end of the sandbox report
    /// once the child has been spawned.
    pub(super) fn close_child_ends(&mut self) {
        self.gate_read = None;
        self.info_write = None;
        self.net_args.clear();
    }

    /// Wait for systemd to put the child into its job scope, verify the scope and open the
    /// gate. On any failure the payload never ran: the child is killed and reaped. The
    /// launch itself admits in two steps (the init is recorded between them); the tests of
    /// the admission use this whole one.
    #[cfg(test)]
    pub(super) async fn admit(
        &mut self,
        child: &mut tokio::process::Child,
        limits: &ProcessLimits,
        cancel: &CancellationToken,
        stderr: &mut tokio::process::ChildStderr,
    ) -> Result<TreeScope> {
        let (mut scope, _init) = self.admit_gated(child, limits, cancel, stderr).await?;
        open_gate(&mut scope, child).await?;
        Ok(scope)
    }

    /// Everything of [`TreePlan::admit`] except the opening of the gate: the scope is
    /// verified, the sandbox's pid is checked to live in it (this is the namespace init, which
    /// the caller records before it opens the gate) and the network is ready. The payload has
    /// not run.
    pub(super) async fn admit_gated(
        &mut self,
        child: &mut tokio::process::Child,
        limits: &ProcessLimits,
        cancel: &CancellationToken,
        stderr: &mut tokio::process::ChildStderr,
    ) -> Result<(TreeScope, u32)> {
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
                // The scope may already exist (a cancellation can arrive after systemd has
                // created it): end it and confirm it empty, not only the launcher.
                let known = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                    .ok()
                    .and_then(|text| parse_scope_path(&text, self.uid, &self.unit).ok().flatten());
                self.scope_dir.clone_from(&known);
                reap(child, known.as_deref()).await;
                if let Some(dir) = known {
                    let scope = TreeScope {
                        dir,
                        samples: std::sync::Mutex::new(Samples::default()),
                        net: None,
                        gate: None,
                    };
                    scope.teardown().await?;
                }
                return Err(error);
            }
        };
        self.scope_dir = Some(dir.clone());
        let mut scope = TreeScope {
            dir,
            samples: std::sync::Mutex::new(Samples::default()),
            net: None,
            gate: None,
        };
        if let Err(error) = verify_scope(&scope.dir, limits, self.uid) {
            // Like every other failure here: end the scope and confirm it empty (a scope
            // that cannot be confirmed empty is the more serious failure).
            reap(child, Some(&scope.dir)).await;
            scope.teardown().await?;
            return Err(error);
        }
        scope.gate = self.gate_write.take();
        // From here on the scope exists and the gate is shut. Every failure kills the scope,
        // confirms it empty and drops it with the gate still unwritten: the payload never ran.
        let init = match self.open_network(&mut scope, child, cancel, deadline).await {
            Ok(pid) => pid,
            Err(error) => {
                reap(child, Some(&scope.dir)).await;
                // A scope that cannot be confirmed empty is the more serious failure.
                scope.teardown().await?;
                return Err(error);
            }
        };
        Ok((scope, init))
    }

    /// The job scope of the last admission, once the launcher was seen in it.
    pub(super) fn scope_dir(&self) -> Option<&Path> {
        self.scope_dir.as_deref()
    }

    /// Everything between the verified scope and the open gate: the sandbox's pid (checked to
    /// live in the admitted scope) and, for a network run, the listener in its network
    /// namespace and the proxy that serves it. The gate is not written here.
    async fn open_network(
        &mut self,
        scope: &mut TreeScope,
        child: &mut tokio::process::Child,
        cancel: &CancellationToken,
        deadline: tokio::time::Instant,
    ) -> Result<u32> {
        let network = self.network.is_some();
        let fail = |error: WorkerError| {
            if network && error.code == "sandbox_unavailable" {
                // The text of the lower error is not passed on: it can name host paths.
                network_unavailable(
                    super::net_failure::Reason::Listener,
                    super::net_failure::Detail::Fixed("the sandbox process could not be admitted"),
                )
            } else {
                error
            }
        };
        if cancel.is_cancelled() {
            return Err(WorkerError::new(
                "cancelled",
                "Process was cancelled before start",
            ));
        }
        let pid = self
            .child_pid(child, cancel, deadline)
            .await
            .map_err(fail)?;
        let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .map_err(|_| fail(unavailable("The sandbox process left its job scope")))?;
        if parse_scope_path(&text, self.uid, &self.unit)
            .ok()
            .flatten()
            .as_deref()
            != Some(scope.dir.as_path())
        {
            return Err(fail(unavailable(
                "The sandbox process is not in the admitted job scope",
            )));
        }
        let Some(net) = &self.network else {
            return Ok(pid);
        };
        let listener = tokio::task::spawn_blocking(move || {
            linux_netns::listen_in(pid, PROXY_PORT, Duration::from_secs(3))
        })
        .await
        .map_err(|_| {
            network_unavailable(
                super::net_failure::Reason::Listener,
                super::net_failure::Detail::Fixed("the listener worker failed"),
            )
        })??;
        let config = ProxyConfig {
            token: Some(net.token.clone()),
            ..Default::default()
        };
        let handle = net_proxy::start_on(
            listener,
            config,
            self.allowlist.clone(),
            Arc::new(SystemResolver),
        )
        .await
        .map_err(|_| {
            network_unavailable(
                super::net_failure::Reason::ProxyStart,
                super::net_failure::Detail::None,
            )
        })?;
        scope.net = Some(ProxyRun {
            handle,
            hosts: net.hosts,
        });
        if cancel.is_cancelled() {
            return Err(WorkerError::new(
                "cancelled",
                "Process was cancelled before start",
            ));
        }
        Ok(pid)
    }

    /// Read bubblewrap's report for the sandbox's host pid (bounded, until `deadline`).
    async fn child_pid(
        &mut self,
        child: &mut tokio::process::Child,
        cancel: &CancellationToken,
        deadline: tokio::time::Instant,
    ) -> Result<u32> {
        let Some(read) = self.info_read.take() else {
            return Err(unavailable("The sandbox report pipe is missing"));
        };
        match read_report(read, child, cancel, deadline).await? {
            Report::Pid(pid) => Ok(pid),
            Report::Incomplete => Err(unavailable("bubblewrap did not report the sandbox process")),
            Report::Exited => Err(unavailable(
                "The launcher exited before it reported the sandbox",
            )),
            Report::Cancelled => Err(WorkerError::new(
                "cancelled",
                "Process was cancelled before start",
            )),
        }
    }
}

/// What bubblewrap's `--info-fd` report gave.
pub(super) enum Report {
    /// The sandbox's host pid (the namespace init).
    Pid(u32),
    /// The writer closed without a complete report.
    Incomplete,
    /// The launcher exited before it reported.
    Exited,
    /// The run was cancelled while the report was awaited.
    Cancelled,
}

/// Reads bubblewrap's report (bounded, until `deadline`). `Err` only for a report that is
/// malformed, unreadable or late.
pub(super) async fn read_report(
    read: OwnedFd,
    child: &mut tokio::process::Child,
    cancel: &CancellationToken,
    deadline: tokio::time::Instant,
) -> Result<Report> {
    let mut bytes = Vec::new();
    read_report_from(&mut File::from(read), &mut bytes, child, cancel, deadline).await
}

/// The sandbox pid in `already` (the bytes [`read_report_from`] consumed before it returned
/// `Exited` or `Cancelled`) and whatever `file` (the non-blocking read end of the report)
/// holds right now, without waiting. The single profile asks this after bubblewrap was
/// cancelled or has exited: a report that arrived, wholly or in part, after the last poll
/// still names an init to end.
pub(super) fn late_report(file: &mut File, already: Vec<u8>) -> Option<u32> {
    use std::io::Read;
    let mut bytes = already;
    let mut chunk = [0u8; 512];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                bytes.extend_from_slice(&chunk[..n]);
                if bytes.len() > INFO_LIMIT {
                    return None;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    parse_info_pid(&bytes).ok().flatten()
}

/// [`read_report`] on a file the caller keeps, so that it can still look at it afterwards.
/// Every byte that was read is appended to `bytes`, which the caller owns: a report that is
/// cut off by `Exited` or `Cancelled` is completed by [`late_report`] from them.
pub(super) async fn read_report_from(
    file: &mut File,
    bytes: &mut Vec<u8>,
    child: &mut tokio::process::Child,
    cancel: &CancellationToken,
    deadline: tokio::time::Instant,
) -> Result<Report> {
    use std::io::Read;
    let mut chunk = [0u8; 512];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => {
                // The writer closed: whatever arrived must be the whole report.
                return Ok(parse_info_pid(bytes)?.map_or(Report::Incomplete, Report::Pid));
            }
            Ok(n) => {
                bytes.extend_from_slice(&chunk[..n]);
                if let Some(pid) = parse_info_pid(bytes)? {
                    return Ok(Report::Pid(pid));
                }
                continue;
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return Err(unavailable("Cannot read the sandbox report")),
        }
        if !matches!(child.try_wait(), Ok(None)) {
            return Ok(Report::Exited);
        }
        if cancel.is_cancelled() {
            return Ok(Report::Cancelled);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(unavailable("bubblewrap did not report the sandbox in time"));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Opens the start gate of an admitted scope. On a failure the payload has not run: the
/// launcher is killed and the scope confirmed empty.
pub(super) async fn open_gate(
    scope: &mut TreeScope,
    child: &mut tokio::process::Child,
) -> Result<()> {
    if scope.release().is_err() {
        reap(child, Some(&scope.dir)).await;
        scope.teardown().await?;
        return Err(unavailable("Cannot open the start gate"));
    }
    scope.sample();
    Ok(())
}

/// Ends an admitted scope whose gate was never opened (the payload did not run), after a
/// failure of the caller, and confirms it empty.
pub(super) async fn abandon(scope: TreeScope, child: &mut tokio::process::Child) -> Result<()> {
    reap(child, Some(&scope.dir)).await;
    scope.teardown().await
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

/// The per-run proxy of a network run and the number of hosts it was started with.
struct ProxyRun {
    handle: ProxyHandle,
    hosts: usize,
}

/// Host-side owner of one job scope. Dropping it ends everything in the scope.
pub(super) struct TreeScope {
    dir: PathBuf,
    samples: std::sync::Mutex<Samples>,
    /// Serves the listener inside the job's network namespace; ends with the scope.
    net: Option<ProxyRun>,
    /// Write end of the start gate until the scope has been admitted. Declared last so the
    /// `Drop` body kills the scope before the gate closes (a closed gate also releases bwrap).
    gate: Option<OwnedFd>,
}

impl TreeScope {
    /// Write the gate script completely, then close the write end (EOF ends bubblewrap's
    /// read of the script).
    fn release(&mut self) -> std::io::Result<()> {
        match self.gate.take() {
            Some(gate) => write_gate(gate),
            None => Ok(()),
        }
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

    /// Proxy facts of a network run (content-free counts plus the local-only denied hosts).
    pub(super) fn network_observation(&self) -> Option<NetworkObservation> {
        self.net
            .as_ref()
            .map(|net| super::network_observation(&net.handle, net.hosts))
    }

    /// End the proxy: no more accepts, open tunnels and the listener close with its tasks.
    fn stop_proxy(&self) {
        if let Some(net) = &self.net {
            net.handle.shutdown();
        }
    }

    /// A wait without an end for the scope to hold no process (design 15.3). It owns only the
    /// path, so it outlives the scope object.
    pub(super) fn empty_waiter(&self) -> super::linux_init::Waiter {
        scope_empty(self.dir.clone())
    }

    /// Kill the whole scope, wait until it holds no process and stop the proxy. The scope
    /// directory vanishing counts as empty.
    pub(super) async fn teardown(&self) -> Result<()> {
        let result = self.teardown_within(TEARDOWN_TIMEOUT).await;
        self.stop_proxy();
        result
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

/// A wait, without an end, for the job scope at `dir` to hold no process (or to be gone).
pub(super) fn scope_empty(dir: PathBuf) -> super::linux_init::Waiter {
    Box::pin(async move {
        loop {
            match std::fs::read_to_string(dir.join("cgroup.events")) {
                Ok(text) if keyed(&text, "populated") == Some(0) => return,
                Err(_) if !dir.exists() => return,
                _ => {}
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
}

impl Drop for TreeScope {
    fn drop(&mut self) {
        // Last resort for dropped futures and error paths; `teardown` already did the
        // waiting on the normal paths. The gate field closes after this body.
        self.kill();
        self.stop_proxy();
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
        let checked = validate_toolchain(&link, Some(&workspace), &[], euid()).unwrap();
        assert_eq!(checked, std::fs::canonicalize(&root).unwrap());
    }

    #[test]
    fn toolchain_validation_fails_closed() {
        let base = tempfile::tempdir().unwrap();
        let root = toolchain_in(base.path());
        let me = euid();
        assert!(
            reason(validate_toolchain(Path::new("relative/dir"), None, &[], me))
                .contains("absolute")
        );
        assert!(
            reason(validate_toolchain(
                &base.path().join("absent"),
                None,
                &[],
                me
            ))
            .contains("does not exist")
        );
        // Not a toolchain: no cargo.
        std::fs::remove_file(root.join("bin/cargo")).unwrap();
        assert!(reason(validate_toolchain(&root, None, &[], me)).contains("bin/cargo"));
        // A symlink is not a regular file.
        std::os::unix::fs::symlink("/bin/true", root.join("bin/cargo")).unwrap();
        assert!(reason(validate_toolchain(&root, None, &[], me)).contains("regular file"));
        std::fs::remove_file(root.join("bin/cargo")).unwrap();
        std::fs::write(root.join("bin/cargo"), b"x").unwrap();
        std::fs::set_permissions(
            root.join("bin/cargo"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        validate_toolchain(&root, None, &[], me).unwrap();
        // Group or other write bits on the directory, bin/ or an executable.
        for target in [root.clone(), root.join("bin"), root.join("bin/cargo")] {
            let original = std::fs::metadata(&target).unwrap().permissions();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o775)).unwrap();
            assert!(
                reason(validate_toolchain(&root, None, &[], me)).contains("not writable"),
                "{}",
                target.display()
            );
            std::fs::set_permissions(&target, original).unwrap();
        }
        // Owned by somebody else (neither this user nor root).
        assert!(
            reason(validate_toolchain(&root, None, &[], me.wrapping_add(7777)))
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
                reason(validate_toolchain(&root, Some(&workspace), &[], me)).contains("workspace"),
                "{}",
                workspace.display()
            );
        }
        for broad in ["/", "/usr", "/etc", "/home"] {
            assert!(
                reason(validate_toolchain(Path::new(broad), None, &[], me)).contains("too broad")
            );
        }
        assert!(
            reason(validate_toolchain(
                &root,
                None,
                &[std::fs::canonicalize(&root).unwrap()],
                me
            ))
            .contains("too broad")
        );
    }

    /// The account home from the passwd entry is refused as well as `$HOME`, also when `$HOME`
    /// is unset or points elsewhere (design D-H2).
    #[test]
    fn the_account_home_is_refused_as_a_toolchain_even_without_home() {
        let base = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(toolchain_in(base.path())).unwrap();
        let me = euid();
        for env_home in [
            None,
            Some(std::ffi::OsString::from("/nonexistent/elsewhere")),
        ] {
            let homes = crate::runtime::toolchain_dirs::home_dirs(env_home, Some(root.clone()));
            assert!(
                reason(validate_toolchain(&root, None, &homes, me)).contains("too broad"),
                "{homes:?}"
            );
        }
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
        let args = systemd_run_args("ww-job-x", 128, 1_073_741_824, false);
        assert_eq!(
            args,
            [
                "--user",
                "--scope",
                "--quiet",
                "--collect",
                "--unit=ww-job-x",
                "--description=werkWorker job",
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
    fn systemd_run_arguments_add_oom_policy_only_when_asked() {
        let args = systemd_run_args("ww-job-x", 128, 1_073_741_824, true);
        assert_eq!(
            args[args.len() - 4..],
            ["MemorySwapMax=0", "-p", "OOMPolicy=continue", "--"]
        );
        assert_eq!(args.len(), 15);
    }

    #[test]
    fn systemd_major_reads_the_first_line() {
        assert_eq!(
            systemd_major("systemd 255 (255.4-1ubuntu8.4)\n+PAM +AUDIT"),
            Some(255)
        );
        assert_eq!(systemd_major("systemd 249 (249.11-0ubuntu3.23)"), Some(249));
        assert_eq!(systemd_major("systemd 245 (245.4-4ubuntu3.24)"), Some(245));
        for bad in ["", "garbage", "systemd x", "systemd"] {
            assert_eq!(systemd_major(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn launcher_major_is_known_on_this_host() {
        let Ok(path) = std::fs::canonicalize(SYSTEMD_RUN) else {
            return;
        };
        let major = launcher_major(&path);
        eprintln!("systemd-run major: {major:?}");
        assert!(major.is_some());
    }

    fn tree_required() -> bool {
        std::env::var_os("REQUIRE_LINUX_TREE").is_some_and(|value| value == "1")
    }

    /// Run `payload` (a shell script) through the gate with bubblewrap directly and a minimal
    /// argument list; `deliver` decides what the host writes before closing the write end.
    /// Returns the exit status and whether the payload left its mark.
    fn run_gated(deliver: Option<&[u8]>, marker: &str) -> (std::process::ExitStatus, bool) {
        use std::os::unix::process::CommandExt;
        let out = tempfile::tempdir().unwrap();
        let (read, write) = gate_pipe().unwrap();
        let read_raw = read.as_raw_fd();
        let launcher = std::env::var_os("WERK_WORKER_BWRAP")
            .map(PathBuf::from)
            .unwrap_or_else(|| Sandbox::default().bubblewrap);
        let mut command = std::process::Command::new(launcher);
        command
            .args([
                "--unshare-all",
                "--die-with-parent",
                "--new-session",
                "--cap-drop",
                "ALL",
                "--clearenv",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/tmp",
            ])
            .arg("--bind")
            .arg(out.path())
            .arg("/out")
            .arg("--ro-bind-data")
            .arg(read_raw.to_string())
            .arg(GATE_PATH)
            .arg("--")
            .args([
                "/bin/sh",
                GATE_PATH,
                "/bin/sh",
                "-c",
                "touch /out/ran",
                marker,
            ])
            .stdin(std::process::Stdio::null());
        // SAFETY: only fcntl before exec; the write end stays close-on-exec.
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(read_raw, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn().expect("spawn bubblewrap");
        drop(read);
        if let Some(bytes) = deliver {
            use std::io::Write;
            File::from(write).write_all(bytes).unwrap();
        } else {
            drop(write);
        }
        let status = child.wait().unwrap();
        (status, out.path().join("ran").exists())
    }

    fn processes_with(marker: &str) -> usize {
        std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter(|entry| {
                std::fs::read(entry.path().join("cmdline"))
                    .is_ok_and(|bytes| String::from_utf8_lossy(&bytes).contains(marker))
            })
            .count()
    }

    #[test]
    fn empty_gate_never_starts_the_payload() {
        if !tree_required() {
            eprintln!("SKIP empty_gate_never_starts_the_payload: REQUIRE_LINUX_TREE is not 1");
            return;
        }
        let marker = format!("ww-gate-empty-{}", std::process::id());
        let (status, ran) = run_gated(None, &marker);
        assert!(status.success(), "{status:?}");
        assert!(!ran, "the payload ran although the gate carried no script");
        assert_eq!(processes_with(&marker), 0);
    }

    #[test]
    fn written_gate_starts_the_payload() {
        if !tree_required() {
            eprintln!("SKIP written_gate_starts_the_payload: REQUIRE_LINUX_TREE is not 1");
            return;
        }
        let marker = format!("ww-gate-open-{}", std::process::id());
        let (status, ran) = run_gated(Some(GATE_SCRIPT), &marker);
        assert!(status.success(), "{status:?}");
        assert!(ran, "the payload did not run after the gate was written");
        assert_eq!(processes_with(&marker), 0);
    }

    /// Directory shared by the parent test and its doomed host (`gate_host_loss_helper`).
    const GATE_LOSS_DIR: &str = "WW_TREE_GATE_LOSS_DIR";

    fn gate_loss_sandbox(base: &Path) -> Sandbox {
        Sandbox {
            bubblewrap: std::env::var_os("WERK_WORKER_BWRAP")
                .map(PathBuf::from)
                .unwrap_or_else(|| Sandbox::default().bubblewrap),
            limits: ProcessLimits {
                timeout_ms: 300_000,
                memory_bytes: 1 << 30,
                processes: 128,
                cpu_seconds: 300,
                ..Default::default()
            },
            native: NativeSandboxConfig {
                linux_process_tree: Some(LinuxProcessTreeConfig {
                    toolchain: base.join("toolchain"),
                    ..Default::default()
                }),
                ..Default::default()
            },
        }
    }

    /// The doomed host of `host_loss_while_parked_at_the_gate_never_runs_the_payload`. It
    /// drives the same internal steps as a real run (prepare, build, spawn) but stops before
    /// `admit` could open the gate, so the gate stays shut by construction. Without the guard
    /// variable (every normal run) it returns at once. Test-only code; nothing here is
    /// reachable from a normal host.
    #[tokio::test]
    async fn gate_host_loss_helper() {
        let Some(base) = std::env::var_os(GATE_LOSS_DIR).map(PathBuf::from) else {
            return;
        };
        let sandbox = gate_loss_sandbox(&base);
        let workspace = Workspace::open(&base.join("ws")).await.unwrap();
        let mut plan = prepare(&sandbox, &workspace).unwrap();
        let argv = [
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "touch /workspace/ran; sleep 41250".to_owned(),
        ];
        let mut command = sandbox
            .build_command(
                Some(&workspace),
                true,
                &argv,
                ".",
                false,
                false,
                Some(&plan),
                None,
                None,
            )
            .await
            .unwrap();
        let mut child = command.spawn().unwrap();
        drop(command);
        plan.close_child_ends();
        let pid = child.id().unwrap();
        // Wait until the launcher sits in its job scope, exactly the state in which `admit`
        // would verify the scope and open the gate.
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let dir = loop {
            assert!(child.try_wait().unwrap().is_none(), "launcher exited early");
            assert!(std::time::Instant::now() < deadline, "no job scope");
            if let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                && let Some(dir) = parse_scope_path(&text, plan.uid, &plan.unit).unwrap()
            {
                break dir;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let limits = sandbox.limits.clone();
        verify_scope(&dir, &limits, plan.uid).unwrap();
        // The gate write end is still held by `plan`. Announce, then wait to be killed.
        let note = base.join("parked.tmp");
        std::fs::write(&note, dir.to_string_lossy().as_bytes()).unwrap();
        std::fs::rename(&note, base.join("parked")).unwrap();
        std::thread::sleep(Duration::from_secs(300));
        drop((plan, child));
    }

    /// Kills and reaps the doomed host however the test ends.
    struct HostGuard(std::process::Child);
    impl Drop for HostGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn host_loss_while_parked_at_the_gate_never_runs_the_payload() {
        let available = Session::check(&LinuxProcessTreeConfig::default()).is_ok()
            && gate_loss_sandbox(Path::new("/")).bubblewrap.is_file();
        if !available {
            assert!(
                !tree_required(),
                "systemd user session or bubblewrap missing"
            );
            eprintln!("SKIP host_loss_while_parked_at_the_gate: no session or bubblewrap");
            return;
        }
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir(base.path().join("ws")).unwrap();
        toolchain_in(base.path());
        let mut host = HostGuard(
            std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "runtime::linux_tree::tests::gate_host_loss_helper",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env(GATE_LOSS_DIR, base.path())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        // Deterministic: the helper announces only after the launcher is in its verified scope
        // with the gate still shut.
        let parked = base.path().join("parked");
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while !parked.exists() {
            assert!(
                host.0.try_wait().unwrap().is_none(),
                "the helper host exited before it parked at the gate"
            );
            assert!(std::time::Instant::now() < deadline, "helper never parked");
            std::thread::sleep(Duration::from_millis(20));
        }
        let scope = PathBuf::from(std::fs::read_to_string(&parked).unwrap());
        assert!(scope.is_dir(), "the parked job has no scope");
        assert!(
            !std::fs::read_to_string(scope.join("cgroup.procs"))
                .unwrap()
                .trim()
                .is_empty(),
            "no launcher in the scope"
        );
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            !base.path().join("ws/ran").exists(),
            "payload ran behind a shut gate"
        );
        // Abrupt loss of the host while the sandbox waits at the gate.
        host.0.kill().unwrap();
        host.0.wait().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while scope.exists() || processes_with("sleep 41250") > 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "scope or processes survived the host (scope exists: {})",
                scope.exists()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(
            !base.path().join("ws/ran").exists(),
            "the payload ran after the host was lost at the gate"
        );
    }

    #[test]
    fn the_gate_script_and_payload_prefix_are_fixed() {
        assert_eq!(GATE_SCRIPT, b"unset PWD; exec \"$@\"\n");
        assert_eq!(GATE_PATH, "/opt/ww-gate");
    }

    /// Bubblewrap's report arrives in two parts and the run is cancelled between them: the
    /// bytes of the first part are kept, so the pid is still found (design 17.2). Needs no
    /// bubblewrap: a plain child process stands in for the launcher.
    #[tokio::test]
    async fn a_report_split_by_a_cancel_still_names_the_init() {
        use std::io::Write;
        let (read, write) = info_pipe().unwrap();
        let mut read = File::from(read);
        let mut write = File::from(write);
        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        write.write_all(b"{\"child-pid\": 12").unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut bytes = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        let first = read_report_from(&mut read, &mut bytes, &mut child, &cancel, deadline)
            .await
            .unwrap();
        assert!(matches!(first, Report::Cancelled));
        assert_eq!(bytes, b"{\"child-pid\": 12");
        // The rest arrives after the cancel.
        write.write_all(b"34}\n").unwrap();
        assert_eq!(late_report(&mut read, bytes), Some(1234));
        // Without the kept bytes the rest alone names nothing.
        let (read, write) = info_pipe().unwrap();
        let mut read = File::from(read);
        File::from(write).write_all(b"34}\n").unwrap();
        assert_eq!(late_report(&mut read, Vec::new()), None);
        child.kill().await.unwrap();
    }

    #[test]
    fn gate_args_use_ro_bind_data() {
        let args = extra_bwrap_args(
            Path::new("/home/u/.rustup/toolchains/stable"),
            11,
            12,
            false,
        );
        let text: Vec<_> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            &text[text.len() - 3..],
            ["--ro-bind-data", "11", "/opt/ww-gate"]
        );
        assert!(!text.iter().any(|a| a == "--block-fd"));
    }

    #[test]
    fn bubblewrap_gets_the_toolchain_read_only_and_the_gate() {
        let args = extra_bwrap_args(
            Path::new("/home/u/.rustup/toolchains/stable"),
            11,
            12,
            false,
        );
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
        assert_eq!(&text[text.len() - 3..], ["--ro-bind-data", "11", GATE_PATH]);
        assert!(!text.iter().any(|a| a == "--"));
        // Offline: the report fd, no certificate mount.
        assert!(text.windows(2).any(|w| w == ["--info-fd", "12"]));
        assert!(!text.iter().any(|a| a == CA_DIR));
    }

    #[test]
    fn a_network_run_mounts_the_certificates_read_only_without_skipping() {
        let args = extra_bwrap_args(Path::new("/t"), 11, 12, true);
        let text: Vec<_> = args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            text.windows(3)
                .any(|w| w == ["--ro-bind", "/etc/ssl/certs", "/etc/ssl/certs"])
        );
        assert_eq!(&text[text.len() - 3..], ["--ro-bind-data", "11", GATE_PATH]);
    }

    #[test]
    fn info_fd_json_is_parsed_and_bounded() {
        assert_eq!(
            parse_info_pid(
                b"{
    \"child-pid\": 12345
}
"
            )
            .unwrap(),
            Some(12345)
        );
        assert_eq!(
            parse_info_pid(br#"{"child-pid":7,"other":1}"#).unwrap(),
            Some(7)
        );
        // Incomplete: wait for more.
        assert_eq!(parse_info_pid(b"").unwrap(), None);
        assert_eq!(
            parse_info_pid(
                b"{
  \"child-pid\": 12"
            )
            .unwrap(),
            None
        );
        // Complete but wrong.
        for bad in [
            &b"{}"[..],
            br#"{"child-pid":0}"#,
            br#"{"child-pid":-3}"#,
            br#"{"child-pid":"7"}"#,
            br#"{"child-pid":4294967296}"#,
            br#"[1]"#,
            b"garbage",
            br#"{"child-pid":7} trailing"#,
        ] {
            assert!(
                parse_info_pid(bad).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        // Bounded: more than 4 KiB is refused even while it still looks incomplete.
        let mut long = b"{\"child-pid\":7,\"x\":\"".to_vec();
        long.extend(std::iter::repeat_n(b'a', INFO_LIMIT));
        assert!(parse_info_pid(&long).is_err());
    }

    /// The descriptor offers the network only with hosts and a trusted CA (it stays as it is,
    /// D7-5); a run with hosts and an untrusted CA never gets that far (next test).
    #[test]
    fn the_descriptor_offers_the_network_only_with_hosts_and_a_trusted_ca() {
        let ok: Result<()> = Ok(());
        let missing: Result<()> = Err(crate::runtime::net_failure::ca_missing(
            crate::runtime::net_failure::Detail::None,
        ));
        assert!(offers_network(1, &ok));
        assert!(!offers_network(0, &ok));
        assert!(!offers_network(3, &missing));
        assert!(!offers_network(0, &missing));
    }

    /// Design 3.8: approved hosts whose CA bundle cannot be trusted fail the start in `prepare`
    /// (before the review guard, before anything exists) and through `Sandbox::run`, with the
    /// CA code and not as an offline run. Without hosts the CA is not looked at. The CA path is
    /// overridden under the lock every test with hosts takes (D7-11).
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn approved_hosts_without_a_trusted_ca_fail_the_start() {
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir(base.path().join("ws")).unwrap();
        let workspace = Workspace::open(&base.path().join("ws")).await.unwrap();
        let mut sandbox = Sandbox::default();
        sandbox.native.linux_process_tree = Some(LinuxProcessTreeConfig::default());
        sandbox.native.net_allowlist = Allowlist::from_entries(["example.com"]);
        let _ca = linux_net_env::override_ca(base.path().join("absent-ca.crt"));
        let error = prepare(&sandbox, &workspace)
            .err()
            .expect("hosts without a trusted CA must fail");
        assert_eq!(
            error.code, "sandbox_network_ca_missing",
            "{}",
            error.message
        );
        assert!(
            error.message.contains("ca-certificates"),
            "{}",
            error.message
        );
        let error = sandbox
            .run(
                &workspace,
                false,
                &["/bin/true".into()],
                ".",
                CancellationToken::new(),
            )
            .await
            .expect_err("the run must fail");
        assert_eq!(
            error.code, "sandbox_network_ca_missing",
            "{}",
            error.message
        );
        // Without hosts the CA is not looked at: whatever else fails, it is not the CA.
        sandbox.native.net_allowlist = Allowlist::default();
        if let Err(error) = prepare(&sandbox, &workspace) {
            assert_ne!(error.code, "sandbox_network_ca_missing");
        }
    }

    #[test]
    fn the_info_pipe_reads_without_blocking_and_is_close_on_exec() {
        let (read, write) = info_pipe().unwrap();
        for fd in [&read, &write] {
            assert!(fd.as_raw_fd() >= 10);
            // SAFETY: querying flags of a descriptor this test owns.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert!(flags >= 0 && flags & libc::FD_CLOEXEC != 0);
        }
        // SAFETY: querying flags of descriptors this test owns.
        let (read_flags, write_flags) = unsafe {
            (
                libc::fcntl(read.as_raw_fd(), libc::F_GETFL),
                libc::fcntl(write.as_raw_fd(), libc::F_GETFL),
            )
        };
        assert!(read_flags & libc::O_NONBLOCK != 0);
        assert!(write_flags & libc::O_NONBLOCK == 0);
        use std::io::Read;
        let mut file = File::from(read);
        let error = file.read(&mut [0u8; 4]).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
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
            net: None,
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
            net: None,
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

    /// A job started like a real run (prepare, build, spawn) that stops before `admit`, so the
    /// gate stays shut. Test-only; nothing here is reachable from a normal host.
    struct Parked {
        _base: tempfile::TempDir,
        sandbox: Sandbox,
        plan: TreePlan,
        child: tokio::process::Child,
        dir: PathBuf,
        ran: PathBuf,
    }

    impl Drop for Parked {
        fn drop(&mut self) {
            if !self.dir.as_os_str().is_empty() {
                let _ = std::fs::write(self.dir.join("cgroup.kill"), "1");
            }
            let _ = self.child.start_kill();
        }
    }

    /// `None` (after a SKIP note) when the host cannot run the profile.
    async fn park(network: bool) -> Option<Parked> {
        park_with(network.then_some(&["example.com"][..])).await
    }

    /// Like `park`; `hosts` (when given) is the approved allowlist of a network run.
    async fn park_with(hosts: Option<&[&str]>) -> Option<Parked> {
        let network = hosts.is_some();
        let available = Session::check(&LinuxProcessTreeConfig::default()).is_ok()
            && gate_loss_sandbox(Path::new("/")).bubblewrap.is_file();
        if !available {
            assert!(
                !tree_required(),
                "systemd user session or bubblewrap missing"
            );
            eprintln!("SKIP parked job: no session or bubblewrap");
            return None;
        }
        if network && {
            let _ca = linux_net_env::ca_test_lock();
            linux_net_env::ca_readiness().is_err()
        } {
            assert!(!tree_required(), "no trusted CA bundle on this host");
            eprintln!("SKIP parked network job: no trusted CA bundle");
            return None;
        }
        let base = tempfile::tempdir().unwrap();
        std::fs::create_dir(base.path().join("ws")).unwrap();
        toolchain_in(base.path());
        let mut sandbox = gate_loss_sandbox(base.path());
        if let Some(hosts) = hosts {
            sandbox.native.net_allowlist = Allowlist::from_entries(hosts.iter().copied());
        }
        let workspace = Workspace::open(&base.path().join("ws")).await.unwrap();
        let mut plan = {
            // `prepare` reads the CA path: no other test may have it overridden meanwhile.
            let _ca = network.then(linux_net_env::ca_test_lock);
            prepare(&sandbox, &workspace).unwrap()
        };
        let argv = [
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "touch /workspace/ran; sleep 600".to_owned(),
        ];
        let mut command = sandbox
            .build_command(
                Some(&workspace),
                true,
                &argv,
                ".",
                false,
                false,
                Some(&plan),
                None,
                None,
            )
            .await
            .unwrap();
        let child = command.spawn().unwrap();
        drop(command);
        plan.close_child_ends();
        let mut parked = Parked {
            dir: PathBuf::new(),
            ran: base.path().join("ws/ran"),
            _base: base,
            sandbox,
            plan,
            child,
        };
        let pid = parked.child.id().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            assert!(
                parked.child.try_wait().unwrap().is_none(),
                "launcher exited early"
            );
            assert!(std::time::Instant::now() < deadline, "no job scope");
            if let Ok(text) = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                && let Some(dir) =
                    parse_scope_path(&text, parked.plan.uid, &parked.plan.unit).unwrap()
            {
                parked.dir = dir;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let limits = parked.sandbox.limits.clone();
        verify_scope(&parked.dir, &limits, parked.plan.uid).unwrap();
        Some(parked)
    }

    fn net_inode_of(pid: &str) -> Option<u64> {
        std::fs::metadata(format!("/proc/{pid}/ns/net"))
            .ok()
            .map(|meta| meta.ino())
    }

    /// The sandbox's own process: a member of the scope in a network namespace of its own.
    async fn sandbox_pid(scope: &Path) -> (u32, u64) {
        let own = net_inode_of("self").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            let procs = std::fs::read_to_string(scope.join("cgroup.procs")).unwrap_or_default();
            for pid in procs.split_whitespace() {
                if let Some(inode) = net_inode_of(pid)
                    && inode != own
                {
                    return (pid.parse().unwrap(), inode);
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no sandbox process in its own namespace"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Sockets of this process that live in the network namespace `ns`.
    fn sockets_in_namespace(ns: u64) -> usize {
        let mut found = 0;
        for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
            let is_socket = std::fs::read_link(entry.path())
                .is_ok_and(|target| target.to_string_lossy().starts_with("socket:"));
            let Ok(fd) = entry.file_name().to_string_lossy().parse::<RawFd>() else {
                continue;
            };
            if !is_socket {
                continue;
            }
            // SAFETY: SIOCGSKNS takes no argument and returns a new descriptor (or an error
            // when the descriptor was closed meanwhile).
            let raw = unsafe { libc::ioctl(fd, 0x894c as _) };
            if raw < 0 {
                continue;
            }
            // SAFETY: a fresh descriptor that nothing else owns.
            let owned = unsafe { OwnedFd::from_raw_fd(raw) };
            if File::from(owned)
                .metadata()
                .is_ok_and(|meta| meta.ino() == ns)
            {
                found += 1;
            }
        }
        found
    }

    /// After a refused or cancelled admission: no payload, no scope, no process, no socket of
    /// the job's namespace left in the host.
    async fn assert_nothing_left(parked: &Parked, launcher: u32, sandbox: Option<(u32, u64)>) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while parked.dir.exists()
            || Path::new(&format!("/proc/{launcher}")).exists()
            || sandbox.is_some_and(|(pid, _)| Path::new(&format!("/proc/{pid}")).exists())
        {
            assert!(
                std::time::Instant::now() < deadline,
                "scope or process survived (scope exists: {})",
                parked.dir.exists()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!parked.ran.exists(), "the payload ran behind a shut gate");
        if let Some((_, ns)) = sandbox {
            assert_eq!(sockets_in_namespace(ns), 0, "a socket of the job is left");
        }
    }

    #[tokio::test]
    async fn a_failed_listener_fails_closed_and_leaves_nothing() {
        let Some(mut parked) = park(true).await else {
            return;
        };
        let launcher = parked.child.id().unwrap();
        let (pid, ns) = sandbox_pid(&parked.dir).await;
        // Occupy the port inside the job's namespace first: the host's own listener must fail.
        let blocker = tokio::task::spawn_blocking(move || {
            linux_netns::listen_in(pid, PROXY_PORT, Duration::from_secs(3))
        })
        .await
        .unwrap()
        .expect("the test's own listener");
        let mut stderr = parked.child.stderr.take().unwrap();
        let limits = parked.sandbox.limits.clone();
        let error = parked
            .plan
            .admit(
                &mut parked.child,
                &limits,
                &CancellationToken::new(),
                &mut stderr,
            )
            .await
            .err()
            .expect("admission must fail when the listener cannot be opened");
        assert_eq!(error.code, "network_unavailable", "{}", error.message);
        drop(blocker);
        assert_nothing_left(&parked, launcher, Some((pid, ns))).await;
    }

    #[tokio::test]
    async fn a_cancelled_admission_leaves_nothing_and_never_opens_the_gate() {
        let Some(mut parked) = park(true).await else {
            return;
        };
        let launcher = parked.child.id().unwrap();
        let sandbox = sandbox_pid(&parked.dir).await;
        let mut stderr = parked.child.stderr.take().unwrap();
        let limits = parked.sandbox.limits.clone();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let error = parked
            .plan
            .admit(&mut parked.child, &limits, &cancel, &mut stderr)
            .await
            .err()
            .expect("a cancelled admission must fail");
        assert_eq!(error.code, "cancelled");
        assert_nothing_left(&parked, launcher, Some(sandbox)).await;
    }

    #[tokio::test]
    async fn the_token_is_in_no_command_line_and_the_scope_description_is_fixed() {
        // Both crates hosts approved: the run also carries CARGO_HTTP_PROXY (with the token).
        let Some(mut parked) = park_with(Some(&["index.crates.io", "static.crates.io"])).await
        else {
            return;
        };
        assert!(
            !parked.plan.cargo_offline(),
            "the run is meant to carry the cargo proxy"
        );
        let token = parked.plan.network.as_ref().unwrap().token.clone();
        sandbox_pid(&parked.dir).await;
        let procs = std::fs::read_to_string(parked.dir.join("cgroup.procs")).unwrap();
        let mut seen = 0;
        for pid in procs.split_whitespace() {
            let Ok(bytes) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
                continue;
            };
            let text = String::from_utf8_lossy(&bytes);
            // Never print the command line itself: it could contain the token.
            assert!(
                !text.contains(&token),
                "the token is in the command line of {pid}"
            );
            for name in ["HTTPS_PROXY", "CARGO_HTTP_PROXY"] {
                assert!(
                    !text.contains(name),
                    "{name} is in the command line of {pid}"
                );
            }
            seen += 1;
        }
        assert!(seen > 0, "no process of the scope could be inspected");
        let shown = std::process::Command::new("systemctl")
            .args([
                "--user",
                "show",
                &format!("{}.scope", parked.plan.unit),
                "-p",
                "Description",
                "--value",
            ])
            .env("XDG_RUNTIME_DIR", &parked.plan.runtime_dir)
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&shown.stdout).trim(),
            "werkWorker job",
            "{}",
            String::from_utf8_lossy(&shown.stderr)
        );
        // End like a real run: reap the launcher and confirm the scope empty, not only Drop.
        reap(&mut parked.child, Some(&parked.dir)).await;
        let scope = TreeScope {
            dir: parked.dir.clone(),
            samples: std::sync::Mutex::new(Samples::default()),
            net: None,
            gate: None,
        };
        scope
            .teardown()
            .await
            .expect("the scope is confirmed empty");
    }
}
