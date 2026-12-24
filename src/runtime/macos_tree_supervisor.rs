//! The `ww-macos-tree-supervisor` helper of the macOS process-tree backend.
//!
//! One short-lived, single-threaded process per job. The host starts it with `posix_spawn` and a
//! fixed descriptor contract (see `macos_tree_spawn`): 0 job description (JSON, read to EOF
//! within 5 s, at most 1 MiB), 3 control, 4 report, 5 workspace root, 6 cwd, 7 gate, 8/9/10
//! payload stdin/stdout/stderr and 11 `owner.lock`. It starts a session of its own, checks that
//! every descriptor and directory is the object the job description names, forks the final
//! child (process limit, other limits, Mach checks, descriptor cleanup, `setpgid`,
//! `sandbox-exec`), reports `ready`, supervises, tears the whole job down, removes the job's
//! directories after a confirmed teardown and reports `done`. See the design document,
//! sections 3, 5, 6 and 9.
//!
//! The helper never prints. Its standard error is `/dev/null` (or a test file), and nothing
//! here formats the job description: its environment holds the proxy token.
//!
//! # Report (descriptor 4, one JSON object per line)
//!
//! `{"event":"ready","gate_pid":N,"pgid":N,"nproc_limit":N,"nproc_baseline":N}` once the final
//! child has executed `sandbox-exec`. `gate_pid` and `pgid` are the final child's PID and
//! process group. `nproc_limit` is the `RLIMIT_NPROC` the child really got: the user's process
//! count measured in the child right before `setrlimit` (which already includes the payload
//! root) minus one plus the job's budget, clamped to the hard limit, read back after
//! `setrlimit` (the kernel may clamp the soft limit further). The budget counts the root, like
//! Linux `pids.max`: the kernel refuses the (budget + 1)-th member at creation.
//! `nproc_baseline` is that measured count. The headroom `nproc_limit - (nproc_baseline - 1)`
//! is the budget the job really has; the host refuses to open the gate when it is smaller than
//! the requested budget (the user is close to `kern.maxprocperuid` or the hard limit).
//! The host opens the gate; the helper never does.
//!
//! `{"event":"done","reason":R,"cause":C,"status":S,"setup":P,"peak_processes":N,
//! "limit":L,"cleanup_confirmed":B,"dirs_removed":B}` exactly once, last:
//! - `reason`: `exit` (the final child exited, or a limit ended the job, see `limit`),
//!   `cancelled` (control pipe: a byte, or EOF while the host lives), `timed_out`,
//!   `host_lost` (control EOF together with a vanished host, or the host exited),
//!   `workspace_conflict` (root or cwd no longer the same directory), `setup_failed` (see
//!   `setup`), `supervision_failed` (the helper's own event wait failed while the job ran; the
//!   job is ended and cleanup still runs and may be confirmed) and `cleanup_failed`.
//! - `cleanup_confirmed`: two consecutive member scans found nothing and no scan failed and the
//!   job directory, canary and fence still had their identities. Whenever it is `false` the
//!   `reason` is `cleanup_failed` and `cause` carries the reason the job really ended for
//!   (`exit`, `cancelled`, ..., or `scan_failed` when a member scan failed during supervision).
//!   `cause` is `null` otherwise. A limit is `reason` `exit` with its `limit`.
//! - `status`: wait status of the final child, `null` when it was not reaped or never started.
//! - `limit`: `"memory"` (sampled `phys_footprint` of the members above the limit; sampled every
//!   250 ms, every 50 ms while above 75 % of the limit), `"process"` (more live members than
//!   `limits.processes` at a scan: a sampled per-job bound, scanned every 100 ms or with each
//!   memory sample; `RLIMIT_NPROC` stays the hard per-user ceiling, and a short burst between
//!   two scans can exceed the budget), or `"cpu"` (the final child itself was ended by
//!   `SIGXCPU` from `RLIMIT_CPU`; the wait status of a descendant is not observable, so only
//!   the final child is reported). Both memory and process limits are `reason` `exit`.
//! - `setup`: `{"stage":u8,"detail":i32}` of a setup failure (`detail` is an errno where one
//!   exists). Stages: 1 job description unreadable or invalid, 2 session, parent, descriptor or
//!   directory identity check failed, 3 process limit (counting or `setrlimit`), 4 `owner.lock`
//!   unusable, 5 the final child failed before `exec`, 6 `fork` failed, 7..=31 Mach checks.
//! - `peak_processes`: largest member count seen, `null` when no scan ran.
//! - `dirs_removed`: after a confirmed teardown the helper removed `<job>.private` and `<job>`
//!   by literal path (never following links); `false` after a refusal before anything started
//!   and after unconfirmed cleanup, which keep both for the host's recovery. The host's own
//!   `JobDir::remove` must treat "not found" as success.
//!
//! The exit code is 0 only when the `done` line was completely written, otherwise 1.
use super::{
    ProcessLimits,
    macos::{
        Identity, MachSetupError, close_except, raw_write, resolve_mach_symbols, same_object,
        scrub_inherited_mach, setup_mach_failed, verify_host_port, verify_system_task_access,
    },
    macos_tree_membership::{is_member, members},
    macos_tree_profile::nproc_limit,
    macos_tree_spawn::{
        FD_CONTROL, FD_CWD, FD_GATE, FD_JOB, FD_LOCK, FD_REPORT, FD_ROOT, FD_STDERR, FD_STDIN,
        FD_STDOUT,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    ffi::{CString, c_int},
    fs::File,
    io,
    mem::ManuallyDrop,
    os::{
        fd::{FromRawFd, RawFd},
        unix::fs::{FileExt, MetadataExt},
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// Largest accepted job description.
pub(super) const MAX_JOB_BYTES: usize = 1024 * 1024;
/// The host must deliver the whole job description within this time.
const JOB_DEADLINE: Duration = Duration::from_secs(5);
const TICK_MS: i32 = 10;
const SCAN_EVERY: Duration = Duration::from_millis(100);
/// Memory sampling interval while the tree is well below its limit.
const MEMORY_EVERY: Duration = Duration::from_millis(250);
/// Memory sampling interval while the tree's footprint is above 75 % of the limit.
const MEMORY_EVERY_NEAR_LIMIT: Duration = Duration::from_millis(50);
const TEARDOWN_STEP: Duration = Duration::from_millis(20);
const TEARDOWN_LIMIT: Duration = Duration::from_secs(5);
/// Control EOF may arrive a moment before the dying host is reparented or reaped.
const HOST_GRACE: Duration = Duration::from_millis(150);
const EXEC_WAIT_MS: i32 = 5_000;
/// `PROC_RUID_ONLY` of `proc_listpids`: processes by real user ID, the ID `RLIMIT_NPROC` counts.
const PROC_RUID_ONLY: u32 = 5;
const PROC_PIDUNIQIDENTIFIERINFO: c_int = 17;

// Setup stages that are not Mach stages (those are 7..=31, see `MachSetupError`).
/// The job description could not be read or is invalid.
const STAGE_JOB: u8 = 1;
/// Session, parent, descriptor or directory identity check, or host registration failed.
const STAGE_HOST: u8 = 2;
/// Process counting or the process limit failed.
const STAGE_LIMITS: u8 = 3;
/// `owner.lock` unusable.
const STAGE_JOB_DIR: u8 = 4;
/// The final child failed before exec (the stage `macos.rs` uses as well).
const STAGE_CHILD: u8 = 5;
/// `fork` failed.
const STAGE_FORK: u8 = 6;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FileIdentity {
    pub(super) dev: u64,
    pub(super) ino: u64,
}

impl FileIdentity {
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn of(file: &File) -> io::Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }

    fn identity(self) -> Identity {
        Identity {
            device: self.dev as libc::dev_t,
            inode: self.ino,
        }
    }
}

/// The job description the host writes to the helper's standard input. No `Debug`: the
/// environment may hold the proxy token.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct JobDescription {
    /// The host's PID: the helper's parent, watched for exit.
    pub(super) host_pid: i32,
    /// `ProfileParams::sandbox_exec_argv`, starting with the launcher path.
    pub(super) sandbox_exec_argv: Vec<String>,
    /// `KEY=VALUE` entries of the payload.
    pub(super) environment: Vec<String>,
    pub(super) root_path: String,
    pub(super) cwd_path: String,
    pub(super) root_identity: FileIdentity,
    pub(super) cwd_identity: FileIdentity,
    pub(super) limits: ProcessLimits,
    pub(super) canary: String,
    pub(super) fence: String,
    pub(super) job_root: String,
    /// `<job_root>.private`: removed with the job directory after a confirmed teardown.
    pub(super) private_path: String,
    /// Device and inode of the job directory, canary and fence as the host created them.
    pub(super) job_identity: FileIdentity,
    pub(super) canary_identity: FileIdentity,
    pub(super) fence_identity: FileIdentity,
}

/// Why the job ended; the `reason` (and `cause`) of the `done` event.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Reason {
    Exit,
    Cancelled,
    TimedOut,
    HostLost,
    WorkspaceConflict,
    SetupFailed,
    /// The event wait itself failed during supervision (not a setup problem): the job is
    /// ended, its cleanup still runs and can be confirmed.
    SupervisionFailed,
    CleanupFailed,
    /// A member scan failed during supervision: only ever a `cause`.
    ScanFailed,
}

impl Reason {
    fn name(self) -> &'static str {
        match self {
            Self::Exit => "exit",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::HostLost => "host_lost",
            Self::WorkspaceConflict => "workspace_conflict",
            Self::SetupFailed => "setup_failed",
            Self::SupervisionFailed => "supervision_failed",
            Self::CleanupFailed => "cleanup_failed",
            Self::ScanFailed => "scan_failed",
        }
    }
}

/// The final `done` event.
#[derive(Debug)]
struct Outcome {
    reason: Reason,
    cause: Option<Reason>,
    status: Option<i32>,
    setup: Option<(u8, i32)>,
    peak_processes: Option<u64>,
    limit: Option<&'static str>,
    cleanup_confirmed: bool,
    dirs_removed: bool,
}

impl Outcome {
    fn json(&self) -> Value {
        json!({
            "event": "done",
            "reason": self.reason.name(),
            "cause": self.cause.map(Reason::name),
            "status": self.status,
            "setup": self.setup.map(|(stage, detail)| json!({"stage": stage, "detail": detail})),
            "peak_processes": self.peak_processes,
            "limit": self.limit,
            "cleanup_confirmed": self.cleanup_confirmed,
            "dirs_removed": self.dirs_removed,
        })
    }

    /// A failure before any process of the job exists. Nothing is removed: the host owns the
    /// directories, and an identity mismatch means they may not even be the host's.
    fn early(stage: u8, detail: i32) -> Self {
        Self {
            reason: Reason::SetupFailed,
            cause: None,
            status: None,
            setup: Some((stage, detail)),
            peak_processes: None,
            limit: None,
            cleanup_confirmed: true,
            dirs_removed: false,
        }
    }

    /// Unconfirmed cleanup is always `cleanup_failed`; the real reason moves to `cause`.
    fn demoted(mut self) -> Self {
        if !self.cleanup_confirmed && self.reason != Reason::CleanupFailed {
            self.cause = Some(self.reason);
            self.reason = Reason::CleanupFailed;
        }
        self
    }
}

fn errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

/// Write one report line; whether all of it was written.
fn emit(value: &Value) -> bool {
    let mut line = value.to_string().into_bytes();
    line.push(b'\n');
    // A closed report pipe (lost host) must not stop the teardown: SIGPIPE is ignored.
    unsafe { raw_write(FD_REPORT, &line) }
}

/// Read the job description from `fd` until EOF. `None` when it is larger than 1 MiB, not
/// complete within `timeout`, or not valid JSON of the right shape.
fn read_job_from(fd: RawFd, timeout: Duration) -> Option<JobDescription> {
    let deadline = Instant::now() + timeout;
    let mut bytes = Vec::new();
    let mut chunk = vec![0_u8; 64 * 1024];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let mut descriptor = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut descriptor, 1, left.as_millis().min(5_000) as c_int) };
        if ready < 0 && errno() == libc::EINTR {
            continue;
        }
        if ready < 0 || (ready == 0 && Instant::now() >= deadline) {
            return None;
        }
        if ready == 0 {
            continue;
        }
        let read = unsafe { libc::read(fd, chunk.as_mut_ptr().cast(), chunk.len()) };
        if read < 0 && errno() == libc::EINTR {
            continue;
        }
        if read < 0 {
            return None;
        }
        if read == 0 {
            break;
        }
        bytes.extend_from_slice(&chunk[..read as usize]);
        if bytes.len() > MAX_JOB_BYTES {
            return None;
        }
    }
    serde_json::from_slice(&bytes).ok()
}

fn read_job() -> Option<JobDescription> {
    read_job_from(FD_JOB, JOB_DEADLINE)
}

fn c_string(value: &str) -> Option<CString> {
    CString::new(value).ok()
}

fn path_identity(path: &Path) -> Option<FileIdentity> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    (!meta.file_type().is_symlink()).then(|| FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

/// Identity and file type bits of an open descriptor.
fn descriptor_identity(fd: RawFd) -> Option<(FileIdentity, libc::mode_t)> {
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut info) } != 0 {
        return None;
    }
    Some((
        FileIdentity {
            dev: info.st_dev as u64,
            ino: info.st_ino,
        },
        info.st_mode & libc::S_IFMT,
    ))
}

/// Descriptors 5, 6 and 11 and the job directory, canary and fence are the objects the host
/// described. A mismatch means the descriptor contract or the directories were tampered with.
fn host_objects_match(description: &JobDescription) -> bool {
    let directory = |fd: RawFd, expected: FileIdentity| {
        descriptor_identity(fd) == Some((expected, libc::S_IFDIR))
    };
    if !directory(FD_ROOT, description.root_identity)
        || !directory(FD_CWD, description.cwd_identity)
    {
        return false;
    }
    let lock_path = Path::new(&description.job_root).join("owner.lock");
    let lock_matches = match (path_identity(&lock_path), descriptor_identity(FD_LOCK)) {
        (Some(path), Some((fd, kind))) => path == fd && kind == libc::S_IFREG,
        _ => false,
    };
    lock_matches
        && path_identity(Path::new(&description.job_root)) == Some(description.job_identity)
        && path_identity(Path::new(&description.canary)) == Some(description.canary_identity)
        && path_identity(Path::new(&description.fence)) == Some(description.fence_identity)
}

/// Size, in process IDs, of a buffer that holds the user's processes now (with room to grow).
fn user_pid_capacity() -> Option<usize> {
    let uid = unsafe { libc::getuid() };
    let needed = unsafe { libc::proc_listpids(PROC_RUID_ONLY, uid, std::ptr::null_mut(), 0) };
    (needed > 0).then(|| needed as usize / size_of::<libc::pid_t>() * 2 + 1024)
}

/// The `RLIMIT_NPROC` the final child gets: the user's current process count plus the job's
/// budget, never above the hard limit (raising it would fail with `EPERM`).
fn applied_nproc(user_processes: u64, budget: u64, hard: u64) -> u64 {
    nproc_limit(user_processes, budget).min(hard)
}

#[repr(C)]
struct UniqIdentifierInfo {
    uuid: [u8; 16],
    unique_id: u64,
    parent_unique_id: u64,
    reserved: [u64; 3],
}

pub(super) fn unique_id(pid: libc::pid_t) -> Option<u64> {
    let mut info: UniqIdentifierInfo = unsafe { std::mem::zeroed() };
    let size = size_of::<UniqIdentifierInfo>() as c_int;
    let read = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDUNIQIDENTIFIERINFO,
            0,
            std::ptr::addr_of_mut!(info).cast(),
            size,
        )
    };
    (read == size).then_some(info.unique_id)
}

/// `phys_footprint` of a process in bytes; 0 when it cannot be read (it may just have ended).
fn footprint(pid: libc::pid_t) -> u64 {
    let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    let status = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V2,
            std::ptr::addr_of_mut!(info).cast(),
        )
    };
    if status == 0 {
        info.ri_phys_footprint
    } else {
        0
    }
}

/// How the supervisor lists the members of the job. A function pointer so tests inside the
/// crate can inject a failing scan; production always uses `members`.
type Scan = fn(&Path, &Path) -> io::Result<Vec<(libc::pid_t, u64)>>;

/// Everything the supervisor needs after the fork.
struct Job {
    host_pid: libc::pid_t,
    child: libc::pid_t,
    canary: PathBuf,
    fence: PathBuf,
    root_path: CString,
    cwd_path: CString,
    root_identity: Identity,
    cwd_identity: Identity,
    memory_bytes: u64,
    /// `limits.processes`: the most live members the job may have at a scan.
    process_budget: u64,
    timeout: Duration,
    /// Device and inode of the job directory, canary and fence as the host announced them.
    fingerprint: [FileIdentity; 3],
    job_paths: [PathBuf; 3],
    private_path: PathBuf,
    scan_members: Scan,
    /// The final child has exited and is kept as an unreaped zombie.
    child_exited: bool,
    fingerprint_changed: bool,
    peak: u64,
    scanned: bool,
}

impl Job {
    fn fingerprint_intact(&mut self) -> bool {
        let now = [
            path_identity(&self.job_paths[0]),
            path_identity(&self.job_paths[1]),
            path_identity(&self.job_paths[2]),
        ];
        if now != self.fingerprint.map(Some) {
            self.fingerprint_changed = true;
        }
        !self.fingerprint_changed
    }

    fn workspace_intact(&self) -> bool {
        unsafe {
            same_object(&self.root_path, self.root_identity)
                && same_object(&self.cwd_path, self.cwd_identity)
        }
    }

    /// Members of the job, without the unreaped final child once it has exited. A failed scan
    /// is an error, never an empty list.
    fn scan(&mut self) -> io::Result<Vec<(libc::pid_t, u64)>> {
        let mut found = (self.scan_members)(&self.canary, &self.fence)?;
        self.refresh_child();
        if self.child_exited {
            found.retain(|(pid, _)| *pid != self.child);
        }
        self.scanned = true;
        self.peak = self.peak.max(found.len() as u64);
        Ok(found)
    }

    /// `waitid(WNOWAIT)`: observes the exit without reaping, so the PID cannot be reused.
    fn refresh_child(&mut self) -> bool {
        if self.child_exited {
            return true;
        }
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let observed = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.child as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if observed < 0 && errno() == libc::EINTR {
                continue;
            }
            if observed == 0 && unsafe { info.si_pid() } == self.child {
                self.child_exited = true;
            }
            return self.child_exited;
        }
    }

    /// One scan of the job: the live member count and, when `with_memory`, the summed
    /// `phys_footprint` of the members.
    fn sample(&mut self, with_memory: bool) -> io::Result<Sample> {
        let found = self.scan()?;
        let footprint_bytes = with_memory.then(|| {
            found
                .iter()
                .map(|(pid, _)| footprint(*pid))
                .fold(0_u64, u64::saturating_add)
        });
        Ok(Sample {
            processes: found.len() as u64,
            footprint: footprint_bytes,
        })
    }

    fn kill_group(&self) {
        unsafe {
            libc::killpg(self.child, libc::SIGKILL);
            libc::kill(self.child, libc::SIGKILL);
        }
    }

    /// Design 6.3. Returns whether two consecutive scans found no member. Any scan error, or a
    /// changed job directory, canary or fence, means the answer is "not confirmed".
    fn teardown(&mut self) -> bool {
        // One last count first, so a short job reports a peak.
        if self.fingerprint_intact() {
            let _ = self.scan();
        }
        self.kill_group();
        let started = Instant::now();
        let mut empty_scans = 0;
        while started.elapsed() < TEARDOWN_LIMIT {
            // A blind scan proves nothing: keep killing but never confirm.
            let intact = self.fingerprint_intact();
            let found = match self.scan() {
                Ok(found) => found,
                Err(_) => {
                    self.kill_group();
                    return false;
                }
            };
            if found.is_empty() {
                empty_scans += 1;
                if empty_scans >= 2 {
                    return intact;
                }
            } else {
                empty_scans = 0;
                for (pid, unique) in found {
                    unsafe { libc::kill(pid, libc::SIGSTOP) };
                    if is_member(pid, &self.canary, &self.fence) && unique_id(pid) == Some(unique) {
                        unsafe { libc::kill(pid, libc::SIGKILL) };
                    } else {
                        unsafe { libc::kill(pid, libc::SIGCONT) };
                    }
                }
            }
            std::thread::sleep(TEARDOWN_STEP);
        }
        false
    }

    /// After a confirmed teardown: delete `<job>.private` and `<job>` by literal path. Nothing
    /// else, and never through a link: each path must be a real directory (the job directory
    /// also still the one the host announced). The private directory goes first so a stray
    /// `.private` never outlives its root.
    fn remove_directories(&self) -> bool {
        let real_directory = |path: &Path| {
            std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir())
        };
        let gone = |path: &Path| match std::fs::symlink_metadata(path) {
            Err(error) => error.kind() == io::ErrorKind::NotFound,
            Ok(_) => false,
        };
        let private_ok = if real_directory(&self.private_path) {
            std::fs::remove_dir_all(&self.private_path).is_ok()
        } else {
            gone(&self.private_path)
        };
        let root = &self.job_paths[0];
        let root_ok = if real_directory(root) && path_identity(root) == Some(self.fingerprint[0]) {
            std::fs::remove_dir_all(root).is_ok()
        } else {
            gone(root)
        };
        private_ok && root_ok
    }

    /// Reap the final child. Returns the wait status if it could be collected.
    fn reap(&mut self) -> Option<i32> {
        let started = Instant::now();
        loop {
            let mut status = 0;
            let waited = unsafe { libc::waitpid(self.child, &mut status, libc::WNOHANG) };
            if waited == self.child {
                return Some(status);
            }
            if waited < 0 && errno() == libc::EINTR {
                continue;
            }
            if waited < 0 || started.elapsed() > Duration::from_secs(2) {
                return None;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Tear down, reap, and build the final report: directories are removed only after a
    /// confirmed teardown.
    fn finish(&mut self, ended: Ended, setup: Option<(u8, i32)>) -> Outcome {
        let confirmed = self.teardown();
        let status = self.reap();
        let cleanup_confirmed = confirmed && status.is_some() && !ended.unconfirmed;
        let dirs_removed = cleanup_confirmed && self.remove_directories();
        Outcome {
            reason: ended.reason,
            cause: None,
            status,
            setup,
            peak_processes: self.scanned.then_some(self.peak),
            // A limit the loop saw wins; otherwise the final child's own wait status can show
            // that `RLIMIT_CPU` ended it (only for a job that simply exited).
            limit: ended.limit.or_else(|| {
                (ended.reason == Reason::Exit)
                    .then(|| cpu_limit(status))
                    .flatten()
            }),
            cleanup_confirmed,
            dirs_removed,
        }
        .demoted()
    }
}

/// What one scan of the job saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sample {
    /// Live members (without the exited, unreaped final child).
    processes: u64,
    /// Summed `phys_footprint` in bytes; `None` when memory was not sampled.
    footprint: Option<u64>,
}

/// The limit a sample breaks, if any. Memory is judged first: it is the older limit and the
/// more urgent one. The process budget is a sampled per-job bound; `RLIMIT_NPROC` stays the
/// per-user hard ceiling, and a short burst between two scans can exceed the budget.
fn limit_hit(sample: Sample, process_budget: u64, memory_bytes: u64) -> Option<&'static str> {
    if sample.footprint.is_some_and(|bytes| bytes > memory_bytes) {
        Some("memory")
    } else if sample.processes > process_budget {
        Some("process")
    } else {
        None
    }
}

/// How long to wait before the next memory sample: 50 ms while the footprint is above 75 % of
/// the limit (so a fast allocator is caught close to the limit), 250 ms otherwise.
fn memory_interval(footprint: u64, memory_bytes: u64) -> Duration {
    // 4 * footprint > 3 * limit, in 128 bits so no value can overflow.
    if u128::from(footprint) * 4 > u128::from(memory_bytes) * 3 {
        MEMORY_EVERY_NEAR_LIMIT
    } else {
        MEMORY_EVERY
    }
}

/// `limit: "cpu"` when the final child was ended by `SIGXCPU` (`RLIMIT_CPU`). Only the final
/// child's wait status is observable here: the status of a descendant goes to its own parent,
/// so a descendant that dies of `SIGXCPU` is not reported as a CPU limit.
fn cpu_limit(status: Option<i32>) -> Option<&'static str> {
    status
        .is_some_and(|status| libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGXCPU)
        .then_some("cpu")
}

/// What the supervision loop observed.
struct Ended {
    reason: Reason,
    limit: Option<&'static str>,
    /// Cleanup cannot be confirmed whatever the teardown finds (a scan failed).
    unconfirmed: bool,
}

impl Ended {
    fn new(reason: Reason) -> Self {
        Self {
            reason,
            limit: None,
            unconfirmed: false,
        }
    }
}

fn kevent_change(kq: RawFd, ident: usize, filter: i16, fflags: u32) -> io::Result<()> {
    let mut change: libc::kevent = unsafe { std::mem::zeroed() };
    change.ident = ident;
    change.filter = filter;
    change.flags = libc::EV_ADD | libc::EV_ENABLE;
    change.fflags = fflags;
    let status = unsafe { libc::kevent(kq, &change, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
    if status < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Block up to `timeout_ms`; returns `(host exited, control readable)`.
fn wait_events(kq: RawFd, timeout_ms: i32) -> Option<(bool, bool)> {
    let mut events: [libc::kevent; 4] = unsafe { std::mem::zeroed() };
    let timeout = libc::timespec {
        tv_sec: 0,
        tv_nsec: i64::from(timeout_ms) * 1_000_000,
    };
    let count = unsafe { libc::kevent(kq, std::ptr::null(), 0, events.as_mut_ptr(), 4, &timeout) };
    if count < 0 {
        return (errno() == libc::EINTR).then_some((false, false));
    }
    let mut host = false;
    let mut control = false;
    for event in &events[..count as usize] {
        match event.filter {
            libc::EVFILT_PROC => host = true,
            libc::EVFILT_READ => control = true,
            _ => {}
        }
    }
    Some((host, control))
}

/// The control pipe became readable. A byte is an explicit stop. EOF is the same for a host
/// that closed it, but a host that died closes it as well, possibly before it is reparented or
/// reaped: give that a moment to show before calling it a cancellation.
fn control_reason(job: &Job, kq: RawFd, control: RawFd) -> Reason {
    let mut byte = 0_u8;
    loop {
        let read = unsafe { libc::read(control, std::ptr::addr_of_mut!(byte).cast(), 1) };
        if read < 0 && errno() == libc::EINTR {
            continue;
        }
        if read > 0 {
            return Reason::Cancelled;
        }
        break;
    }
    let deadline = Instant::now() + HOST_GRACE;
    loop {
        if unsafe { libc::getppid() } != job.host_pid {
            return Reason::HostLost;
        }
        // The control event stays readable at EOF; only the host event matters here.
        if matches!(wait_events(kq, 0), Some((true, _))) {
            return Reason::HostLost;
        }
        if Instant::now() >= deadline {
            return Reason::Cancelled;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn supervise(job: &mut Job, kq: RawFd) -> Ended {
    supervise_with(job, kq, FD_CONTROL)
}

fn supervise_with(job: &mut Job, kq: RawFd, control_fd: RawFd) -> Ended {
    let start = Instant::now();
    let mut last_scan = start;
    let mut last_memory = start;
    // The sampling interval follows the last footprint: short close to the limit.
    let mut memory_every = MEMORY_EVERY;
    // A failed scan ends the job: cleanup is attempted, never confirmed.
    let blind = || Ended {
        reason: Reason::ScanFailed,
        limit: None,
        unconfirmed: true,
    };
    loop {
        let Some((host_exited, control)) = wait_events(kq, TICK_MS) else {
            return Ended::new(Reason::SupervisionFailed);
        };
        if job.refresh_child() {
            return Ended::new(Reason::Exit);
        }
        if host_exited || unsafe { libc::getppid() } != job.host_pid {
            return Ended::new(Reason::HostLost);
        }
        // The timeout is judged before the control pipe: the host closes the pipe at its own
        // deadline, which can coincide with the job's time limit, and that is a timeout.
        if start.elapsed() >= job.timeout {
            return Ended::new(Reason::TimedOut);
        }
        if control {
            return Ended::new(control_reason(job, kq, control_fd));
        }
        if !job.workspace_intact() {
            return Ended::new(Reason::WorkspaceConflict);
        }
        let now = Instant::now();
        let scan_due = now.duration_since(last_scan) >= SCAN_EVERY;
        let memory_due = now.duration_since(last_memory) >= memory_every;
        if scan_due || memory_due {
            if !job.fingerprint_intact() {
                return Ended::new(Reason::CleanupFailed);
            }
            last_scan = now;
            if memory_due {
                last_memory = now;
            }
            let Ok(sample) = job.sample(memory_due) else {
                return blind();
            };
            if let Some(bytes) = sample.footprint {
                memory_every = memory_interval(bytes, job.memory_bytes);
            }
            if let Some(limit) = limit_hit(sample, job.process_budget, job.memory_bytes) {
                return Ended {
                    reason: Reason::Exit,
                    limit: Some(limit),
                    unconfirmed: false,
                };
            }
        }
    }
}

/// The result of waiting for the final child to exec.
#[derive(Debug, PartialEq, Eq)]
enum Exec {
    Started,
    Failed(u8, i32),
}

/// The setup pipe is close-on-exec: EOF without bytes means `exec` succeeded, five bytes are
/// the failure report of the child (as in `macos.rs`).
fn wait_exec(setup_read: RawFd, timeout_ms: i32) -> Exec {
    let mut descriptor = libc::pollfd {
        fd: setup_read,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_ms) };
        if ready < 0 && errno() == libc::EINTR {
            continue;
        }
        if ready < 0 {
            return Exec::Failed(STAGE_CHILD, errno());
        }
        if ready == 0 {
            return Exec::Failed(STAGE_CHILD, libc::ETIMEDOUT);
        }
        break;
    }
    let mut report = [0_u8; 5];
    loop {
        let read = unsafe { libc::read(setup_read, report.as_mut_ptr().cast(), report.len()) };
        if read < 0 && errno() == libc::EINTR {
            continue;
        }
        return match read {
            0 => Exec::Started,
            5 => Exec::Failed(
                report[0],
                i32::from_ne_bytes(report[1..].try_into().unwrap()),
            ),
            _ => Exec::Failed(STAGE_CHILD, 0),
        };
    }
}

/// The `RLIMIT_NPROC` the child applied and the user's process count it measured for it
/// (`(limit, baseline)`), sent through the close-on-exec pipe before `exec`.
fn read_applied_nproc(fd: RawFd) -> Option<(u64, u64)> {
    let mut bytes = [0_u8; 16];
    let mut have = 0;
    while have < bytes.len() {
        let read = unsafe { libc::read(fd, bytes[have..].as_mut_ptr().cast(), bytes.len() - have) };
        if read < 0 && errno() == libc::EINTR {
            continue;
        }
        if read <= 0 {
            return None;
        }
        have += read as usize;
    }
    let (limit, baseline) = bytes.split_at(8);
    Some((
        u64::from_ne_bytes(limit.try_into().ok()?),
        u64::from_ne_bytes(baseline.try_into().ok()?),
    ))
}

/// The nproc pipe message: the limit in force, then the baseline it was computed from.
fn nproc_message(limit: u64, baseline: u64) -> [u8; 16] {
    let mut bytes = [0_u8; 16];
    bytes[..8].copy_from_slice(&limit.to_ne_bytes());
    bytes[8..].copy_from_slice(&baseline.to_ne_bytes());
    bytes
}

/// Everything the forked child needs, prepared before the fork: after it the child only uses
/// libc calls on this data (no allocation, locks or formatting).
struct ChildPlan {
    executable: CString,
    argv: Vec<*const libc::c_char>,
    envp: Vec<*const libc::c_char>,
    root_path: CString,
    cwd_path: CString,
    root_identity: Identity,
    cwd_identity: Identity,
    /// CPU, file size, open files, core: everything but the process limit.
    limits: [(c_int, u64); 4],
    descriptors: Vec<libc::proc_fdinfo>,
    /// Room for the process list of `proc_listpids`.
    pids: Vec<libc::pid_t>,
    uid: libc::uid_t,
    budget: u64,
    nproc_write: RawFd,
}

unsafe fn reset_signals() {
    let mut empty: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut empty);
        libc::sigprocmask(libc::SIG_SETMASK, &empty, std::ptr::null_mut());
        for signal in 1..32 {
            if signal != libc::SIGKILL && signal != libc::SIGSTOP {
                libc::signal(signal, libc::SIG_DFL);
            }
        }
    }
}

/// Five-byte failure report on the setup pipe and `_exit(125)`, as in `macos.rs`.
unsafe fn fail(fd: RawFd, stage: u8, detail: i32) -> ! {
    unsafe { setup_mach_failed(fd, MachSetupError { stage, detail }) }
}

/// The errno of the failed call, read before anything else can change it.
unsafe fn fail_errno(fd: RawFd, stage: u8) -> ! {
    let detail = unsafe { *libc::__error() };
    unsafe { fail(fd, stage, detail) }
}

/// Design 6.4: count the user's processes now, add the budget, clamp to the hard limit, apply
/// and report the applied value and the count on the pipe to the supervisor.
unsafe fn apply_nproc(plan: &mut ChildPlan, setup_write: RawFd) {
    unsafe {
        let capacity = std::mem::size_of_val(plan.pids.as_slice()) as c_int;
        let written = libc::proc_listpids(
            PROC_RUID_ONLY,
            plan.uid,
            plan.pids.as_mut_ptr().cast(),
            capacity,
        );
        if written <= 0 {
            fail_errno(setup_write, STAGE_LIMITS)
        }
        if written >= capacity {
            // The list may be cut short: a count that is too low would be a limit too tight.
            fail(setup_write, STAGE_LIMITS, libc::ENOMEM)
        }
        let count = plan.pids[..written as usize / size_of::<libc::pid_t>()]
            .iter()
            .filter(|pid| **pid > 0)
            .count() as u64;
        let mut hard: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NPROC, &mut hard) != 0 {
            fail_errno(setup_write, STAGE_LIMITS)
        }
        let applied = applied_nproc(count, plan.budget, hard.rlim_max);
        let limit = libc::rlimit {
            rlim_cur: applied,
            rlim_max: applied,
        };
        if libc::setrlimit(libc::RLIMIT_NPROC, &limit) != 0 {
            fail_errno(setup_write, STAGE_LIMITS)
        }
        // The kernel may clamp the soft limit further (`kern.maxprocperuid`): report what is
        // really in force, read back.
        let mut effective: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NPROC, &mut effective) != 0 {
            fail_errno(setup_write, STAGE_LIMITS)
        }
        if !raw_write(plan.nproc_write, &nproc_message(effective.rlim_cur, count)) {
            fail_errno(setup_write, STAGE_LIMITS)
        }
    }
}

/// The final child between `fork` and `execve`. Any failure is a five-byte report on the setup
/// pipe and `_exit(125)`, exactly like `macos.rs`, with the errno as detail where there is one.
unsafe fn final_child(plan: &mut ChildPlan, setup_write: RawFd) -> ! {
    unsafe {
        reset_signals();
        if libc::fchdir(FD_CWD) != 0
            || libc::dup2(FD_STDIN, 0) < 0
            || libc::dup2(FD_STDOUT, 1) < 0
            || libc::dup2(FD_STDERR, 2) < 0
            || libc::dup2(FD_GATE, 3) < 0
        {
            fail_errno(setup_write, STAGE_CHILD)
        }
        if !same_object(&plan.root_path, plan.root_identity)
            || !same_object(&plan.cwd_path, plan.cwd_identity)
        {
            fail(setup_write, STAGE_CHILD, libc::ESTALE)
        }
        apply_nproc(plan, setup_write);
        for (resource, value) in plan.limits {
            let limit = libc::rlimit {
                rlim_cur: value,
                rlim_max: value,
            };
            if libc::setrlimit(resource, &limit) != 0 {
                fail_errno(setup_write, STAGE_CHILD)
            }
        }
        for operation in [
            verify_host_port,
            verify_system_task_access,
            scrub_inherited_mach,
        ] {
            if let Err(error) = operation() {
                setup_mach_failed(setup_write, error)
            }
        }
        if !close_except(&mut plan.descriptors, &[0, 1, 2, 3, setup_write]) {
            fail(setup_write, STAGE_CHILD, libc::EBADF)
        }
        if libc::setpgid(0, 0) != 0 {
            fail_errno(setup_write, STAGE_CHILD)
        }
        libc::execve(
            plan.executable.as_ptr(),
            plan.argv.as_ptr(),
            plan.envp.as_ptr(),
        );
        fail_errno(setup_write, STAGE_CHILD)
    }
}

/// `(read, write)` of a close-on-exec pipe above descriptor 20, clear of the contract numbers.
fn private_pipe() -> Option<(RawFd, RawFd)> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    let copy = |fd: RawFd| unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 20) };
    let (read, write) = (copy(fds[0]), copy(fds[1]));
    unsafe {
        libc::close(fds[0]);
        libc::close(fds[1]);
    }
    if read < 0 || write < 0 {
        unsafe {
            libc::close(read);
            libc::close(write);
        }
        return None;
    }
    Some((read, write))
}

/// Record this helper's PID and `p_uniqueid` in `owner.lock` and make sure the lock is held.
fn claim_lock() -> bool {
    let lock = ManuallyDrop::new(unsafe { File::from_raw_fd(FD_LOCK) });
    // The host holds the same open file description: this succeeds exactly when it is locked
    // by us or by it, and fails when the lock belongs to somebody else.
    if unsafe { libc::flock(FD_LOCK, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return false;
    }
    let pid = std::process::id();
    let unique = unique_id(pid as libc::pid_t).unwrap_or(0);
    let text = format!("{pid} {unique}\n");
    lock.set_len(0).is_ok() && lock.write_all_at(text.as_bytes(), 0).is_ok()
}

fn run(description: JobDescription) -> Outcome {
    let early = Outcome::early;
    unsafe {
        // The Rust runtime ignores SIGPIPE; keep it explicit, the report reader may be gone.
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        if libc::setsid() < 0 {
            return early(STAGE_HOST, errno());
        }
    }
    if description.host_pid <= 1 || unsafe { libc::getppid() } != description.host_pid {
        return early(STAGE_HOST, 0);
    }
    let limits = &description.limits;
    if limits.timeout_ms == 0
        || limits.timeout_ms > i64::MAX as u64 / 1_000_000
        || limits.memory_bytes == 0
        || limits.cpu_seconds == 0
        || limits.cpu_seconds >= libc::RLIM_INFINITY
        || limits.processes == 0
        || description.sandbox_exec_argv.is_empty()
    {
        return early(STAGE_JOB, 0);
    }
    if !host_objects_match(&description) {
        return early(STAGE_HOST, libc::ESTALE);
    }

    let kq = unsafe { libc::kqueue() };
    if kq < 0 {
        return early(STAGE_HOST, errno());
    }
    unsafe { libc::fcntl(kq, libc::F_SETFD, libc::FD_CLOEXEC) };
    if let Err(error) = kevent_change(
        kq,
        description.host_pid as usize,
        libc::EVFILT_PROC,
        libc::NOTE_EXIT,
    ) {
        // The host is already gone: nothing was started.
        let mut outcome = early(STAGE_HOST, error.raw_os_error().unwrap_or(0));
        if error.raw_os_error() == Some(libc::ESRCH) {
            outcome.reason = Reason::HostLost;
            outcome.setup = None;
        }
        return outcome;
    }
    if kevent_change(kq, FD_CONTROL as usize, libc::EVFILT_READ, 0).is_err() {
        return early(STAGE_HOST, errno());
    }

    let job_paths = [
        PathBuf::from(&description.job_root),
        PathBuf::from(&description.canary),
        PathBuf::from(&description.fence),
    ];
    let fingerprint = [
        description.job_identity,
        description.canary_identity,
        description.fence_identity,
    ];
    if !claim_lock() {
        return early(STAGE_JOB_DIR, errno());
    }

    let Some(pid_capacity) = user_pid_capacity() else {
        return early(STAGE_LIMITS, errno());
    };

    let (Some(executable), Some(root_path), Some(cwd_path)) = (
        c_string(&description.sandbox_exec_argv[0]),
        c_string(&description.root_path),
        c_string(&description.cwd_path),
    ) else {
        return early(STAGE_JOB, 0);
    };
    let argv: Option<Vec<CString>> = description
        .sandbox_exec_argv
        .iter()
        .map(|arg| c_string(arg))
        .collect();
    let envp: Option<Vec<CString>> = description
        .environment
        .iter()
        .map(|entry| c_string(entry))
        .collect();
    let (Some(argv), Some(envp)) = (argv, envp) else {
        return early(STAGE_JOB, 0);
    };
    let plan_argv: Vec<*const libc::c_char> = argv
        .iter()
        .map(|arg| arg.as_ptr())
        .chain([std::ptr::null()])
        .collect();
    let plan_envp: Vec<*const libc::c_char> = envp
        .iter()
        .map(|entry| entry.as_ptr())
        .chain([std::ptr::null()])
        .collect();
    let mut descriptors: Vec<libc::proc_fdinfo> =
        (0..65_536).map(|_| unsafe { std::mem::zeroed() }).collect();
    // Resolve the libproc symbol before the fork and reject an unavailable query.
    let listed = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDLISTFDS,
            0,
            descriptors.as_mut_ptr().cast(),
            std::mem::size_of_val(descriptors.as_slice()) as c_int,
        )
    };
    if listed <= 0 || listed as usize >= std::mem::size_of_val(descriptors.as_slice()) {
        return early(STAGE_CHILD, errno());
    }
    resolve_mach_symbols();
    // Both pipes are close-on-exec: EOF without bytes on the setup pipe means `exec` worked.
    let (Some((setup_read, setup_write)), Some((nproc_read, nproc_write))) =
        (private_pipe(), private_pipe())
    else {
        return early(STAGE_CHILD, errno());
    };
    let mut plan = ChildPlan {
        executable,
        argv: plan_argv,
        envp: plan_envp,
        root_path: root_path.clone(),
        cwd_path: cwd_path.clone(),
        root_identity: description.root_identity.identity(),
        cwd_identity: description.cwd_identity.identity(),
        limits: [
            (libc::RLIMIT_CPU, limits.cpu_seconds),
            (libc::RLIMIT_FSIZE, 1024 * 1024 * 1024),
            (libc::RLIMIT_NOFILE, 1024),
            (libc::RLIMIT_CORE, 0),
        ],
        descriptors,
        pids: vec![0; pid_capacity],
        uid: unsafe { libc::getuid() },
        budget: limits.processes,
        nproc_write,
    };
    // The helper itself checks the host port before forking, as the single-process supervisor.
    if let Err(MachSetupError { stage, detail }) = unsafe { verify_host_port() } {
        return early(stage, detail);
    }
    if !unsafe {
        same_object(&root_path, plan.root_identity) && same_object(&cwd_path, plan.cwd_identity)
    } {
        return early(STAGE_JOB, libc::ESTALE);
    }

    // SAFETY: the helper is single-threaded; the child runs only libc calls on `plan`.
    let child = unsafe { libc::fork() };
    if child < 0 {
        let error = errno();
        unsafe {
            libc::close(setup_read);
            libc::close(setup_write);
            libc::close(nproc_read);
            libc::close(nproc_write);
        }
        return early(STAGE_FORK, error);
    }
    if child == 0 {
        unsafe {
            libc::close(setup_read);
            libc::close(nproc_read);
            final_child(&mut plan, setup_write)
        }
    }
    unsafe {
        libc::close(setup_write);
        libc::close(nproc_write);
    }
    plan.nproc_write = -1;
    let mut job = Job {
        host_pid: description.host_pid,
        child,
        canary: job_paths[1].clone(),
        fence: job_paths[2].clone(),
        root_path,
        cwd_path,
        root_identity: plan.root_identity,
        cwd_identity: plan.cwd_identity,
        memory_bytes: limits.memory_bytes,
        process_budget: limits.processes,
        timeout: Duration::from_millis(limits.timeout_ms),
        fingerprint,
        job_paths,
        private_path: PathBuf::from(&description.private_path),
        scan_members: members,
        child_exited: false,
        fingerprint_changed: false,
        peak: 0,
        scanned: false,
    };
    let close_pipes = || unsafe {
        libc::close(setup_read);
        libc::close(nproc_read);
    };
    // Close everything the helper does not use: the root/cwd/gate/payload descriptors would
    // otherwise keep the gate and the payload pipes open past the host's intent.
    if !unsafe {
        close_except(
            &mut plan.descriptors,
            &[
                0, 1, 2, FD_CONTROL, FD_REPORT, FD_LOCK, kq, setup_read, nproc_read,
            ],
        )
    } {
        unsafe { libc::kill(child, libc::SIGKILL) };
        let outcome = job.finish(Ended::new(Reason::SetupFailed), Some((STAGE_CHILD, 0)));
        close_pipes();
        return outcome;
    }
    drop(plan);

    let started = match wait_exec(setup_read, EXEC_WAIT_MS) {
        Exec::Started => read_applied_nproc(nproc_read).ok_or((STAGE_LIMITS, 0)),
        Exec::Failed(stage, detail) => Err((stage, detail)),
    };
    let outcome = match started {
        Ok((applied, baseline)) => {
            emit(&json!({
                "event": "ready", "gate_pid": child, "pgid": child, "nproc_limit": applied,
                "nproc_baseline": baseline,
            }));
            let ended = supervise(&mut job, kq);
            job.finish(ended, None)
        }
        Err(setup) => {
            let mut outcome = job.finish(Ended::new(Reason::SetupFailed), Some(setup));
            // The status of a child that failed to start is not a result of the payload.
            outcome.status = None;
            outcome
        }
    };
    close_pipes();
    outcome
}

/// Entry point of the helper binary: returns the process exit code (0 once the report is
/// completely written, 1 when it could not be).
#[doc(hidden)]
pub fn macos_tree_supervisor_main() -> i32 {
    let outcome = match read_job() {
        Some(description) => run(description),
        None => Outcome::early(STAGE_JOB, 0),
    };
    if emit(&outcome.json()) { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn description() -> Value {
        json!({
            "host_pid": 12345,
            "sandbox_exec_argv": ["/usr/bin/sandbox-exec", "-p", "(version 1)"],
            "environment": ["A=b"],
            "root_path": "/tmp/ws", "cwd_path": "/tmp/ws",
            "root_identity": {"dev": 1, "ino": 2}, "cwd_identity": {"dev": 1, "ino": 3},
            "limits": {"timeout_ms": 1000, "memory_bytes": 1024, "cpu_seconds": 5,
                       "processes": 10, "output_bytes": 100},
            "canary": "/tmp/j/canary", "fence": "/tmp/j/.ww-fence", "job_root": "/tmp/j",
            "private_path": "/tmp/j.private",
            "job_identity": {"dev": 1, "ino": 10}, "canary_identity": {"dev": 1, "ino": 11},
            "fence_identity": {"dev": 1, "ino": 12},
        })
    }

    #[test]
    fn job_description_round_trips_and_rejects_unknown_fields() {
        let parsed: JobDescription = serde_json::from_value(description()).unwrap();
        assert_eq!(parsed.host_pid, 12345);
        assert_eq!(parsed.root_identity, FileIdentity { dev: 1, ino: 2 });
        assert_eq!(parsed.limits.processes, 10);
        let again = serde_json::to_value(&parsed).unwrap();
        assert_eq!(again["environment"], json!(["A=b"]));
        assert_eq!(parsed.private_path, "/tmp/j.private");
        assert_eq!(parsed.fence_identity, FileIdentity { dev: 1, ino: 12 });
        let mut extra = description();
        extra["surprise"] = json!(1);
        assert!(serde_json::from_value::<JobDescription>(extra).is_err());
        let mut nested = description();
        nested["root_identity"]["extra"] = json!(1);
        assert!(serde_json::from_value::<JobDescription>(nested).is_err());
        for name in [
            "fence",
            "private_path",
            "job_identity",
            "canary_identity",
            "fence_identity",
        ] {
            let mut missing = description();
            missing.as_object_mut().unwrap().remove(name);
            assert!(
                serde_json::from_value::<JobDescription>(missing).is_err(),
                "{name} must be required"
            );
        }
    }

    #[test]
    fn done_event_has_the_documented_shape() {
        let done = Outcome {
            reason: Reason::TimedOut,
            cause: None,
            status: Some(9),
            setup: None,
            peak_processes: Some(3),
            limit: Some("memory"),
            cleanup_confirmed: true,
            dirs_removed: true,
        }
        .json();
        assert_eq!(
            done,
            json!({"event": "done", "reason": "timed_out", "cause": null, "status": 9,
                   "setup": null, "peak_processes": 3, "limit": "memory",
                   "cleanup_confirmed": true, "dirs_removed": true})
        );
        let early = Outcome::early(7, -5).json();
        assert_eq!(early["reason"], "setup_failed");
        assert_eq!(early["cause"], Value::Null);
        assert_eq!(early["status"], Value::Null);
        assert_eq!(early["setup"], json!({"stage": 7, "detail": -5}));
        assert_eq!(early["peak_processes"], Value::Null);
        assert_eq!(early["limit"], Value::Null);
        assert_eq!(early["cleanup_confirmed"], true);
        assert_eq!(early["dirs_removed"], false);
    }

    fn outcome(reason: Reason, cleanup_confirmed: bool) -> Outcome {
        Outcome {
            reason,
            cause: None,
            status: Some(0),
            setup: None,
            peak_processes: None,
            limit: None,
            cleanup_confirmed,
            dirs_removed: false,
        }
    }

    #[test]
    fn unconfirmed_cleanup_is_cleanup_failed_with_the_original_reason_as_cause() {
        for reason in [
            Reason::Exit,
            Reason::Cancelled,
            Reason::TimedOut,
            Reason::HostLost,
            Reason::WorkspaceConflict,
            Reason::SetupFailed,
            Reason::SupervisionFailed,
            Reason::ScanFailed,
        ] {
            let demoted = outcome(reason, false).demoted();
            assert_eq!(demoted.reason, Reason::CleanupFailed);
            assert_eq!(demoted.cause, Some(reason));
            let json = demoted.json();
            assert_eq!(json["reason"], "cleanup_failed");
            assert_eq!(json["cause"], reason.name());
        }
        // Confirmed cleanup keeps its reason; a reason that already is `cleanup_failed` has no
        // other cause.
        let kept = outcome(Reason::Cancelled, true).demoted();
        assert_eq!((kept.reason, kept.cause), (Reason::Cancelled, None));
        let same = outcome(Reason::CleanupFailed, false).demoted();
        assert_eq!((same.reason, same.cause), (Reason::CleanupFailed, None));
    }

    #[test]
    fn reason_names_are_the_contract_strings() {
        let names: Vec<_> = [
            Reason::Exit,
            Reason::Cancelled,
            Reason::TimedOut,
            Reason::HostLost,
            Reason::WorkspaceConflict,
            Reason::SetupFailed,
            Reason::SupervisionFailed,
            Reason::CleanupFailed,
            Reason::ScanFailed,
        ]
        .map(Reason::name)
        .to_vec();
        assert_eq!(
            names,
            [
                "exit",
                "cancelled",
                "timed_out",
                "host_lost",
                "workspace_conflict",
                "setup_failed",
                "supervision_failed",
                "cleanup_failed",
                "scan_failed"
            ]
        );
    }

    #[test]
    fn process_probes_see_this_process() {
        assert!(user_pid_capacity().unwrap() >= 1024);
        let me = std::process::id() as libc::pid_t;
        assert!(unique_id(me).is_some());
        assert!(footprint(me) > 0);
        assert_eq!(footprint(0x7fff_fff0), 0);
    }

    fn pipe_pair() -> (RawFd, RawFd) {
        private_pipe().unwrap()
    }

    #[test]
    fn exec_wait_distinguishes_eof_report_and_silence() {
        // EOF without bytes: exec succeeded. The wait is generous on purpose: on macOS
        // `pipe` has no CLOEXEC variant, so between `pipe` and `F_DUPFD_CLOEXEC` a concurrent
        // `Command::spawn` in another test thread (the real sandbox tests) can inherit the
        // write end, and EOF then arrives only when that child exits. The silence case below
        // keeps its short wait: it is meant to time out.
        let (read, write) = pipe_pair();
        unsafe { libc::close(write) };
        assert_eq!(wait_exec(read, 15_000), Exec::Started);
        unsafe { libc::close(read) };

        // A five-byte report is a setup failure with that stage and detail.
        let (read, write) = pipe_pair();
        let mut report = [0_u8; 5];
        report[0] = 21;
        report[1..].copy_from_slice(&(-7_i32).to_ne_bytes());
        assert!(unsafe { raw_write(write, &report) });
        unsafe { libc::close(write) };
        assert_eq!(wait_exec(read, 1000), Exec::Failed(21, -7));
        unsafe { libc::close(read) };

        // A writer that never writes nor closes: timeout, never "started".
        let (read, write) = pipe_pair();
        assert_eq!(
            wait_exec(read, 50),
            Exec::Failed(STAGE_CHILD, libc::ETIMEDOUT)
        );
        unsafe {
            libc::close(read);
            libc::close(write);
        }
    }

    #[test]
    fn path_identity_follows_neither_links_nor_missing_paths() {
        let dir = std::env::temp_dir().join(format!("ww-sup-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("f");
        std::fs::write(&file, b"").unwrap();
        let link = dir.join("l");
        std::os::unix::fs::symlink(&file, &link).unwrap();
        assert!(path_identity(&file).is_some());
        assert_eq!(
            path_identity(&dir).unwrap(),
            FileIdentity::of(&File::open(&dir).unwrap()).unwrap()
        );
        assert!(path_identity(&link).is_none());
        assert!(path_identity(&dir.join("missing")).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nul_bytes_are_rejected_in_c_strings() {
        assert!(c_string("a\0b").is_none());
        assert!(c_string("ok").is_some());
    }

    #[test]
    fn applied_nproc_adds_the_budget_and_never_exceeds_the_hard_limit() {
        assert_eq!(applied_nproc(300, 128, 10_000), 427);
        assert_eq!(applied_nproc(300, 128, 400), 400);
        assert_eq!(
            applied_nproc(u64::MAX, 5, libc::RLIM_INFINITY),
            libc::RLIM_INFINITY
        );
        assert_eq!(applied_nproc(0, 0, 10), 1);
    }

    fn pipe_with(bytes: Vec<u8>, keep_open: bool) -> (RawFd, std::thread::JoinHandle<()>) {
        let mut fds = [-1; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        let (read, write) = (fds[0], fds[1]);
        let writer = std::thread::spawn(move || {
            let mut file = unsafe { File::from_raw_fd(write) };
            // The reader may stop early (oversize): the write then fails, which is fine.
            let _ = io::Write::write_all(&mut file, &bytes);
            if keep_open {
                std::thread::sleep(Duration::from_millis(600));
            }
        });
        (read, writer)
    }

    #[test]
    fn read_job_accepts_a_valid_description_and_refuses_everything_else() {
        let valid = serde_json::to_vec(&description()).unwrap();
        let (read, writer) = pipe_with(valid, false);
        assert!(read_job_from(read, Duration::from_secs(5)).is_some());
        writer.join().unwrap();
        unsafe { libc::close(read) };

        // Oversize: more than 1 MiB of otherwise plausible JSON.
        let mut big = br#"{"host_pid":1,"x":""#.to_vec();
        big.resize(MAX_JOB_BYTES + 10, b'a');
        let (read, writer) = pipe_with(big, false);
        assert!(read_job_from(read, Duration::from_secs(5)).is_none());
        unsafe { libc::close(read) };
        writer.join().unwrap();

        for bad in [b"not json".to_vec(), b"{}".to_vec(), Vec::new()] {
            let (read, writer) = pipe_with(bad, false);
            assert!(read_job_from(read, Duration::from_secs(5)).is_none());
            writer.join().unwrap();
            unsafe { libc::close(read) };
        }
    }

    #[test]
    fn read_job_gives_up_at_the_deadline_when_the_pipe_never_ends() {
        let (read, writer) = pipe_with(b"{\"host_pid\":".to_vec(), true);
        let started = Instant::now();
        assert!(read_job_from(read, Duration::from_millis(200)).is_none());
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(190) && waited < Duration::from_millis(560),
            "{waited:?}"
        );
        writer.join().unwrap();
        unsafe { libc::close(read) };
    }

    fn healthy_scan(_: &Path, _: &Path) -> io::Result<Vec<(libc::pid_t, u64)>> {
        Ok(Vec::new())
    }

    fn failing_scan(_: &Path, _: &Path) -> io::Result<Vec<(libc::pid_t, u64)>> {
        Err(io::Error::other("injected scan failure"))
    }

    /// Healthy for the first two scans, then failing.
    fn failing_after_two(_: &Path, _: &Path) -> io::Result<Vec<(libc::pid_t, u64)>> {
        static CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        if CALLS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < 2 {
            Ok(Vec::new())
        } else {
            Err(io::Error::other("injected scan failure"))
        }
    }

    /// A job over a throwaway directory with a real child (`sleep`) standing in for the final
    /// child, whose scan can be replaced.
    struct Fixture {
        dir: PathBuf,
        job: Job,
        _sleeper: std::process::Child,
    }

    impl Fixture {
        fn new(scan: Scan) -> Self {
            let dir = std::env::temp_dir().join(format!("ww-sup-job-{}", uuid::Uuid::new_v4()));
            let root = dir.join("job");
            let private = dir.join("job.private");
            let workspace = dir.join("ws");
            for path in [&dir, &root, &private, &workspace] {
                std::fs::create_dir_all(path).unwrap();
            }
            std::fs::write(private.join("scratch"), b"x").unwrap();
            let canary = root.join("canary");
            let fence = root.join(".ww-fence");
            std::fs::write(&canary, b"").unwrap();
            std::fs::write(&fence, b"").unwrap();
            let sleeper = std::process::Command::new("/bin/sleep")
                .arg("300")
                .spawn()
                .unwrap();
            let workspace_identity = FileIdentity::of(&File::open(&workspace).unwrap()).unwrap();
            let path = |path: &Path| path_identity(path).unwrap();
            let job = Job {
                host_pid: unsafe { libc::getppid() },
                child: sleeper.id() as libc::pid_t,
                canary: canary.clone(),
                fence: fence.clone(),
                root_path: c_string(workspace.to_str().unwrap()).unwrap(),
                cwd_path: c_string(workspace.to_str().unwrap()).unwrap(),
                root_identity: workspace_identity.identity(),
                cwd_identity: workspace_identity.identity(),
                memory_bytes: u64::MAX,
                process_budget: u64::MAX,
                timeout: Duration::from_secs(300),
                fingerprint: [path(&root), path(&canary), path(&fence)],
                job_paths: [root, canary, fence],
                private_path: private,
                scan_members: scan,
                child_exited: false,
                fingerprint_changed: false,
                peak: 0,
                scanned: false,
            };
            Self {
                dir,
                job,
                _sleeper: sleeper,
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            // Signal only a child that is still unreaped: a reaped PID may belong to another
            // process by now. `try_wait` fails (`ECHILD`) when the job already reaped it.
            if matches!(self._sleeper.try_wait(), Ok(None)) {
                unsafe { libc::kill(self.job.child, libc::SIGKILL) };
                let _ = self._sleeper.wait();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Five fabricated members. The PIDs are above any possible process ID (`kern.maxproc` is
    /// far below `i32::MAX - 5`): they must never be signalled, so no teardown may be run on a
    /// job that uses this scan (the tests end the job in the supervision loop only).
    fn five_members_scan(_: &Path, _: &Path) -> io::Result<Vec<(libc::pid_t, u64)>> {
        Ok((1..=5).map(|n| (libc::pid_t::MAX - n, n as u64)).collect())
    }

    #[test]
    fn the_memory_sampling_interval_follows_the_footprint() {
        let limit = 1000;
        assert_eq!(memory_interval(0, limit), MEMORY_EVERY);
        assert_eq!(memory_interval(750, limit), MEMORY_EVERY);
        assert_eq!(memory_interval(751, limit), MEMORY_EVERY_NEAR_LIMIT);
        assert_eq!(memory_interval(5000, limit), MEMORY_EVERY_NEAR_LIMIT);
        // No overflow at the extremes.
        assert_eq!(memory_interval(u64::MAX, u64::MAX), MEMORY_EVERY_NEAR_LIMIT);
        assert_eq!(
            memory_interval(u64::MAX, u64::MAX / 2),
            MEMORY_EVERY_NEAR_LIMIT
        );
        assert_eq!(memory_interval(1, u64::MAX), MEMORY_EVERY);
        assert_eq!(MEMORY_EVERY, Duration::from_millis(250));
        assert_eq!(MEMORY_EVERY_NEAR_LIMIT, Duration::from_millis(50));
    }

    #[test]
    fn limit_hit_names_memory_before_process_and_needs_a_real_excess() {
        let sample = |processes, footprint| Sample {
            processes,
            footprint,
        };
        assert_eq!(limit_hit(sample(10, Some(100)), 10, 100), None);
        assert_eq!(limit_hit(sample(11, Some(100)), 10, 100), Some("process"));
        assert_eq!(limit_hit(sample(10, Some(101)), 10, 100), Some("memory"));
        assert_eq!(limit_hit(sample(11, Some(101)), 10, 100), Some("memory"));
        // A scan without a memory sample cannot break the memory limit.
        assert_eq!(limit_hit(sample(10, None), 10, 100), None);
        assert_eq!(limit_hit(sample(11, None), 10, 100), Some("process"));
    }

    #[test]
    fn only_sigxcpu_of_the_final_child_is_a_cpu_limit() {
        let signalled = |signal: c_int| Some(signal);
        assert_eq!(cpu_limit(signalled(libc::SIGXCPU)), Some("cpu"));
        assert_eq!(cpu_limit(signalled(libc::SIGKILL)), None);
        assert_eq!(cpu_limit(Some(0)), None);
        // A normal exit with the code 128 + SIGXCPU is the payload's own choice, not a signal.
        assert_eq!(cpu_limit(Some((128 + libc::SIGXCPU) << 8)), None);
        assert_eq!(cpu_limit(None), None);
    }

    #[test]
    fn the_nproc_message_carries_limit_and_baseline() {
        let message = nproc_message(428, 300);
        let (read, write) = pipe_pair();
        assert!(unsafe { raw_write(write, &message) });
        unsafe { libc::close(write) };
        assert_eq!(read_applied_nproc(read), Some((428, 300)));
        // A short message is no message.
        unsafe { libc::close(read) };
        let (read, write) = pipe_pair();
        assert!(unsafe { raw_write(write, &message[..8]) });
        unsafe { libc::close(write) };
        assert_eq!(read_applied_nproc(read), None);
        unsafe { libc::close(read) };
    }

    #[test]
    fn more_live_members_than_the_budget_end_the_job_with_the_process_limit() {
        let mut fixture = Fixture::new(five_members_scan);
        fixture.job.process_budget = 4;
        // A hung loop must fail the test, not stall it.
        fixture.job.timeout = Duration::from_secs(3);
        let kq = unsafe { libc::kqueue() };
        let ended = supervise(&mut fixture.job, kq);
        unsafe { libc::close(kq) };
        assert_eq!(ended.reason, Reason::Exit);
        assert_eq!(ended.limit, Some("process"));
        assert!(!ended.unconfirmed);
    }

    #[test]
    fn an_expired_timeout_wins_over_a_closed_control_pipe() {
        // The host closes the control pipe at its own deadline, which may coincide with the
        // job's time limit: the job then reports the timeout, not a cancellation.
        let mut fixture = Fixture::new(healthy_scan);
        fixture.job.timeout = Duration::ZERO;
        let (read, write) = pipe_pair();
        unsafe { libc::close(write) };
        let kq = unsafe { libc::kqueue() };
        assert!(kevent_change(kq, read as usize, libc::EVFILT_READ, 0).is_ok());
        let ended = supervise_with(&mut fixture.job, kq, read);
        unsafe {
            libc::close(kq);
            libc::close(read);
        }
        assert_eq!(ended.reason, Reason::TimedOut);
    }

    #[test]
    fn members_within_the_budget_do_not_end_the_job() {
        let mut fixture = Fixture::new(five_members_scan);
        fixture.job.process_budget = 5;
        fixture.job.timeout = Duration::from_millis(400);
        let kq = unsafe { libc::kqueue() };
        let ended = supervise(&mut fixture.job, kq);
        unsafe { libc::close(kq) };
        assert_eq!(ended.reason, Reason::TimedOut);
        assert_eq!(ended.limit, None);
    }

    #[test]
    fn a_final_child_ended_by_sigxcpu_is_reported_as_the_cpu_limit() {
        let mut fixture = Fixture::new(healthy_scan);
        unsafe { libc::kill(fixture.job.child, libc::SIGXCPU) };
        // Wait until the exit is observable (without reaping), so that the SIGKILL of the
        // teardown cannot win against the signal that is already pending.
        let started = Instant::now();
        loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    fixture.job.child as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if rc == 0 && unsafe { info.si_pid() } == fixture.job.child {
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "child did not end"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let done = fixture.job.finish(Ended::new(Reason::Exit), None);
        assert_eq!(done.limit, Some("cpu"), "{done:?}");
        assert_eq!(done.json()["limit"], "cpu");
        // A job ended by something else (here a cancellation) is no CPU limit.
        let mut other = Fixture::new(healthy_scan);
        let done = other.job.finish(Ended::new(Reason::Cancelled), None);
        assert_eq!(done.limit, None);
    }

    #[test]
    fn teardown_confirms_after_two_healthy_empty_scans() {
        let mut fixture = Fixture::new(healthy_scan);
        assert!(fixture.job.teardown());
    }

    #[test]
    fn a_failing_scan_is_never_an_empty_scan_in_teardown() {
        let mut fixture = Fixture::new(failing_scan);
        let started = Instant::now();
        assert!(!fixture.job.teardown(), "a blind scan must not confirm");
        assert!(started.elapsed() < Duration::from_secs(2));
        // The kill signals were still sent.
        assert!(
            fixture
                .job
                .reap()
                .is_some_and(|status| libc::WIFSIGNALED(status))
        );
    }

    #[test]
    fn a_failing_scan_during_supervision_ends_the_job_unconfirmed_and_keeps_the_directories() {
        for scan in [failing_scan as Scan, failing_after_two] {
            let mut fixture = Fixture::new(scan);
            let kq = unsafe { libc::kqueue() };
            let started = Instant::now();
            let ended = supervise(&mut fixture.job, kq);
            unsafe { libc::close(kq) };
            assert_eq!(ended.reason, Reason::ScanFailed);
            assert!(ended.unconfirmed);
            assert!(started.elapsed() < Duration::from_secs(2));
            // No silent skip: cleanup is attempted, reported unconfirmed, nothing removed.
            let done = fixture.job.finish(ended, None);
            assert_eq!(done.reason, Reason::CleanupFailed);
            assert_eq!(done.cause, Some(Reason::ScanFailed));
            assert!(!done.cleanup_confirmed);
            assert!(!done.dirs_removed);
            assert!(fixture.job.job_paths[0].exists());
            assert!(fixture.job.private_path.exists());
        }
    }

    #[test]
    fn a_confirmed_finish_removes_exactly_the_two_directories() {
        let mut fixture = Fixture::new(healthy_scan);
        let neighbour = fixture.dir.join("job.private.other");
        std::fs::create_dir(&neighbour).unwrap();
        let done = fixture.job.finish(Ended::new(Reason::Cancelled), None);
        assert_eq!(done.reason, Reason::Cancelled);
        assert!(done.cleanup_confirmed && done.dirs_removed, "{done:?}");
        assert!(!fixture.job.job_paths[0].exists());
        assert!(!fixture.job.private_path.exists());
        assert!(neighbour.exists());
        // A second removal finds both gone, which is not an error.
        assert!(fixture.job.remove_directories());
    }

    #[test]
    fn directory_removal_never_follows_a_link_or_a_replaced_directory() {
        let fixture = Fixture::new(healthy_scan);
        let target = fixture.dir.join("precious");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("keep"), b"x").unwrap();
        // A different directory at the job path (new identity) is left alone.
        let root = fixture.job.job_paths[0].clone();
        std::fs::rename(&root, fixture.dir.join("moved")).unwrap();
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("keep"), b"x").unwrap();
        assert!(!fixture.job.remove_directories());
        assert!(root.join("keep").exists());
        // A link at the private path is neither followed nor removed.
        assert!(!fixture.job.private_path.exists());
        std::os::unix::fs::symlink(&target, &fixture.job.private_path).unwrap();
        assert!(!fixture.job.remove_directories());
        assert!(target.join("keep").exists());
        assert!(
            std::fs::symlink_metadata(&fixture.job.private_path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn control_eof_is_host_lost_when_the_host_is_gone_and_cancelled_otherwise() {
        let kq = unsafe { libc::kqueue() };
        // Host alive (its PID is our parent): EOF is a cancellation, after the grace period.
        let mut fixture = Fixture::new(healthy_scan);
        let (read, writer) = pipe_with(Vec::new(), false);
        writer.join().unwrap();
        let started = Instant::now();
        assert_eq!(control_reason(&fixture.job, kq, read), Reason::Cancelled);
        assert!(started.elapsed() >= HOST_GRACE);
        // The announced host is not our parent any more: the same EOF is a lost host, at once.
        fixture.job.host_pid = unsafe { libc::getppid() } + 1;
        let started = Instant::now();
        assert_eq!(control_reason(&fixture.job, kq, read), Reason::HostLost);
        assert!(started.elapsed() < HOST_GRACE);
        unsafe { libc::close(read) };
        // An explicit byte is a cancellation whatever happened to the host, and at once.
        let (read, writer) = pipe_with(b"x".to_vec(), true);
        let started = Instant::now();
        assert_eq!(control_reason(&fixture.job, kq, read), Reason::Cancelled);
        assert!(started.elapsed() < HOST_GRACE);
        writer.join().unwrap();
        unsafe {
            libc::close(read);
            libc::close(kq);
        }
    }
}
