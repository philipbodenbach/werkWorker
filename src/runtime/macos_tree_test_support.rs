//! Test driver for the macOS tree helper, used by `tests/macos_tree_supervisor.rs`.
//!
//! Hidden from the documentation, not part of any supported API and compiled only with the
//! `test-support` feature (the package enables it for its own tests through a self
//! dev-dependency): it lets an integration test (where `CARGO_BIN_EXE_*` exists) drive the real
//! helper through the same spawner the tree runner uses, without exposing the crate-private job
//! types. The fault options below exist only here and never in the production spawner.
use super::{
    ProcessLimits,
    macos_tree_membership::{JobDir, members},
    macos_tree_profile::ProfileParams,
    macos_tree_spawn::{Extras, SpawnedHelper, spawn_helper_with},
    macos_tree_supervisor::{FileIdentity, JobDescription, unique_id},
};
use serde_json::Value;
use std::{
    ffi::OsString,
    fs::File,
    io::Write,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

/// A deliberate mistake of the host, to prove the helper refuses it before any process starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The job directory identity in the description does not match the directory.
    JobIdentity,
    CanaryIdentity,
    FenceIdentity,
    /// Descriptor 5 is not the workspace the description names.
    RootIdentity,
    CwdIdentity,
    /// Descriptor 11 is some other file than `owner.lock`.
    WrongLockFile,
    /// Descriptor 11 is `owner.lock` opened again: its lock belongs to somebody else.
    ForeignLock,
}

/// What a test job runs and how it is limited.
pub struct Options {
    /// The payload argv, run by the gate inside the sandbox.
    pub payload: Vec<String>,
    pub environment: Vec<String>,
    pub timeout_ms: u64,
    pub memory_bytes: u64,
    pub cpu_seconds: u64,
    pub processes: u64,
    /// Start the helper through `/bin/sh` so the test can kill its host process.
    pub via_shell_host: bool,
    /// Replace the launcher (`/usr/bin/sandbox-exec`) in the argv to provoke a setup failure.
    pub launcher: Option<String>,
    /// Announce a wrong host PID to provoke the parent check.
    pub host_pid: Option<i32>,
    /// With `via_shell_host`: the shell, not the test, owns the write end of the control pipe,
    /// so killing the host closes it, as for a real host.
    pub host_owns_control: bool,
    pub fault: Option<Fault>,
    /// Send these bytes instead of the job description.
    pub raw_job: Option<Vec<u8>>,
    /// With `raw_job`: keep the job pipe open after writing.
    pub hold_job_open: bool,
    /// Collect the helper's standard error in a file (`/dev/null` otherwise).
    pub capture_helper_stderr: bool,
}

impl Options {
    pub fn new(payload: &[&str]) -> Self {
        Self {
            payload: payload.iter().map(|arg| (*arg).to_owned()).collect(),
            environment: vec!["PATH=/usr/bin:/bin".to_owned()],
            timeout_ms: 60_000,
            memory_bytes: 8 << 30,
            cpu_seconds: 600,
            processes: 128,
            via_shell_host: false,
            launcher: None,
            host_pid: None,
            host_owns_control: false,
            fault: None,
            raw_job: None,
            hold_job_open: false,
            capture_helper_stderr: false,
        }
    }
}

/// One helper process driven by a test. Dropping it ends and reaps everything it started.
pub struct TestJob {
    base: PathBuf,
    workspace: PathBuf,
    job_dir: Option<JobDir>,
    /// Literal paths of the job's two directories, kept after `job_dir` is gone.
    job_root: PathBuf,
    private_path: PathBuf,
    helper: SpawnedHelper,
    host: Option<u32>,
    buffer: Vec<u8>,
    done: Option<Value>,
    pgid: Option<i32>,
    reaped: bool,
    helper_status: Option<i32>,
    host_killed: bool,
    stderr_path: Option<PathBuf>,
    /// Every line the helper reported, in order.
    events: Vec<Value>,
    pending: Option<JobDescription>,
    held_job: Option<File>,
}

/// The wait status of `pid` if it has exited (this reaps it).
fn wait_pid(pid: libc::pid_t) -> Option<i32> {
    let mut status = 0;
    (unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) } == pid).then_some(status)
}

/// Whether a process exists (zombies of our own children count until reaped).
pub fn process_exists(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 || *libc::__error() == libc::EPERM }
}

fn path_identity(path: &Path) -> std::io::Result<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)?;
    Ok(FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    })
}

fn wrong(identity: FileIdentity) -> FileIdentity {
    FileIdentity {
        dev: identity.dev,
        ino: identity.ino ^ 1,
    }
}

impl TestJob {
    /// Create the workspace and job directory under `base` (a real directory) and start the
    /// helper `helper` with the job. Nothing is left behind when this fails.
    pub fn start(base: &Path, helper: &Path, options: &Options) -> std::io::Result<Self> {
        let base = base.canonicalize()?;
        let workspace = base.join("ws");
        std::fs::create_dir(&workspace)?;
        let workspace = workspace.canonicalize()?;
        let job_dir = JobDir::create_in(&base).map_err(std::io::Error::other)?;
        match Self::spawn(base, workspace, &job_dir, helper, options) {
            Ok(mut job) => {
                job.job_dir = Some(job_dir);
                // From here a failure drops `job`, which ends the helper and the directories.
                job.send(options)?;
                Ok(job)
            }
            Err(error) => {
                let _ = job_dir.remove();
                Err(error)
            }
        }
    }

    fn description(
        job_dir: &JobDir,
        workspace: &Path,
        root: &File,
        cwd: &File,
        argv: Vec<String>,
        host_pid: i32,
        options: &Options,
    ) -> std::io::Result<JobDescription> {
        let mut description = JobDescription {
            host_pid,
            sandbox_exec_argv: argv,
            environment: options.environment.clone(),
            root_path: workspace.to_str().unwrap().to_owned(),
            cwd_path: workspace.to_str().unwrap().to_owned(),
            root_identity: FileIdentity::of(root)?,
            cwd_identity: FileIdentity::of(cwd)?,
            limits: ProcessLimits {
                timeout_ms: options.timeout_ms,
                memory_bytes: options.memory_bytes,
                cpu_seconds: options.cpu_seconds,
                processes: options.processes,
                ..ProcessLimits::default()
            },
            canary: job_dir.canary.to_str().unwrap().to_owned(),
            fence: job_dir.fence.to_str().unwrap().to_owned(),
            job_root: job_dir.root.to_str().unwrap().to_owned(),
            private_path: job_dir.private.to_str().unwrap().to_owned(),
            job_identity: path_identity(&job_dir.root)?,
            canary_identity: path_identity(&job_dir.canary)?,
            fence_identity: path_identity(&job_dir.fence)?,
        };
        match options.fault {
            Some(Fault::JobIdentity) => description.job_identity = wrong(description.job_identity),
            Some(Fault::CanaryIdentity) => {
                description.canary_identity = wrong(description.canary_identity);
            }
            Some(Fault::FenceIdentity) => {
                description.fence_identity = wrong(description.fence_identity);
            }
            Some(Fault::RootIdentity) => {
                description.root_identity = wrong(description.root_identity)
            }
            Some(Fault::CwdIdentity) => description.cwd_identity = wrong(description.cwd_identity),
            _ => {}
        }
        Ok(description)
    }

    fn spawn(
        base: PathBuf,
        workspace: PathBuf,
        job_dir: &JobDir,
        helper: &Path,
        options: &Options,
    ) -> std::io::Result<Self> {
        let params = ProfileParams {
            workspace: workspace.clone(),
            private_tmp: job_dir.private.clone(),
            toolchain: PathBuf::from("/Library/Developer/CommandLineTools/usr"),
            developer_root: PathBuf::from("/Library/Developer/CommandLineTools"),
            canary: job_dir.canary.clone(),
            toolchain_dirs: Vec::new(),
            writable: true,
            proxy_port: 0,
            plan: Default::default(),
        };
        let mut argv = params
            .sandbox_exec_argv(&options.payload)
            .map_err(std::io::Error::other)?;
        if let Some(launcher) = &options.launcher {
            argv[0] = launcher.clone();
        }
        let root = File::open(&workspace)?;
        let cwd = File::open(&workspace)?;
        let other_lock;
        let lock: &File = match options.fault {
            Some(Fault::WrongLockFile) => {
                other_lock = File::create(base.join("other.lock"))?;
                &other_lock
            }
            Some(Fault::ForeignLock) => {
                other_lock = File::open(job_dir.root.join("owner.lock"))?;
                &other_lock
            }
            _ => job_dir.lock_file(),
        };
        let stderr_path = options
            .capture_helper_stderr
            .then(|| base.join("helper-stderr"));
        let stderr_file = stderr_path.as_ref().map(File::create).transpose()?;
        let extras = Extras {
            control_write_at: (options.via_shell_host && options.host_owns_control).then_some(12),
            stderr: stderr_file.as_ref(),
        };
        let spawned = if options.via_shell_host {
            spawn_helper_with(
                Path::new("/bin/sh"),
                &[
                    OsString::from("-c"),
                    // The helper does not inherit the shell's copy of the control write end.
                    OsString::from("\"$0\" 12>&- <&0 & wait"),
                    helper.as_os_str().to_owned(),
                ],
                &root,
                &cwd,
                lock,
                &extras,
            )?
        } else {
            spawn_helper_with(helper, &[], &root, &cwd, lock, &extras)?
        };
        let host = options.via_shell_host.then_some(spawned.pid as u32);
        let mut job = Self {
            base,
            workspace,
            job_dir: None,
            job_root: job_dir.root.clone(),
            private_path: job_dir.private.clone(),
            helper: spawned,
            host,
            buffer: Vec::new(),
            done: None,
            pgid: None,
            reaped: false,
            helper_status: None,
            host_killed: false,
            stderr_path,
            events: Vec::new(),
            pending: None,
            held_job: None,
        };
        let host_pid = options
            .host_pid
            .unwrap_or_else(|| host.unwrap_or_else(std::process::id) as i32);
        job.pending = Some(Self::description(
            job_dir,
            &job.workspace,
            &root,
            &cwd,
            argv,
            host_pid,
            options,
        )?);
        Ok(job)
    }

    fn send(&mut self, options: &Options) -> std::io::Result<()> {
        if let Some(bytes) = &options.raw_job {
            let mut pipe = self.helper.job.take().unwrap();
            // The helper may refuse (and exit) before everything is written.
            let _ = pipe.write_all(bytes);
            if options.hold_job_open {
                self.held_job = Some(pipe);
            }
            return Ok(());
        }
        let description = self.pending.take().unwrap();
        self.helper.send_job(&description)
    }

    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// Literal path of the job directory.
    pub fn job_root(&self) -> &Path {
        &self.job_root
    }

    /// Literal path of the job's private directory.
    pub fn private_path(&self) -> &Path {
        &self.private_path
    }

    /// The PID of the process the test started (the helper, or the shell host).
    pub fn spawned_pid(&self) -> i32 {
        self.helper.pid
    }

    /// Everything the helper wrote to its standard error (empty unless captured).
    pub fn helper_stderr(&self) -> String {
        self.stderr_path
            .as_ref()
            .and_then(|path| std::fs::read_to_string(path).ok())
            .unwrap_or_default()
    }

    /// Every line the helper reported so far, as raw text of the parsed events.
    pub fn all_events(&self) -> &[Value] {
        &self.events
    }

    /// The next JSON line of the report, or `None` after `timeout` or at EOF.
    pub fn read_event(&mut self, timeout: Duration) -> Option<Value> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(end) = self.buffer.iter().position(|byte| *byte == b'\n') {
                let line: Vec<u8> = self.buffer.drain(..=end).collect();
                let event: Value = serde_json::from_slice(&line).ok()?;
                if event["event"] == "done" {
                    self.done = Some(event.clone());
                }
                self.events.push(event.clone());
                return Some(event);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let mut descriptor = libc::pollfd {
                fd: self.helper.report.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ready =
                unsafe { libc::poll(&mut descriptor, 1, left.as_millis().min(1000) as i32) };
            if ready > 0 {
                let mut chunk = [0_u8; 4096];
                let read =
                    unsafe { libc::read(descriptor.fd, chunk.as_mut_ptr().cast(), chunk.len()) };
                if read <= 0 {
                    return None;
                }
                self.buffer.extend_from_slice(&chunk[..read as usize]);
            } else if Instant::now() >= deadline {
                return None;
            }
        }
    }

    /// Wait for the `ready` event and remember its process group.
    pub fn ready(&mut self) -> Option<Value> {
        let event = self.read_event(Duration::from_secs(20))?;
        if event["event"] == "ready" {
            self.pgid = event["pgid"].as_i64().map(|pgid| pgid as i32);
        }
        // A `done` before `ready` (setup failure) is returned for the test to inspect.
        Some(event)
    }

    /// Wait for the `done` event.
    pub fn done(&mut self, timeout: Duration) -> Option<Value> {
        if let Some(done) = &self.done {
            return Some(done.clone());
        }
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let event = self.read_event(left)?;
            if event["event"] == "done" {
                return Some(event);
            }
        }
    }

    /// Write `go` to the gate, then close it.
    pub fn open_gate(&mut self) {
        if let Some(mut gate) = self.helper.gate.take() {
            let _ = gate.write_all(b"go\n");
        }
    }

    /// Close the gate without `go`: the payload must never start.
    pub fn close_gate(&mut self) {
        self.helper.gate.take();
    }

    /// Cancel by closing the control pipe.
    pub fn close_control(&mut self) {
        self.helper.control.take();
    }

    /// Cancel by writing a byte to the control pipe.
    pub fn write_control(&mut self) {
        if let Some(mut control) = self.helper.control.take() {
            let _ = control.write_all(b"x");
            // Keep it open: a byte alone must cancel.
            self.helper.control = Some(control);
        }
    }

    /// Rename the workspace directory away.
    pub fn rename_workspace(&self) -> std::io::Result<()> {
        std::fs::rename(&self.workspace, self.base.join("ws-moved"))
    }

    /// Replace the canary file with a new one at the same path.
    pub fn replace_canary(&self) -> std::io::Result<()> {
        let canary = &self.job_dir.as_ref().unwrap().canary;
        std::fs::rename(canary, canary.with_extension("old"))?;
        std::fs::write(canary, b"")
    }

    /// PIDs of the job members now. Panics when the scan fails: a blind scan proves nothing.
    pub fn member_pids(&self) -> Vec<i32> {
        let dir = self.job_dir.as_ref().unwrap();
        members(&dir.canary, &dir.fence)
            .expect("member scan")
            .into_iter()
            .map(|(pid, _)| pid)
            .collect()
    }

    /// What the helper recorded in `owner.lock`: its PID and `p_uniqueid`.
    pub fn lock_record(&self) -> Option<(i32, u64)> {
        let text = std::fs::read_to_string(self.job_root.join("owner.lock")).ok()?;
        let mut fields = text.split_whitespace();
        let pid = fields.next()?.parse().ok()?;
        let unique = fields.next()?.parse().ok()?;
        fields.next().is_none().then_some((pid, unique))
    }

    /// The PID of the host shell of a `via_shell_host` job.
    pub fn host_pid(&self) -> Option<u32> {
        self.host
    }

    /// Kill the shell host with `SIGKILL` and reap it: the helper loses its parent.
    pub fn kill_host(&mut self) {
        if let Some(pid) = self.host.filter(|_| !self.host_killed) {
            self.host_killed = true;
            unsafe { libc::kill(pid as i32, libc::SIGKILL) };
            let started = Instant::now();
            while wait_pid(pid as i32).is_none() && started.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
    }

    /// Whether the helper process still exists. A child of the test is checked with `waitpid`
    /// (which reaps it); behind the shell host the recorded `p_uniqueid` must still match, so a
    /// recycled PID is never mistaken for the helper.
    fn helper_running(&mut self) -> bool {
        if self.host.is_none() {
            if self.reaped {
                return false;
            }
            self.helper_status = wait_pid(self.helper.pid);
            self.reaped = self.helper_status.is_some();
            return !self.reaped;
        }
        match self.lock_record() {
            Some((pid, unique)) => unique_id(pid) == Some(unique),
            // Never recorded: it only runs on while a report is still to come.
            None => self.done.is_none(),
        }
    }

    /// Wait until the helper process is gone.
    pub fn wait_helper_exit(&mut self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if !self.helper_running() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The helper's exit code once it has exited and was reaped (a direct child only).
    pub fn helper_exit_code(&self) -> Option<i32> {
        self.helper_status
            .filter(|status| libc::WIFEXITED(*status))
            .map(|status| libc::WEXITSTATUS(status))
    }

    /// The process group of the final child, once `ready` was seen.
    pub fn pgid(&self) -> Option<i32> {
        self.pgid
    }

    fn cleanup(&mut self) {
        self.helper.gate.take();
        self.helper.control.take();
        self.held_job.take();
        self.helper.job.take();
        if self.done.is_none() {
            let _ = self.done(Duration::from_secs(15));
        }
        if !self.wait_helper_exit(Duration::from_secs(5)) {
            // Last resort so a failing test never leaves a helper behind.
            let target = if self.host.is_none() {
                Some(self.helper.pid)
            } else {
                self.lock_record()
                    .filter(|(pid, unique)| unique_id(*pid) == Some(*unique))
                    .map(|(pid, _)| pid)
            };
            if let Some(pid) = target {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            self.wait_helper_exit(Duration::from_secs(5));
        }
        if self.done.is_none()
            && let Some(pgid) = self.pgid
        {
            // The helper never reported: nobody tore the job down, and nothing was reaped yet.
            unsafe { libc::killpg(pgid, libc::SIGKILL) };
        }
        if let Some(dir) = &self.job_dir
            && let Ok(found) = members(&dir.canary, &dir.fence)
        {
            for (pid, _) in found {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
        self.kill_host();
        if let Some(dir) = self.job_dir.take() {
            let _ = dir.remove();
        }
    }
}

impl Drop for TestJob {
    fn drop(&mut self) {
        self.cleanup();
    }
}

// ---- a job left behind by a double loss (`tests/macos_tree_run.rs`) ----

/// A job whose host and helper are gone and whose payload still lives: a job directory in the
/// real user area with its workspace record, an unheld `owner.lock` and one sandboxed
/// `sleep` member. Dropping it ends the member and removes the directory.
pub struct StrandedJob {
    dir: Option<JobDir>,
    child: std::process::Child,
}

impl StrandedJob {
    /// `workspace` is the canonical path of the workspace root the record names.
    pub fn start(workspace: &Path) -> std::io::Result<Self> {
        use std::os::unix::process::CommandExt;
        let dir = JobDir::create().map_err(std::io::Error::other)?;
        let metadata = std::fs::metadata(workspace)?;
        let record = super::macos_tree_membership::WorkspaceId {
            path: workspace.to_str().unwrap().to_owned(),
            dev: std::os::unix::fs::MetadataExt::dev(&metadata),
            ino: std::os::unix::fs::MetadataExt::ino(&metadata),
        };
        let params = ProfileParams {
            workspace: workspace.to_owned(),
            private_tmp: dir.private.clone(),
            toolchain: PathBuf::from("/Library/Developer/CommandLineTools/usr"),
            developer_root: PathBuf::from("/Library/Developer/CommandLineTools"),
            canary: dir.canary.clone(),
            toolchain_dirs: Vec::new(),
            writable: false,
            proxy_port: 0,
            plan: Default::default(),
        };
        let spawned = (|| {
            dir.record_workspace(&record)
                .map_err(std::io::Error::other)?;
            let argv = params
                .sandbox_exec_argv(&["/bin/sleep".to_owned(), "300".to_owned()])
                .map_err(std::io::Error::other)?;
            let mut fds = [0; 2];
            if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            for fd in fds {
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            }
            let (read_fd, write_fd) = (fds[0], fds[1]);
            let mut command = std::process::Command::new(&argv[0]);
            command
                .args(&argv[1..])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .process_group(0);
            // The gate reads `go` from descriptor 3.
            unsafe {
                command.pre_exec(move || {
                    if read_fd == 3 {
                        if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                    } else if libc::dup2(read_fd, 3) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let child = command.spawn();
            unsafe {
                if child.is_ok() {
                    libc::write(write_fd, b"go\n".as_ptr().cast(), 3);
                }
                libc::close(write_fd);
                libc::close(read_fd);
            }
            child
        })();
        let child = match spawned {
            Ok(child) => child,
            Err(error) => {
                let _ = dir.remove();
                return Err(error);
            }
        };
        let mut job = Self {
            dir: Some(dir),
            child,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while job.member_pids().is_empty() {
            if Instant::now() >= deadline {
                return Err(std::io::Error::other("the stranded payload never started"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // The host dies: its lock goes, the directory and the process stay.
        job.dir.as_mut().unwrap().release_lock_for_test();
        Ok(job)
    }

    pub fn root(&self) -> &Path {
        &self.dir.as_ref().unwrap().root
    }

    pub fn member_pids(&self) -> Vec<i32> {
        let dir = self.dir.as_ref().unwrap();
        members(&dir.canary, &dir.fence)
            .unwrap_or_default()
            .into_iter()
            .map(|(pid, _)| pid)
            .collect()
    }

    /// End the member (the way `ww sandbox remove` would) and wait until none is left; the
    /// directory stays, as an orphan without live members.
    pub fn end_members(&mut self) {
        // Signal the group only while the child is unreaped: after the reap the ID may belong
        // to another process. `try_wait` caches the status, so a second call never signals.
        if matches!(self.child.try_wait(), Ok(None)) {
            unsafe { libc::killpg(self.child.id() as i32, libc::SIGKILL) };
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.member_pids().is_empty() && Instant::now() < deadline {
            for pid in self.member_pids() {
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for StrandedJob {
    fn drop(&mut self) {
        self.end_members();
        if let Some(dir) = self.dir.take() {
            let _ = dir.remove();
        }
    }
}

// ---- the full host path (`tests/macos_tree_run.rs`) ----

pub use super::macos_tree::hooks::TreeHooks;
use super::{ProcessOutput, Sandbox, Workspace};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

/// Seams of the host side (a fake resolver, a forced verification failure, ...) for as long as
/// the guard lives. Tests that install hooks must not run in parallel.
pub struct HooksGuard;

impl Drop for HooksGuard {
    fn drop(&mut self) {
        super::macos_tree::hooks::set(None);
    }
}

pub fn install_hooks(hooks: TreeHooks) -> HooksGuard {
    super::macos_tree::hooks::set(Some(hooks));
    HooksGuard
}

/// Run through the same path as a managed invocation with a real workspace lease. Returns the
/// result and whether the lease was free again the moment the call returned.
pub async fn run_leased(
    sandbox: &Sandbox,
    workspace: &Workspace,
    writable: bool,
    argv: &[String],
    cancel: CancellationToken,
) -> (crate::core::Result<ProcessOutput>, bool) {
    let access = Arc::new(crate::parallel::WorkspaceAccess::default());
    let lease = access
        .try_acquire(workspace, true, "test")
        .expect("a fresh access has no lease");
    let result = sandbox
        .run_managed(workspace, writable, argv, ".", cancel, None, Some(lease))
        .await;
    let free = access.try_acquire(workspace, true, "again").is_some();
    (result, free)
}

/// Like [`run_leased`], but the lease is polled for up to `wait` after the call returned: a
/// start that failed after the job directory existed settles its cleanup on a blocking thread,
/// and the lease is free once that settled. Returns the result and whether the lease became
/// free within `wait`.
pub async fn run_leased_settled(
    sandbox: &Sandbox,
    workspace: &Workspace,
    writable: bool,
    argv: &[String],
    cancel: CancellationToken,
    wait: Duration,
) -> (crate::core::Result<ProcessOutput>, bool) {
    let access = Arc::new(crate::parallel::WorkspaceAccess::default());
    let lease = access
        .try_acquire(workspace, true, "test")
        .expect("a fresh access has no lease");
    let result = sandbox
        .run_managed(workspace, writable, argv, ".", cancel, None, Some(lease))
        .await;
    let started = Instant::now();
    loop {
        if access.try_acquire(workspace, true, "again").is_some() {
            return (result, true);
        }
        if started.elapsed() > wait {
            return (result, false);
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Like [`run_leased`], but into the tree backend directly, past the static checks of
/// `run_observed` (the failure rule's `refuse_unavailable_network` included). It proves what
/// the backend itself does when approved hosts cannot be served: the network is decided before
/// the review run file and the job directory exist, and the lease stays free.
pub async fn run_backend_leased(
    sandbox: &Sandbox,
    workspace: &Workspace,
    writable: bool,
    argv: &[String],
    cancel: CancellationToken,
) -> (crate::core::Result<ProcessOutput>, bool) {
    let access = Arc::new(crate::parallel::WorkspaceAccess::default());
    let lease = access
        .try_acquire(workspace, true, "test")
        .expect("a fresh access has no lease");
    let result = super::macos_tree::run(
        sandbox,
        workspace,
        writable,
        argv,
        ".",
        cancel,
        None,
        None,
        Some(lease),
    )
    .await;
    let free = access.try_acquire(workspace, true, "again").is_some();
    (result, free)
}

/// Start a managed run, drop its future after `after`, and report how long it took until the
/// lease was free again (`None` if it was not within `wait`).
pub async fn drop_leased_run(
    sandbox: &Sandbox,
    workspace: &Workspace,
    writable: bool,
    argv: &[String],
    after: Duration,
    wait: Duration,
) -> Option<Duration> {
    let access = Arc::new(crate::parallel::WorkspaceAccess::default());
    let lease = access
        .try_acquire(workspace, true, "test")
        .expect("a fresh access has no lease");
    let future = sandbox.run_managed(
        workspace,
        writable,
        argv,
        ".",
        CancellationToken::new(),
        None,
        Some(lease),
    );
    let _ = tokio::time::timeout(after, future).await;
    let started = Instant::now();
    loop {
        if let Some(lease) = access.try_acquire(workspace, true, "again") {
            drop(lease);
            return Some(started.elapsed());
        }
        if started.elapsed() > wait {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}
