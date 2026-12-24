//! Host-owned supervision of a separately provisioned, unprivileged Windows tree.
//! No provisioning, account repair, elevation or backend fallback occurs here.
use super::redact::{RedactedCapture as Capture, proxy_token_redactor};
use super::{
    LiveOutput, ProcessOutput, Sandbox, Workspace, windows_git_env, windows_net_probe,
    windows_net_run, windows_provision, windows_tree_desktop, windows_tree_launcher,
    windows_tree_members, windows_tree_runner,
};
use crate::{core::*, parallel::WorkspaceLease, policy::relative_path};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::{OsStr, OsString},
    mem::{size_of, zeroed},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, IntoRawHandle, OwnedHandle},
    },
    path::{Component, Path, PathBuf, Prefix},
    ptr::{null, null_mut},
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio_util::sync::CancellationToken;
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{JobObjects::*, Pipes::*, SystemInformation::GetSystemDirectoryW, Threading::*},
};

const REQUIRED_UI_RESTRICTIONS: u32 = JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_EXITWINDOWS;
const MAX_REQUEST: usize = 65536;
const PIPE_BUFFER: u32 = 65536;
const CLEANUP_REPORT_AFTER: Duration = Duration::from_secs(10);

fn failure(operation: &str) -> WorkerError {
    WorkerError::new(
        "sandbox_unavailable",
        format!("{operation}: {}", std::io::Error::last_os_error()),
    )
}
fn wide(value: impl AsRef<OsStr>) -> Result<Vec<u16>> {
    let mut value: Vec<_> = value.as_ref().encode_wide().collect();
    if value.contains(&0) {
        return Err(WorkerError::new("invalid_argv", "NUL in Windows argument"));
    }
    value.push(0);
    Ok(value)
}
fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle()
}
unsafe fn own(handle: HANDLE) -> Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(failure("Create native handle"));
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}
pub(super) fn system_directory() -> Result<PathBuf> {
    let mut data = vec![0u16; 32768];
    let n = unsafe { GetSystemDirectoryW(data.as_mut_ptr(), data.len() as u32) } as usize;
    if n == 0 || n >= data.len() {
        return Err(failure("GetSystemDirectoryW"));
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&data[..n])))
}
fn quote(value: &OsStr) -> Vec<u16> {
    let mut result = vec![34];
    let mut slashes = 0;
    for ch in value.encode_wide() {
        if ch == 92 {
            slashes += 1;
            continue;
        }
        result.extend(std::iter::repeat_n(
            92,
            if ch == 34 { slashes * 2 + 1 } else { slashes },
        ));
        slashes = 0;
        result.push(ch);
    }
    result.extend(std::iter::repeat_n(92, slashes * 2));
    result.push(34);
    result
}
fn environment(values: &BTreeMap<String, String>) -> Result<Vec<u16>> {
    let mut result = Vec::new();
    for (key, value) in values {
        if key.contains('=') || key.is_empty() {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Invalid environment key",
            ));
        }
        result.extend(wide(format!("{key}={value}"))?);
    }
    result.push(0);
    Ok(result)
}
fn validate(sandbox: &Sandbox, writable: bool) -> Result<()> {
    let limits = &sandbox.limits;
    if !writable {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "The provisioned coding account requires explicit workspace write authority; no read-only fallback",
        ));
    }
    if limits.processes < windows_tree_runner::MIN_PROCESS_LIMIT
        || limits.processes > 4096
        || limits.memory_bytes == 0
        || limits.memory_bytes > usize::MAX as u64
        || limits.cpu_seconds == 0
        || limits.cpu_seconds > i64::MAX as u64 / 10_000_000
        || limits.timeout_ms == 0
        || limits.output_bytes == 0
        || limits.output_bytes > 16 * 1024 * 1024
        || Instant::now()
            .checked_add(Duration::from_millis(limits.timeout_ms))
            .is_none()
    {
        return Err(WorkerError::new(
            "invalid_limits",
            "Windows tree requires finite representable limits, a process limit of at least three (runner and payload; console hosts are not counted), and at most 16 MiB output per stream",
        ));
    }
    Ok(())
}
pub(super) fn description(
    sandbox: &Sandbox,
    workspace: &Workspace,
    writable: bool,
) -> Result<Value> {
    validate(sandbox, writable)?;
    let config = sandbox
        .native
        .windows_process_tree
        .as_ref()
        .ok_or_else(|| {
            WorkerError::new(
                "sandbox_unavailable",
                "Windows process-tree profile not selected",
            )
        })?;
    let p = windows_provision::load(&config.provisioning, &workspace.path)?;
    let mut description = json!({
        "backend":"windows-account-job-tree", "version":4,
        "provisioning":config.provisioning, "provisioning_sha256":p.manifest_digest,
        "account_sid":p.manifest.user_sid, "workspace":p.workspace,
        "appcontainer_sid":p.manifest.appcontainer_sid, "appcontainer_capabilities":[], "writer_sid":p.manifest.writer_sid,
        "session_id":p.manifest.session_id,
        "toolchains":p.manifest.toolchain_roots, "environment":p.manifest.toolchain_environment,
        "temporary":p.manifest.private_temp, "runner":p.manifest.runner,
        "network_enforcement":"zero-capability AppContainer with account-scoped WFP filters for IPv4, IPv6 and RPC",
        "network_sublayer_key":p.manifest.network_sublayer_key,
        "network_sublayer_weight":p.manifest.network_sublayer_weight,
        "ipc":"dedicated account and object ACLs; account-scoped RPC denial; private noninteractive window station and desktop with exact host-owned ACLs; full Job UI restrictions; private authenticated stdio pipes",
        "inheritance":"atomic host-owned Job; exact three-stdio handle allowlist; no breakaway; inherited logon SIDs deny-only; the payload tree shares one hidden console on the private desktop whose console host is a Job member under its limits but outside the process limit's gate",
        "payload_token":"zero-capability AppContainer on the write-restricted dedicated account",
        "cleanup":"trusted supervisor retains workspace admission and invocation lock until the complete process-handle ledger matches the Job lifetime count, every recorded process is signaled, the Job is empty and private USER handles are closed; crash receipt blocks subsequent workspace tools pending trusted recovery",
        "effective_process_limit":sandbox.limits.processes, "trusted_runner_processes":1, "console_host_processes":windows_tree_runner::CONSOLE_HOST_PROCESSES,
        "process_history_limit":windows_tree_members::MAX_TRACKED_PROCESSES,
        "job_ui_restrictions":REQUIRED_UI_RESTRICTIONS,
        "resource_limits":sandbox.limits, "memory_scope":"aggregate Job commit", "cpu_scope":"aggregate Job user time",
        "limitations":["Dedicated per-workspace account; one active tree per provision", "Workspace-write mode only", "Existing Windows ACL grants to ordinary users remain readable; no inode-deny overlay", "Private temp persists until explicit host cleanup", "No per-file size or handle-count limit", "Native acceptance requires administrative provisioning"]
    });
    // Only with a verified proxy provisioning: with at least one approved host the network is
    // "only approved hosts through the local proxy" (see execution_description). The digest of
    // the exact host set (`hosts_digest`, added in `execution_description`) is part of the
    // approval hash, so any change of the allowlist asks again.
    if let windows_provision::NetworkAccess::Proxy { ports, .. } = &p.network {
        description["network_proxy"] = json!({
            "ports": format!("{}-{}", ports.start, ports.end),
            "hosts": sandbox.native.net_allowlist.len(),
        });
    }
    // Only for an attached project folder, so the description (and with it every approval
    // hash) of the primary workspace stays exactly as before.
    if let Some(denied) = &p.attachment_denied {
        description["workspace_attached"] = json!(true);
        description["workspace_denied"] =
            json!(denied.iter().map(|t| t.path.as_str()).collect::<Vec<_>>());
        description["workspace_denied_dirs"] = json!(
            denied
                .iter()
                .filter(|t| t.dir && !t.secret)
                .map(|t| t.path.as_str())
                .collect::<Vec<_>>()
        );
    }
    Ok(description)
}

struct Attributes {
    _storage: Vec<usize>,
    pointer: LPPROC_THREAD_ATTRIBUTE_LIST,
}
impl Attributes {
    fn new() -> Result<Self> {
        let mut bytes = 0;
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), 2, 0, &mut bytes);
        }
        let mut storage = vec![0usize; bytes.div_ceil(size_of::<usize>())];
        let pointer = storage.as_mut_ptr().cast();
        if unsafe { InitializeProcThreadAttributeList(pointer, 2, 0, &mut bytes) } == 0 {
            return Err(failure("Initialize process attributes"));
        }
        Ok(Self {
            _storage: storage,
            pointer,
        })
    }
    fn set<T>(&mut self, kind: u32, value: &T) -> Result<()> {
        if unsafe {
            UpdateProcThreadAttribute(
                self.pointer,
                0,
                kind as usize,
                (value as *const T).cast(),
                size_of::<T>(),
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(failure("Apply mandatory process creation attribute"));
        }
        Ok(())
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { DeleteProcThreadAttributeList(self.pointer) };
    }
}

struct Pipe {
    handle: Option<OwnedHandle>,
    connected: bool,
}
impl Pipe {
    fn create(name: &str, reads: bool, host: &str, user: &str) -> Result<Self> {
        let descriptor_text = wide(format!("D:P(A;;GA;;;SY)(A;;GA;;;{host})(A;;GRGW;;;{user})"))?;
        let mut descriptor = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                descriptor_text.as_ptr(),
                1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(failure("Build private pipe ACL"));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let name = wide(name)?;
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                (if reads {
                    PIPE_ACCESS_INBOUND
                } else {
                    PIPE_ACCESS_OUTBOUND
                }) | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                PIPE_BUFFER,
                PIPE_BUFFER,
                0,
                &sa,
            )
        };
        unsafe {
            LocalFree(descriptor);
        }
        Ok(Self {
            handle: Some(unsafe { own(handle)? }),
            connected: false,
        })
    }
    fn handle(&self) -> HANDLE {
        self.handle.as_ref().map(raw).unwrap_or(null_mut())
    }
    fn connect(&mut self, pid: u32) -> Result<bool> {
        if self.connected {
            return Ok(true);
        }
        if unsafe { ConnectNamedPipe(self.handle(), null_mut()) } != 0 {
            // PIPE_NOWAIT initially succeeds by making an instance available.
            // Only ERROR_PIPE_CONNECTED on a later call proves connection.
            return Ok(false);
        } else {
            match unsafe { GetLastError() } {
                ERROR_PIPE_LISTENING => return Ok(false),
                // A client may write a startup diagnostic and exit before this
                // poll. Its buffered data and peer PID remain queryable; require
                // the same retained-process authentication below before reading.
                ERROR_PIPE_CONNECTED | ERROR_NO_DATA => {}
                _ => return Err(failure("Connect private runner pipe")),
            }
        }
        let mut actual = 0;
        if unsafe { GetNamedPipeClientProcessId(self.handle(), &mut actual) } == 0 || actual != pid
        {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Runner pipe peer is not the retained suspended process",
            ));
        }
        self.connected = true;
        Ok(true)
    }
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        let mut sent = 0;
        if unsafe {
            WriteFile(
                self.handle(),
                data.as_ptr(),
                data.len().min(16384) as u32,
                &mut sent,
                null_mut(),
            )
        } == 0
        {
            return match unsafe { GetLastError() } {
                ERROR_NO_DATA | ERROR_BROKEN_PIPE => {
                    self.handle.take();
                    Ok(data.len())
                }
                ERROR_PIPE_BUSY => Ok(0),
                _ => Err(failure("Write bounded runner input")),
            };
        }
        Ok(sent as usize)
    }
    fn drain(
        &self,
        capture: &mut Capture,
        live: &Option<Arc<LiveOutput>>,
        stderr: bool,
    ) -> Result<()> {
        self.drain_chunks(capture, live, stderr, 8)
    }
    // Only after all owned Job writers have exited: the remaining pipe contents
    // are finite, even when the kernel buffered more than its advisory size.
    fn drain_until_empty(
        &self,
        capture: &mut Capture,
        live: &Option<Arc<LiveOutput>>,
        stderr: bool,
    ) -> Result<()> {
        self.drain_chunks(capture, live, stderr, usize::MAX)
    }
    fn drain_chunks(
        &self,
        capture: &mut Capture,
        live: &Option<Arc<LiveOutput>>,
        stderr: bool,
        chunks: usize,
    ) -> Result<()> {
        for _ in 0..chunks {
            let mut available = 0;
            if unsafe {
                PeekNamedPipe(
                    self.handle(),
                    null_mut(),
                    0,
                    null_mut(),
                    &mut available,
                    null_mut(),
                )
            } == 0
            {
                return match unsafe { GetLastError() } {
                    ERROR_BROKEN_PIPE | ERROR_NO_DATA => Ok(()),
                    _ => Err(failure("Inspect bounded runner output")),
                };
            }
            if available == 0 {
                return Ok(());
            }
            let mut bytes = [0u8; 8192];
            let mut read = 0;
            if unsafe {
                ReadFile(
                    self.handle(),
                    bytes.as_mut_ptr(),
                    available.min(bytes.len() as u32),
                    &mut read,
                    null_mut(),
                )
            } == 0
            {
                return Err(failure("Read runner output"));
            }
            // The replacement of the run's secrets comes first: the capture's size limit and
            // the live ring buffer would otherwise cut a token into pieces nobody recognises.
            let shown = capture.append(&bytes[..read as usize]);
            append_live(live, stderr, &shown);
        }
        Ok(())
    }
}

/// Adds output that has been redacted already to the live ring buffer of one stream.
fn append_live(live: &Option<Arc<LiveOutput>>, stderr: bool, data: &[u8]) {
    let Some(live) = live else { return };
    if data.is_empty() {
        return;
    }
    let mut log = if stderr {
        live.stderr.blocking_lock()
    } else {
        live.stdout.blocking_lock()
    };
    log.total = log.total.saturating_add(data.len());
    log.bytes.extend_from_slice(data);
    let excess = log.bytes.len().saturating_sub(65536);
    if excess != 0 {
        log.bytes.drain(..excess);
    }
}

/// Ends one stream after its last read: what the redactor still withheld (a possible start of
/// the proxy token) goes to the capture and the live output, then the bytes may be used.
fn finish_stream(capture: &mut Capture, live: &Option<Arc<LiveOutput>>, stderr: bool) {
    let rest = capture.finish();
    append_live(live, stderr, &rest);
}

fn payload_exit(process: HANDLE) -> Result<i32> {
    match unsafe { WaitForSingleObject(process, 0) } {
        WAIT_OBJECT_0 => {}
        WAIT_TIMEOUT => {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "The retained payload has not exited",
            ));
        }
        _ => return Err(failure("Wait for retained payload")),
    }
    let mut code = 0;
    if unsafe { GetExitCodeProcess(process, &mut code) } == 0 {
        return Err(failure("Read retained payload exit code"));
    }
    Ok(code as i32)
}

fn confirmed_payload_exit(process: HANDLE, runner_exit: i32) -> Result<i32> {
    let code = payload_exit(process)?;
    if code != runner_exit {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            format!("Runner exit {runner_exit} disagrees with payload exit {code}"),
        ));
    }
    Ok(code)
}

struct Tree {
    job: OwnedHandle,
    payload_job: Option<OwnedHandle>,
    members: windows_tree_members::MemberTracker,
    process: OwnedHandle,
    auxiliary: Mutex<Vec<OwnedHandle>>,
    desktop: Mutex<Option<windows_tree_desktop::HostResources>>,
    namespace: Mutex<Option<super::windows_tree_package_namespace::PackageNamespaceGuard>>,
    desktop_name: Mutex<String>,
    completion: Arc<Mutex<Option<tokio::sync::oneshot::Sender<Result<ProcessOutput>>>>>,
    pid: u32,
    cleaned: AtomicBool,
    _provision: Arc<windows_provision::Provisioning>,
    // Declared last so native/provisioning handles drop before the final lease.
    _lease: Option<Arc<WorkspaceLease>>,
}
impl Tree {
    fn active(&self) -> Result<u32> {
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
        if unsafe {
            QueryInformationJobObject(
                raw(&self.job),
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                null_mut(),
            )
        } == 0
        {
            return Err(WorkerError::new(
                "cleanup_failed",
                "Cannot confirm owned Job process count",
            ));
        }
        Ok(info.ActiveProcesses)
    }
    fn exited(&self) -> Result<Option<i32>> {
        match unsafe { WaitForSingleObject(raw(&self.process), 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0;
                if unsafe { GetExitCodeProcess(raw(&self.process), &mut code) } == 0 {
                    return Err(failure("Get runner exit code"));
                }
                Ok(Some(code as i32))
            }
            _ => Err(failure("Wait retained runner handle")),
        }
    }
    fn terminate(&self) {
        unsafe {
            TerminateJobObject(raw(&self.job), 1);
            // A failed suspended handoff can precede confirmed Job membership.
            // Reap the processes returned by our trusted launchers by handle.
            TerminateProcess(raw(&self.process), 1);
            for process in self.auxiliary.lock().unwrap().iter() {
                TerminateProcess(raw(process), 1);
            }
        }
    }
    fn restore_namespace(&self) -> Result<()> {
        let mut namespace = self.namespace.lock().unwrap();
        if let Some(guard) = namespace.as_mut() {
            guard.restore()?;
            namespace.take();
        }
        Ok(())
    }
    fn close_desktop(&self) -> Result<()> {
        let mut desktop = self.desktop.lock().unwrap();
        if let Some(resource) = desktop.as_mut() {
            resource.close()?;
            desktop.take();
        }
        Ok(())
    }
    fn drained(&self) -> bool {
        (unsafe { WaitForSingleObject(raw(&self.process), 0) }) == WAIT_OBJECT_0
            && self
                .auxiliary
                .lock()
                .unwrap()
                .iter()
                .all(|process| unsafe { WaitForSingleObject(raw(process), 0) } == WAIT_OBJECT_0)
            // The final accounting query follows all signal observations. A
            // bare ActiveProcesses==0 can precede process-object signaling.
            && self.members.confirmed_drain().unwrap_or(false)
            && self.restore_namespace().is_ok()
            && self.close_desktop().is_ok()
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        if self.cleaned.load(Ordering::Acquire) {
            return;
        }
        // Runs on the trusted supervisor thread, including unwind/startup error.
        // Unknown cleanup never releases the lease or cross-host invocation lock.
        self.terminate();
        let started = Instant::now();
        while !self.drained() {
            if started.elapsed() > CLEANUP_REPORT_AFTER
                && let Some(tx) = self.completion.lock().unwrap().take()
            {
                let _ = tx.send(Err(WorkerError::new("cleanup_failed", format!("Startup cleanup remains unconfirmed; trusted supervisor retains workspace lease and invocation lock: {}", self.members.diagnostics()))));
            }
            std::thread::sleep(Duration::from_millis(20));
            self.terminate();
        }
        // A failed receipt removal keeps the next invocation unavailable.
        let _ = self._provision.confirm_cleanup();
    }
}
static ACTIVE: OnceLock<Mutex<HashMap<String, Weak<Tree>>>> = OnceLock::new();
fn active_trees() -> &'static Mutex<HashMap<String, Weak<Tree>>> {
    ACTIVE.get_or_init(Mutex::default)
}

fn limits(job: HANDLE) -> Result<JOBOBJECT_EXTENDED_LIMIT_INFORMATION> {
    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    if unsafe {
        QueryInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&mut info as *mut JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            null_mut(),
        )
    } == 0
    {
        return Err(failure("Read effective Job limits"));
    }
    Ok(info)
}
fn ui_restrictions(job: HANDLE) -> Result<u32> {
    let mut info: JOBOBJECT_BASIC_UI_RESTRICTIONS = unsafe { zeroed() };
    if unsafe {
        QueryInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            (&mut info as *mut JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
            null_mut(),
        )
    } == 0
    {
        return Err(failure("Read exact owned Job UI restrictions"));
    }
    Ok(info.UIRestrictionsClass)
}
fn enforce_ui_restrictions(job: HANDLE) -> Result<()> {
    let info = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: REQUIRED_UI_RESTRICTIONS,
    };
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            (&info as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    } == 0
    {
        return Err(failure(
            "Set mandatory Job UI restrictions before payload execution",
        ));
    }
    if ui_restrictions(job)? != REQUIRED_UI_RESTRICTIONS {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "Job UI restrictions differ from the approved policy",
        ));
    }
    Ok(())
}
/// Exact limit flags of the run Job. `DIE_ON_UNHANDLED_EXCEPTION` makes Windows force
/// `SEM_NOGPFAULTERRORBOX` for every member, so a payload crash ends the process
/// silently instead of opening a hard-error box on the user's input desktop.
fn tree_job_flags() -> u32 {
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_JOB_TIME
}
/// Exact limit flags of the one-process payload leaf Job (same crash-dialog rule).
fn payload_job_flags() -> u32 {
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
}
fn verify_job_limits(job: HANDLE, sandbox: &Sandbox) -> Result<()> {
    let actual = limits(job)?;
    if actual.BasicLimitInformation.LimitFlags != tree_job_flags()
        || actual.BasicLimitInformation.ActiveProcessLimit != sandbox.limits.processes as u32
        || actual.BasicLimitInformation.PerJobUserTimeLimit
            != (sandbox.limits.cpu_seconds * 10_000_000) as i64
        || actual.JobMemoryLimit != sandbox.limits.memory_bytes as usize
        || ui_restrictions(job)? != REQUIRED_UI_RESTRICTIONS
    {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "Effective Job limits differ from the approved process-tree policy",
        ));
    }
    Ok(())
}
fn create_job(sandbox: &Sandbox) -> Result<OwnedHandle> {
    let mut requested: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    requested.BasicLimitInformation.LimitFlags = tree_job_flags();
    requested.BasicLimitInformation.ActiveProcessLimit = sandbox.limits.processes as u32;
    requested.BasicLimitInformation.PerJobUserTimeLimit =
        (sandbox.limits.cpu_seconds * 10_000_000) as i64;
    requested.JobMemoryLimit = sandbox.limits.memory_bytes as usize;
    create_verified_job(&requested)
}

fn create_payload_job() -> Result<OwnedHandle> {
    // At the smallest limit the outer Job gates the runner and the payload root; the one-process
    // leaf Job keeps the payload root from creating a child (the payload carries no child-process
    // restriction: it would also block the payload's own console host). The payload's console
    // host is started by the payload itself after the resume, so it is created inside this leaf
    // Job; the Job's process gate does not count it.
    let mut requested: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    requested.BasicLimitInformation.LimitFlags = payload_job_flags();
    requested.BasicLimitInformation.ActiveProcessLimit = 1;
    create_verified_job(&requested)
}

fn create_verified_job(requested: &JOBOBJECT_EXTENDED_LIMIT_INFORMATION) -> Result<OwnedHandle> {
    let job = unsafe { own(CreateJobObjectW(null(), null()))? };
    if unsafe {
        SetInformationJobObject(
            raw(&job),
            JobObjectExtendedLimitInformation,
            (requested as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(failure("Set mandatory aggregate Job limits"));
    }
    let actual = limits(raw(&job))?;
    if actual.BasicLimitInformation.LimitFlags != requested.BasicLimitInformation.LimitFlags
        || actual.BasicLimitInformation.ActiveProcessLimit
            != requested.BasicLimitInformation.ActiveProcessLimit
        || actual.BasicLimitInformation.PerJobUserTimeLimit
            != requested.BasicLimitInformation.PerJobUserTimeLimit
        || actual.JobMemoryLimit != requested.JobMemoryLimit
    {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "Job limits differ from the approved finite policy",
        ));
    }
    Ok(job)
}

fn bind_payload_job(outer: HANDLE, leaf: HANDLE, suspended: HANDLE) -> Result<()> {
    // A Job with UI limits cannot be nested during assignment. Establish membership
    // while the root is suspended, then enforce the UI limits on its ancestor.
    if unsafe { AssignProcessToJobObject(leaf, suspended) } == 0 {
        return Err(failure("Assign suspended payload to its one-process Job"));
    }
    for job in [outer, leaf] {
        let mut member = 0;
        if unsafe { IsProcessInJob(suspended, job, &mut member) } == 0 {
            return Err(failure("Verify suspended payload in both owned Jobs"));
        }
        if member == 0 {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Suspended payload is outside the approved Job hierarchy",
            ));
        }
    }
    let actual = limits(leaf)?.BasicLimitInformation;
    if actual.ActiveProcessLimit != 1 || actual.LimitFlags != payload_job_flags() {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "Suspended payload Job lost its one-process limit",
        ));
    }
    enforce_ui_restrictions(outer)
}
fn verify_account(token: HANDLE, expected: &str) -> Result<()> {
    let mut n = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, null_mut(), 0, &mut n);
    }
    let mut buffer = vec![0usize; (n as usize).div_ceil(size_of::<usize>())];
    if unsafe { GetTokenInformation(token, TokenUser, buffer.as_mut_ptr().cast(), n, &mut n) } == 0
    {
        return Err(failure("Read suspended runner identity"));
    }
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(failure("Format runner identity"));
    }
    let mut len = 0;
    unsafe {
        while *text.add(len) != 0 {
            len += 1;
        }
    }
    let actual = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe {
        LocalFree(text.cast());
    }
    let mut elevated = 0u32;
    if unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevated as *mut u32).cast(),
            4,
            &mut n,
        )
    } == 0
    {
        return Err(failure("Read suspended runner elevation"));
    }
    let mut kind = 0i32;
    if unsafe {
        GetTokenInformation(
            token,
            TokenType,
            (&mut kind as *mut i32).cast(),
            size_of::<i32>() as u32,
            &mut n,
        )
    } == 0
    {
        return Err(failure("Read suspended runner token type"));
    }
    if actual != expected || elevated != 0 || kind != TokenPrimary {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "Runner primary token identity/elevation differs from provisioned low-privilege account",
        ));
    }
    Ok(())
}

fn resolve_program(
    argv: &[String],
    workspace: &Path,
    roots: &[PathBuf],
    environment: &BTreeMap<String, String>,
) -> Result<Vec<String>> {
    if argv.is_empty()
        || argv.len() > 128
        || argv.iter().any(|a| a.len() > 8192 || a.contains('\0'))
    {
        return Err(WorkerError::new(
            "invalid_argv",
            "Invalid Windows process-tree argv",
        ));
    }
    let system = std::fs::canonicalize(system_directory()?)?;
    let mut executable = PathBuf::from(&argv[0]);
    if executable.extension().is_none() {
        executable.set_extension("exe");
    }
    let given = executable.as_path();
    if !given.is_absolute()
        && (given.has_root() || matches!(given.components().next(), Some(Component::Prefix(_))))
    {
        return Err(WorkerError::new(
            "invalid_argv",
            "Drive-relative and root-relative executables are ambiguous",
        ));
    }
    // A bare compiler/tool name denotes the approved toolchain. Running a
    // workspace executable is still possible through an explicit relative path.
    let bare = given.components().count() == 1 && !given.has_root();
    let tool_name = given.as_os_str().to_string_lossy().to_ascii_lowercase();
    let toolchain_only = bare
        && matches!(
            tool_name.as_str(),
            "cargo.exe" | "rustc.exe" | "rustdoc.exe" | "cl.exe" | "link.exe" | "lib.exe"
        );
    let candidates =
        if toolchain_only && tool_name == "rustc.exe" && environment.contains_key("RUSTC") {
            vec![PathBuf::from(&environment["RUSTC"])]
        } else if given.is_absolute() {
            vec![given.to_path_buf()]
        } else if !bare {
            vec![workspace.join(given)]
        } else {
            let mut paths = if toolchain_only {
                Vec::new()
            } else {
                vec![workspace.join(given), system.join(given)]
            };
            if let Some(path) = environment.get("PATH") {
                paths.extend(std::env::split_paths(path).map(|d| d.join(given)));
            }
            paths
        };
    let program = candidates
        .into_iter()
        .find_map(|path| std::fs::canonicalize(path).ok())
        .ok_or_else(|| {
            WorkerError::new(
                "invalid_argv",
                "Executable absent from explicit workspace/toolchain/System32 search paths",
            )
        })?;
    let in_toolchain = roots
        .iter()
        .any(|root| std::fs::canonicalize(root).is_ok_and(|root| program.starts_with(root)));
    if (toolchain_only && !in_toolchain)
        || (!program.starts_with(workspace) && !program.starts_with(system) && !in_toolchain)
        || !program.is_file()
        || !program
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return Err(WorkerError::new(
            "path_denied",
            "Executable outside provisioned runtime roots or not an .exe",
        ));
    }
    // All allow-root checks above ran on the canonical path. The program itself gets the
    // ordinary spelling: cmd.exe derives COMSPEC from its own image path, and programs that
    // read their module path would otherwise see `\?\`.
    let program = launch_spelling(&program)?;
    let mut argv = argv.to_vec();
    argv[0] = program.to_string_lossy().into_owned();
    Ok(argv)
}

/// The ordinary DOS spelling of a canonical `\?\X:\` path, or the path unchanged when it is
/// not such a local-drive path. `None` when the DOS spelling does not resolve back to the same
/// path (a name whose meaning changes under DOS path normalization): callers fail closed.
pub(super) fn ordinary_spelling(canonical: &Path) -> Option<PathBuf> {
    if !matches!(canonical.components().next(), Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::VerbatimDisk(_)))
    {
        return Some(canonical.to_path_buf());
    }
    // cmd.exe treats a \?\ drive path as UNC and silently changes its cwd or COMSPEC.
    // Only remove this local-drive spelling after the host's canonical boundary
    // check, and require the DOS spelling to resolve back to the same path.
    let wide: Vec<_> = canonical.as_os_str().encode_wide().collect();
    let ordinary = PathBuf::from(OsString::from_wide(&wide[4..]));
    (std::fs::canonicalize(&ordinary).ok()? == canonical).then_some(ordinary)
}

/// `MAX_PATH` counting the terminating NUL: a DOS-spelled image path must stay below it.
const DOS_PATH_LIMIT: usize = 260;

/// The spelling the executable is launched with: the ordinary one, so `cmd.exe` derives a usable
/// `COMSPEC` and programs reading their module path see no `\\?\` prefix. A path whose ordinary
/// spelling would not fit `MAX_PATH` keeps the verbatim one (the launch would fail otherwise); only
/// for that case the COMSPEC caveat remains. A spelling that changes identity is refused.
fn launch_spelling(canonical: &Path) -> Result<PathBuf> {
    let ordinary = ordinary_spelling(canonical).ok_or_else(|| {
        WorkerError::new(
            "path_denied",
            "Executable changes identity under Windows path normalization",
        )
    })?;
    if ordinary.as_os_str().encode_wide().count() >= DOS_PATH_LIMIT {
        return Ok(canonical.to_path_buf());
    }
    Ok(ordinary)
}

fn process_working_directory(canonical: &Path) -> Result<PathBuf> {
    ordinary_spelling(canonical).ok_or_else(|| {
        WorkerError::new(
            "path_denied",
            "Working directory changes identity under Windows path normalization",
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn supervise(
    sandbox: Sandbox,
    workspace: Workspace,
    writable: bool,
    argv: Vec<String>,
    cwd: String,
    cancel: CancellationToken,
    live: Option<Arc<LiveOutput>>,
    input: Vec<u8>,
    lease: Option<Arc<WorkspaceLease>>,
    completion: Arc<Mutex<Option<tokio::sync::oneshot::Sender<Result<ProcessOutput>>>>>,
    net_env: BTreeMap<String, String>,
    proxy_token: Option<String>,
) -> Result<ProcessOutput> {
    validate(&sandbox, writable)?;
    relative_path(&cwd)?;
    let config = sandbox.native.windows_process_tree.as_ref().unwrap();
    let p = if let Some(lease) = &lease {
        sandbox.admit_windows_workspace(&workspace, lease)?;
        lease.windows_tree.lock().unwrap().as_ref().unwrap().clone()
    } else {
        let p = Arc::new(windows_provision::load(
            &config.provisioning,
            &workspace.path,
        )?);
        p.try_lock_invocation()?;
        p.require_confirmed_cleanup()?;
        p.check_attachments()?;
        p
    };
    let argv = resolve_program(
        &argv,
        &workspace.path,
        &p.manifest.toolchain_roots,
        &p.manifest.toolchain_environment,
    )?;
    let current = std::fs::canonicalize(workspace.path.join(&cwd))?;
    if !current.starts_with(&workspace.path) {
        return Err(WorkerError::new(
            "path_denied",
            "Working directory escapes provisioned workspace",
        ));
    }
    let current = process_working_directory(&current)?;
    let system = system_directory()?;
    let windows = system
        .parent()
        .ok_or_else(|| WorkerError::new("sandbox_unavailable", "Missing Windows directory"))?;
    let mut env = p.manifest.toolchain_environment.clone();
    // Set by the host after the manifest keys, so no manifest or caller value survives.
    env.insert(
        windows_provision::OFFLINE_ENVIRONMENT_KEY.into(),
        windows_provision::OFFLINE_ENVIRONMENT_VALUE.into(),
    );
    env.insert(
        "CARGO_HOME".into(),
        p.manifest
            .private_temp
            .join("cargo")
            .to_string_lossy()
            .into_owned(),
    );
    for (key, value) in [
        ("SystemRoot", windows),
        ("WINDIR", windows),
        ("TEMP", p.manifest.private_temp.as_path()),
        ("TMP", p.manifest.private_temp.as_path()),
        ("USERPROFILE", p.manifest.private_temp.as_path()),
        ("HOME", p.manifest.private_temp.as_path()),
    ] {
        env.insert(key.into(), value.to_string_lossy().into_owned());
    }
    env.entry("PATH".into())
        .or_insert_with(|| system.to_string_lossy().into_owned());
    // Proxy variables exist only for a run whose proxy the host just started and validated
    // (windows_net_run); the runner accepts exactly this key set and checks every value again.
    let networked = !net_env.is_empty();
    env.extend(net_env);
    // Git settings of every run: no credential helper, and the attached folder (only that
    // one) trusted. `.git` stays write-denied for the sandbox; this only lets git read it.
    env.extend(windows_git_env::build(
        p.attachment_denied
            .is_some()
            .then_some(p.workspace.as_path()),
        networked,
    ));
    let desktop_nonce = format!("werk-tree-{}", uuid::Uuid::new_v4());
    let request = serde_json::to_vec(&windows_tree_runner::Request {
        version: 5,
        approved_process_limit: sandbox.limits.processes,
        appcontainer_sid: p.manifest.appcontainer_sid.clone(),
        writer_sid: p.manifest.writer_sid.clone(),
        desktop_nonce: desktop_nonce.clone(),
        user_sid: p.manifest.user_sid.clone(),
        host_sid: p.manifest.host_sid.clone(),
        argv,
        cwd: current,
        workspace: p.workspace.clone(),
        environment: env,
    })?;
    if request.len() > MAX_REQUEST || input.len() > 1024 * 1024 {
        return Err(WorkerError::new(
            "invalid_argv",
            "Runner request or stdin exceeds its bounded transport",
        ));
    }
    let prefix = format!("\\\\.\\pipe\\werk-tree-{}", uuid::Uuid::new_v4());
    let host = &p.manifest.host_sid;
    let user = &p.manifest.user_sid;
    let mut control = Pipe::create(&format!("{prefix}.control"), false, host, user)?;
    let mut stdin = Pipe::create(&format!("{prefix}.stdin"), false, host, user)?;
    let mut stdout = Pipe::create(&format!("{prefix}.stdout"), true, host, user)?;
    let mut stderr = Pipe::create(&format!("{prefix}.stderr"), true, host, user)?;
    let mut runner_ready = Pipe::create(&format!("{prefix}.ready"), true, host, user)?;
    let mut runner_ack = Pipe::create(&format!("{prefix}.ack"), false, host, user)?;
    let bootstrap_prefix = format!(r"\\.\pipe\werk-launch-{}", uuid::Uuid::new_v4());
    // Repeating the host SID grants no sandbox account access to bootstrap data.
    let mut launch_request =
        Pipe::create(&format!("{bootstrap_prefix}.request"), false, host, host)?;
    let mut launch_reply = Pipe::create(&format!("{bootstrap_prefix}.reply"), true, host, host)?;
    let mut launch_ack = Pipe::create(&format!("{bootstrap_prefix}.ack"), false, host, host)?;
    let launch_bytes = serde_json::to_vec(&windows_tree_launcher::Request {
        version: 4,
        provisioning: std::fs::canonicalize(&config.provisioning)?,
        manifest_digest: p.manifest_digest.clone(),
        workspace: workspace.path.clone(),
        pipe_prefix: prefix,
        environment: BTreeMap::new(),
    })?;
    if launch_bytes.len() > MAX_REQUEST {
        return Err(WorkerError::new(
            "invalid_argv",
            "Launcher request exceeds transport bound",
        ));
    }
    let job = create_job(&sandbox)?;
    let payload_job = (sandbox.limits.processes == windows_tree_runner::FULL_PROCESS_BUDGET)
        .then(create_payload_job)
        .transpose()?;
    let members = windows_tree_members::MemberTracker::new(&job)?;
    let mut parent = null_mut();
    if unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            GetCurrentProcess(),
            GetCurrentProcess(),
            &mut parent,
            SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            1,
            0,
        )
    } == 0
    {
        return Err(failure("Pin host identity for trusted launcher"));
    }
    let parent = unsafe { own(parent)? };
    let mut attributes = Attributes::new()?;
    let jobs = [raw(&job)];
    let inherited = [raw(&parent)];
    attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &inherited)?;
    let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    startup.lpAttributeList = attributes.pointer;
    let runner = wide(&p.manifest.runner)?;
    let mut command = quote(p.manifest.runner.as_os_str());
    for arg in [
        "--host-launcher".to_owned(),
        "--pipe-prefix".to_owned(),
        bootstrap_prefix,
        "--host-pid".to_owned(),
        unsafe { GetCurrentProcessId() }.to_string(),
        "--host-handle".to_owned(),
        (raw(&parent) as usize).to_string(),
    ] {
        command.push(32);
        command.extend(quote(OsStr::new(&arg)));
    }
    command.push(0);
    if command.len() > 32767 {
        return Err(WorkerError::new(
            "invalid_argv",
            "Launcher command exceeds Windows limit",
        ));
    }
    // Trusted bootstrap receives only a minimal local OS environment. Toolchain
    // paths and sandbox cwd do not affect loading code in the host account.
    let bootstrap_env = BTreeMap::from([
        (
            "SystemRoot".to_owned(),
            windows.to_string_lossy().into_owned(),
        ),
        ("WINDIR".to_owned(), windows.to_string_lossy().into_owned()),
        ("PATH".to_owned(), system.to_string_lossy().into_owned()),
    ]);
    let env_block = environment(&bootstrap_env)?;
    let working = wide(&system)?;
    if cancel.is_cancelled() {
        return Err(WorkerError::new(
            "cancelled",
            "Cancelled before trusted launcher",
        ));
    }
    let expected_user = user.clone();
    // The single pre-run scan of the attached folders for this payload, after every check that
    // can still refuse it: no payload can exist before `begin_invocation`, and none ever runs
    // unchecked. Its receipt lines travel with this Provisioning to the receipt.
    p.scan_attachment()?;
    if let Err(error) = p.begin_invocation() {
        p.abandon_attachment_scan();
        return Err(error);
    }
    let started = Instant::now();
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    if unsafe {
        CreateProcessW(
            runner.as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            1,
            CREATE_SUSPENDED
                | DETACHED_PROCESS
                | EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_ptr().cast(),
            working.as_ptr(),
            &startup.StartupInfo,
            &mut info,
        )
    } == 0
    {
        let error = failure("Create trusted launcher with atomic Job assignment");
        // A failed native creation/assignment may already have affected Job
        // accounting. Retain admission until even that partial attempt drains.
        let cleanup_started = Instant::now();
        loop {
            unsafe {
                TerminateJobObject(raw(&job), 1);
            }
            if members.confirmed_drain().unwrap_or(false) {
                break;
            }
            if cleanup_started.elapsed() > CLEANUP_REPORT_AFTER
                && let Some(tx) = completion.lock().unwrap().take()
            {
                let _ = tx.send(Err(WorkerError::new("cleanup_failed", format!(
                    "Failed launcher creation cleanup remains unconfirmed; admission retained: {}", members.diagnostics()
                ))));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        p.confirm_cleanup()?;
        // No launcher, so no payload: the check opened for it is owed nothing.
        p.abandon_attachment_scan();
        return Err(error);
    }
    // Successful CreateProcessW returns both owned handles. Establish the lease
    // owner immediately, before any fallible verification or pipe operation.
    let mut tree = Tree {
        job,
        payload_job,
        members,
        process: unsafe { OwnedHandle::from_raw_handle(info.hProcess) },
        auxiliary: Mutex::new(Vec::new()),
        desktop: Mutex::new(None),
        namespace: Mutex::new(None),
        desktop_name: Mutex::new(String::new()),
        completion: completion.clone(),
        pid: info.dwProcessId,
        cleaned: AtomicBool::new(false),
        _lease: lease,
        _provision: p,
    };
    let launcher_thread = unsafe { own(info.hThread)? };
    let mut member = 0;
    if unsafe { IsProcessInJob(raw(&tree.process), raw(&tree.job), &mut member) } == 0
        || member == 0
    {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "Trusted launcher is outside mandatory owned Job",
        ));
    }
    tree.members.register_known(raw(&tree.process))?;
    if unsafe { ResumeThread(raw(&launcher_thread)) } != 1 {
        return Err(failure("Resume verified trusted launcher"));
    }
    let mut offset = 0;
    let mut reply = Capture::new(8192);
    let ready = loop {
        if let Some(reason) = tree.members.failure() {
            return Err(reason);
        }
        if cancel.is_cancelled() {
            return Err(WorkerError::new(
                "cancelled",
                "Cancelled during trusted launcher handoff",
            ));
        }
        if started.elapsed() >= Duration::from_millis(sandbox.limits.timeout_ms) {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Trusted launcher handoff exceeded invocation timeout",
            ));
        }
        let reply_connected = launch_reply.connect(tree.pid)?;
        if reply_connected {
            launch_reply.drain(&mut reply, &None, false)?;
        }
        if reply.truncated {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Oversized trusted launcher reply",
            ));
        }
        if let Some(end) = reply.bytes.iter().position(|byte| *byte == b'\n') {
            break serde_json::from_slice::<windows_tree_launcher::Reply>(&reply.bytes[..end])?;
        }
        if let Some(code) = tree.exited()? {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                format!("Trusted launcher exited before handoff: {code}"),
            ));
        }
        let connected =
            reply_connected & launch_request.connect(tree.pid)? & launch_ack.connect(tree.pid)?;
        if connected && launch_request.handle.is_some() {
            offset += launch_request.write(&launch_bytes[offset..])?;
            if launch_request.handle.is_none() {
                return Err(WorkerError::new(
                    "process_io",
                    "Launcher closed request before delivery",
                ));
            }
            if offset == launch_bytes.len() {
                launch_request.handle.take();
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    let (pid, source_process, source_thread, source_token) = match ready {
        windows_tree_launcher::Reply::Ready {
            version: 4,
            pid,
            process_handle,
            thread_handle,
            token_handle,
        } => (pid, process_handle, thread_handle, token_handle),
        windows_tree_launcher::Reply::Failed {
            version: 4,
            message,
        } => {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                format!("Trusted launcher: {message}"),
            ));
        }
        _ => {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Unsupported trusted launcher reply",
            ));
        }
    };
    let launcher_process = raw(&tree.process);
    let pull = |source: u64, access: u32, options: u32| -> Result<OwnedHandle> {
        let source = usize::try_from(source)
            .ok()
            .filter(|h| *h != 0 && *h != usize::MAX)
            .ok_or_else(|| {
                WorkerError::new("sandbox_unavailable", "Invalid launcher handoff handle")
            })?;
        let mut handle = null_mut();
        if unsafe {
            DuplicateHandle(
                launcher_process,
                source as HANDLE,
                GetCurrentProcess(),
                &mut handle,
                access,
                0,
                options,
            )
        } == 0
        {
            return Err(failure("Pull retained suspended runner handle"));
        }
        unsafe { own(handle) }
    };
    let process = pull(source_process, 0, DUPLICATE_SAME_ACCESS)?;
    let launcher = std::mem::replace(&mut tree.process, process);
    tree.auxiliary.lock().unwrap().push(launcher);
    tree.pid = pid;
    // From the first successful pull, even a thread-copy failure is covered by
    // the native owner's retained-process fallback and lease lifetime.
    let thread = pull(source_thread, 0, DUPLICATE_SAME_ACCESS)?;
    if unsafe { GetProcessId(raw(&tree.process)) } != pid
        || unsafe { GetProcessIdOfThread(raw(&thread)) } != pid
    {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "Runner handoff process/thread identity mismatch",
        ));
    }
    member = 0;
    if unsafe { IsProcessInJob(raw(&tree.process), raw(&tree.job), &mut member) } == 0
        || member == 0
    {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "Suspended account runner did not inherit the exact owned Job",
        ));
    }
    tree.members.register_known(raw(&tree.process))?;
    // The authenticated launcher opened this actual child's primary token while
    // it was still suspended, then reverted before its reply. The host only
    // pulls query access; no impersonation or token-DACL expansion occurs here.
    let token = pull(source_token, TOKEN_QUERY, 0)?;
    verify_account(raw(&token), &expected_user)?;
    drop(token);
    // This still-suspended trusted runner will create its own fresh station.
    // UI restrictions are installed at its authenticated USER-object barrier,
    // before any untrusted payload can be created or resumed.
    if unsafe { SuspendThread(raw(&thread)) } != 1 || unsafe { ResumeThread(raw(&thread)) } != 2 {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "Runner was not initially suspended during handoff",
        ));
    }
    if launch_ack.write(&[1])? != 1 || launch_ack.handle.is_none() {
        return Err(WorkerError::new(
            "process_io",
            "Cannot acknowledge verified runner handoff",
        ));
    }
    launch_ack.handle.take();
    // Release the transient trusted-launcher slot before any payload can start.
    loop {
        match unsafe { WaitForSingleObject(raw(&tree.auxiliary.lock().unwrap()[0]), 0) } {
            WAIT_OBJECT_0 => break,
            WAIT_TIMEOUT => {}
            _ => return Err(failure("Wait retained trusted launcher")),
        }
        if cancel.is_cancelled()
            || started.elapsed() >= Duration::from_millis(sandbox.limits.timeout_ms)
        {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Interrupted while waiting for trusted launcher cleanup",
            ));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut launcher_exit = 0;
    if unsafe { GetExitCodeProcess(raw(&tree.auxiliary.lock().unwrap()[0]), &mut launcher_exit) }
        == 0
        || launcher_exit != 0
    {
        return Err(failure("Trusted launcher did not finish verified handoff"));
    }
    // Keep sole ownership through this last fallible startup step. Publishing
    // first would let a concurrent host snapshot retain the Arc and postpone
    // Tree::drop past an early error return, before cleanup was confirmed.
    if unsafe { ResumeThread(raw(&thread)) } != 1 {
        return Err(failure("Resume verified account runner"));
    }
    let tree = Arc::new(tree);
    active_trees()
        .lock()
        .unwrap()
        .insert(workspace.identity.clone(), Arc::downgrade(&tree));
    let mut timed_out = false;
    let mut cancelled = false;
    let mut request_offset = 0;
    let mut ready_capture = Capture::new(8192);
    let mut stage = 0u8;
    // Kept alive in tree.auxiliary throughout supervision and cleanup.
    let mut resumed_payload = None;
    let mut input_offset = 0;
    // One redactor per stream for the whole run: a token cut by a read boundary is still found.
    let mut out = Capture::with_redactor(
        sandbox.limits.output_bytes,
        proxy_token_redactor(proxy_token.as_deref()),
    );
    let mut err = Capture::with_redactor(
        sandbox.limits.output_bytes,
        proxy_token_redactor(proxy_token.as_deref()),
    );
    let result = (|| -> Result<i32> {
        loop {
            if let Some(reason) = tree.members.failure() {
                return Err(reason);
            }
            if cancel.is_cancelled() {
                cancelled = true;
                return Ok(1);
            }
            if started.elapsed() >= Duration::from_millis(sandbox.limits.timeout_ms) {
                timed_out = true;
                return Ok(1);
            }
            // The runner opens stderr first so startup errors can be observed
            // even if it fails before opening the remaining channels.
            let error_connected = stderr.connect(tree.pid)?;
            if error_connected {
                stderr.drain(&mut err, &live, true)?;
            }
            if let Some(code) = tree.exited()? {
                if let Some(process) = resumed_payload {
                    return confirmed_payload_exit(process, code);
                }
                return Ok(code);
            }
            let output_connected = stdout.connect(tree.pid)?;
            if output_connected {
                stdout.drain(&mut out, &live, false)?;
            }
            let ready_connected = runner_ready.connect(tree.pid)?;
            let ack_connected = runner_ack.connect(tree.pid)?;
            if ready_connected {
                runner_ready.drain(&mut ready_capture, &None, false)?;
                if ready_capture.truncated {
                    return Err(WorkerError::new(
                        "sandbox_unavailable",
                        "Oversized runner stage reply",
                    ));
                }
                if let Some(end) = ready_capture.bytes.iter().position(|byte| *byte == b'\n') {
                    if !ack_connected || ready_capture.bytes.len() != end + 1 {
                        return Err(WorkerError::new(
                            "sandbox_unavailable",
                            "Unexpected runner stage transport",
                        ));
                    }
                    let ready: windows_tree_runner::Ready =
                        serde_json::from_slice(&ready_capture.bytes[..end])?;
                    let pull = |source: u64, access: u32| -> Result<OwnedHandle> {
                        let source = usize::try_from(source)
                            .ok()
                            .filter(|h| *h != 0 && *h != usize::MAX)
                            .ok_or_else(|| {
                                WorkerError::new(
                                    "sandbox_unavailable",
                                    "Invalid runner stage handle",
                                )
                            })?;
                        let mut handle = null_mut();
                        if unsafe {
                            DuplicateHandle(
                                raw(&tree.process),
                                source as HANDLE,
                                GetCurrentProcess(),
                                &mut handle,
                                access,
                                0,
                                if access == 0 {
                                    DUPLICATE_SAME_ACCESS
                                } else {
                                    0
                                },
                            )
                        } == 0
                        {
                            return Err(failure("Pull retained runner stage handle"));
                        }
                        unsafe { own(handle) }
                    };
                    match (stage, ready) {
                        (
                            0,
                            windows_tree_runner::Ready::Objects {
                                version: 1,
                                desktop,
                                station_handle,
                                desktop_handle,
                            },
                        ) => {
                            let (_, nonce) = desktop.split_once('\\').ok_or_else(|| {
                                WorkerError::new(
                                    "sandbox_unavailable",
                                    "Missing private station name",
                                )
                            })?;
                            if nonce != desktop_nonce {
                                return Err(WorkerError::new(
                                    "sandbox_unavailable",
                                    "Runner changed the host's private desktop nonce",
                                ));
                            }
                            let mut resources = tree.desktop.lock().unwrap();
                            *resources = Some(unsafe {
                                windows_tree_desktop::HostResources::from_raw(
                                    null_mut(),
                                    null_mut(),
                                )
                            });
                            let resource = resources.as_mut().unwrap();
                            // Every successful USER duplication enters the trusted owner
                            // before the next fallible operation, including partial handoffs.
                            unsafe {
                                resource.adopt_station(pull(station_handle, 0)?.into_raw_handle())
                            };
                            unsafe {
                                resource.adopt_desktop(pull(desktop_handle, 0)?.into_raw_handle())
                            };
                            resource.verify_and_harden(
                                &desktop,
                                &tree._provision.manifest.host_sid,
                                &expected_user,
                                &tree._provision.manifest.appcontainer_sid,
                                &tree._provision.manifest.writer_sid,
                            )?;
                            *tree.desktop_name.lock().unwrap() = desktop;
                            if tree.payload_job.is_none() {
                                enforce_ui_restrictions(raw(&tree.job))?;
                            }
                            stage = 1;
                        }
                        (
                            1,
                            windows_tree_runner::Ready::Payload {
                                version: 3,
                                token_handle,
                                namespace_handle,
                                pid,
                                process_handle,
                                thread_handle,
                            },
                        ) => {
                            // Binding the one-process leaf Job needs PROCESS_SET_QUOTA.
                            let query_access = if sandbox.limits.processes
                                == windows_tree_runner::FULL_PROCESS_BUDGET
                            {
                                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA
                            } else {
                                PROCESS_QUERY_LIMITED_INFORMATION
                            };
                            let process = pull(
                                process_handle,
                                SYNCHRONIZE | query_access | PROCESS_TERMINATE,
                            )?;
                            let process_raw = raw(&process);
                            tree.auxiliary.lock().unwrap().push(process);
                            let thread = pull(
                                thread_handle,
                                THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME,
                            )?;
                            let mut member = 0;
                            if unsafe { GetProcessId(process_raw) } != pid
                                || unsafe { GetProcessIdOfThread(raw(&thread)) } != pid
                                || unsafe {
                                    IsProcessInJob(process_raw, raw(&tree.job), &mut member)
                                } == 0
                                || member == 0
                                || unsafe { SuspendThread(raw(&thread)) } != 1
                                || unsafe { ResumeThread(raw(&thread)) } != 2
                            {
                                return Err(WorkerError::new(
                                    "sandbox_unavailable",
                                    "Payload identity, initial suspension or exact owned Job membership changed",
                                ));
                            }
                            tree.members.register_known(process_raw)?;
                            if let Some(leaf) = &tree.payload_job {
                                bind_payload_job(raw(&tree.job), raw(leaf), process_raw)?;
                            }
                            verify_job_limits(raw(&tree.job), &sandbox)?;
                            let payload_token = pull(token_handle, TOKEN_QUERY)?;
                            let directory = pull(namespace_handle, READ_CONTROL | WRITE_DAC)?;
                            let manifest = &tree._provision.manifest;
                            let mut namespace = tree.namespace.lock().unwrap();
                            namespace.insert(super::windows_tree_package_namespace::PackageNamespaceGuard::prepare(
                                directory,
                                windows_provision::current_session()?,
                                &manifest.host_sid,
                                &expected_user,
                                &manifest.appcontainer_sid,
                                &manifest.writer_sid,
                                raw(&payload_token),
                            )?).apply()?;
                            if unsafe { ResumeThread(raw(&thread)) } != 1 {
                                return Err(failure("Resume verified payload on host"));
                            }
                            resumed_payload = Some(process_raw);
                            stage = 2;
                        }
                        _ => {
                            return Err(WorkerError::new(
                                "sandbox_unavailable",
                                "Unsupported or reordered runner stage",
                            ));
                        }
                    }
                    if runner_ack.write(&[stage])? != 1 || runner_ack.handle.is_none() {
                        return Err(WorkerError::new(
                            "process_io",
                            "Cannot acknowledge verified runner stage",
                        ));
                    }
                    ready_capture = Capture::new(8192);
                }
            }
            let connected = control.connect(tree.pid)?
                & stdin.connect(tree.pid)?
                & output_connected
                & error_connected
                & ready_connected
                & ack_connected;
            if connected {
                if control.handle.is_some() {
                    request_offset += control.write(&request[request_offset..])?;
                    if control.handle.is_none() {
                        return Err(WorkerError::new(
                            "process_io",
                            "Runner closed its control pipe before request delivery",
                        ));
                    }
                    if request_offset == request.len() {
                        control.handle.take();
                    }
                }
                if stdin.handle.is_some() {
                    if input_offset < input.len() {
                        input_offset += stdin.write(&input[input_offset..])?;
                    }
                    if input_offset == input.len() {
                        stdin.handle.take();
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    tree.terminate();
    let cleanup_started = Instant::now();
    while !tree.drained() {
        if cleanup_started.elapsed() > CLEANUP_REPORT_AFTER
            && let Some(tx) = completion.lock().unwrap().take()
        {
            let _=tx.send(Err(WorkerError::new("cleanup_failed",format!("Job drainage remains unconfirmed; supervisor retains workspace lease and invocation lock: {}", tree.members.diagnostics()))));
        }
        tree.terminate();
        std::thread::sleep(Duration::from_millis(20));
    }
    tree._provision.confirm_cleanup()?;
    // The job has drained and the invocation lock is still held: anything repository-like the
    // run created that the user's git or editor could run is recorded now.
    tree._provision.scan_attachment_after_run();
    tree.cleaned.store(true, Ordering::Release);
    active_trees().lock().unwrap().remove(&workspace.identity);
    if stdout.connected {
        stdout.drain_until_empty(&mut out, &live, false)?;
    }
    if stderr.connected {
        stderr.drain_until_empty(&mut err, &live, true)?;
    }
    // The pipes are empty for good: flush what the redactors still withheld, before the output
    // is assembled below.
    finish_stream(&mut out, &live, false);
    finish_stream(&mut err, &live, true);
    let exit_code = result?;
    if stage < 2 && !timed_out && !cancelled {
        // Before the authenticated payload handoff only the trusted runner can write stderr.
        let detail = String::from_utf8_lossy(&err.bytes[..err.bytes.len().min(512)]);
        return Err(WorkerError::new(
            "sandbox_unavailable",
            format!(
                "Runner exited with code {exit_code} before payload admission. {}",
                detail.trim()
            ),
        ));
    }
    let (total_processes, limit) = tree.members.observations();
    let output = ProcessOutput {
        // Startup cancellation and timeout can precede the first payload
        // instruction. No workload exit code exists in that case.
        exit_code: if cancelled || timed_out {
            resumed_payload.map(payload_exit).transpose()?
        } else {
            Some(exit_code)
        },
        stdout: String::from_utf8_lossy(&out.bytes).into_owned(),
        stderr: String::from_utf8_lossy(&err.bytes).into_owned(),
        truncated: out.truncated || err.truncated,
        timed_out,
        cancelled,
        observations: super::ProcessObservations {
            total_processes,
            limit,
        },
        network: None,
        attachment_notes: tree._provision.take_attachment_notes(),
    };
    // Release the native owner and lease after confirmed drain. The outer
    // supervisor thread publishes this result only after the remaining pipe,
    // thread and bootstrap handles have also left this function's scope.
    drop(tree);
    Ok(output)
}

/// Runs the network probe as a payload of this very tree (a copy of the runner from the
/// provisioned read-only network tree), with a short timeout and without any network.
struct TreeProbe {
    sandbox: Sandbox,
    workspace: Workspace,
    lease: Arc<WorkspaceLease>,
    cancel: CancellationToken,
}
#[async_trait::async_trait]
impl windows_net_run::ProbeRunner for TreeProbe {
    async fn run(
        &self,
        exe: &Path,
        probe: &windows_net_probe::ProbeArgs,
        keep: windows_net_run::RunKeep,
    ) -> Result<String> {
        let mut sandbox = self.sandbox.clone();
        sandbox.limits.timeout_ms = sandbox.limits.timeout_ms.min(60_000);
        sandbox.native.net_allowlist = Default::default();
        let mut argv = vec![exe.to_string_lossy().into_owned()];
        argv.extend(probe.to_argv());
        let output = run_supervised(
            &sandbox,
            &self.workspace,
            true,
            &argv,
            ".",
            self.cancel.child_token(),
            None,
            None,
            Some(self.lease.clone()),
            BTreeMap::new(),
            // The probe's output is the report; its proxy token never reaches the payload.
            None,
            // The probe's own proxy holds the range; the supervisor thread keeps it alive.
            Some(keep),
            false,
        )
        .await?;
        if output.cancelled {
            // A cancel of the parent (or of the probe) ends the run as `cancelled`: it is no
            // verdict about the fence and is never cached (plan I-1).
            return Err(WorkerError::new(
                "cancelled",
                "Process was cancelled during the network check",
            ));
        }
        if output.exit_code != Some(0) || output.timed_out {
            return Err(WorkerError::new(
                "network_probe_failed",
                format!("The probe ended with {:?}", output.exit_code),
            ));
        }
        Ok(output.stdout)
    }
}

/// Entry point of every payload run: decides the network (probe on first use, then the
/// proxy for exactly the lifetime of this run), then supervises the tree as before.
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
    lease: Option<Arc<WorkspaceLease>>,
) -> Result<ProcessOutput> {
    if sandbox.native.net_allowlist.is_empty() {
        return run_supervised(
            sandbox,
            workspace,
            writable,
            argv,
            cwd,
            cancel,
            live,
            stdin,
            lease,
            BTreeMap::new(),
            None,
            // No proxy: the range is held by a deny-all holder (when provisioned).
            None,
            true,
        )
        .await;
    }
    let lease = lease.unwrap_or_else(|| {
        Arc::new(crate::parallel::WorkspaceAccess::default())
            .try_acquire(workspace, true, "windows-process-tree")
            .expect("A new local workspace admission has no competing leases")
    });
    sandbox.admit_windows_workspace(workspace, &lease)?;
    let provision = lease.windows_tree.lock().unwrap().as_ref().cloned();
    let probe = TreeProbe {
        sandbox: sandbox.clone(),
        workspace: workspace.clone(),
        lease: lease.clone(),
        cancel: cancel.clone(),
    };
    // Every decision lives in `prepare_provision` (unit-tested for each class): approved hosts
    // that cannot be served fail the run here, before the payload and before the range is held
    // (design 3.8, D13). This shell only propagates the error.
    let plan = windows_net_run::prepare_provision(
        provision.as_deref(),
        &sandbox.native.net_allowlist,
        &probe,
        windows_net_run::global_cache(),
    )
    .await?;
    let (net_env, run) = match plan {
        windows_net_run::Plan::On(run) => (run.env.clone(), Some(run)),
        windows_net_run::Plan::Off => (BTreeMap::new(), None),
    };
    let result = run_supervised(
        sandbox,
        workspace,
        writable,
        argv,
        cwd,
        cancel,
        live,
        stdin,
        Some(lease),
        net_env,
        // The proxy token is redacted from the output of the run (both streams).
        run.as_ref().map(|r| r.token().to_owned()),
        // The supervisor thread keeps the proxy alive for the life of the Job.
        run.as_ref().map(|r| r.keepalive()),
        // With a running proxy it holds the range itself; otherwise a deny-all holder does.
        run.is_none(),
    )
    .await;
    // The proxy stops here, whatever the run's outcome was, except when the Job's end is
    // unconfirmed: payload processes may still be alive, so it keeps holding the range.
    let released = !matches!(&result, Err(e) if e.code == "cleanup_failed");
    let observed = run.map(|run| run.finish(released));
    result.map(|mut output| {
        output.network = observed;
        output
    })
}

struct CancelOnDrop(CancellationToken);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}
#[allow(clippy::too_many_arguments)]
async fn run_supervised(
    sandbox: &Sandbox,
    workspace: &Workspace,
    writable: bool,
    argv: &[String],
    cwd: &str,
    cancel: CancellationToken,
    live: Option<Arc<LiveOutput>>,
    stdin: Option<&str>,
    lease: Option<Arc<WorkspaceLease>>,
    net_env: BTreeMap<String, String>,
    proxy_token: Option<String>,
    proxy_keep: Option<windows_net_run::RunKeep>,
    hold_range: bool,
) -> Result<ProcessOutput> {
    // Direct SDK callers need the same admission before even cwd inspection.
    // The engine/builtin path already supplies this exact retained guard.
    let lease = Some(lease.unwrap_or_else(|| {
        Arc::new(crate::parallel::WorkspaceAccess::default())
            .try_acquire(workspace, true, "windows-process-tree")
            .expect("A new local workspace admission has no competing leases")
    }));
    sandbox.admit_windows_workspace(workspace, lease.as_ref().unwrap())?;
    // The persistent network filters let the sandbox account reach the proxy port range on
    // loopback in every run of a provisioning with the proxy option. Hold the whole range
    // BEFORE the payload exists and until its whole Job has ended (this function returns only
    // then); refuse the run when something else sits on a range port.
    let range_hold = if hold_range {
        let ports = lease
            .as_ref()
            .and_then(|l| l.windows_tree.lock().unwrap().as_ref().cloned())
            .and_then(|p| {
                p.manifest
                    .network_proxy
                    .as_ref()
                    .map(|n| (n.ports.start, n.ports.end))
            });
        windows_net_run::secure_range(&windows_net_run::Plan::Off, ports).await?
    } else {
        None
    };
    workspace.revalidate().await?;
    if cwd != "." {
        workspace.list(cwd, 20_000).await?;
    }
    // Moves into the supervisor thread: the range holder lives exactly as long as the Job,
    // even when this future is dropped (timeout, abort, runtime shutdown). The proxy's
    // listeners are Tokio tasks: they stop with the runtime, and the payload then simply has no
    // network (the held range keeps anything else from taking those ports).
    let run_guard = windows_net_run::RunGuard::new(range_hold, proxy_keep);
    let guard = CancelOnDrop(cancel.child_token());
    let worker_cancel = guard.0.clone();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let sandbox = sandbox.clone();
    let workspace = workspace.clone();
    let argv = argv.to_vec();
    let cwd = cwd.to_owned();
    let input = stdin.unwrap_or_default().as_bytes().to_vec();
    // The OS thread outlives Tokio tasks/runtimes and owns all cleanup resources.
    let completion = Arc::new(Mutex::new(Some(tx)));
    std::thread::Builder::new()
        .name("werk-windows-tree".into())
        .spawn(move || {
            let result = supervise(
                sandbox,
                workspace,
                writable,
                argv,
                cwd,
                worker_cancel,
                live,
                input,
                lease,
                completion.clone(),
                net_env,
                proxy_token,
            );
            // The Job has ended (or its end is unconfirmed: then the range stays held).
            if matches!(&result, Err(e) if e.code == "cleanup_failed") {
                run_guard.leak();
            } else {
                drop(run_guard);
            }
            if let Some(tx) = completion.lock().unwrap().take() {
                let _ = tx.send(result);
            }
        })
        .map_err(|e| {
            WorkerError::new(
                "sandbox_unavailable",
                format!("Start trusted Windows supervisor: {e}"),
            )
        })?;
    let result = rx.await.map_err(|_| {
        WorkerError::new(
            "cleanup_failed",
            "Trusted Windows supervisor failed; completion not confirmed",
        )
    })?;
    drop(guard);
    result
}

impl Sandbox {
    pub(crate) fn admit_windows_workspace(
        &self,
        workspace: &Workspace,
        lease: &Arc<WorkspaceLease>,
    ) -> Result<()> {
        let Some(config) = &self.native.windows_process_tree else {
            return Ok(());
        };
        let mut retained = lease.windows_tree.lock().unwrap();
        if retained.is_none() {
            let p = Arc::new(windows_provision::load(
                &config.provisioning,
                &workspace.path,
            )?);
            p.try_lock_invocation()?;
            p.require_confirmed_cleanup()?;
            p.check_attachments()?;
            *retained = Some(p);
        } else {
            // Every admission within a lease: the cleanup check first (no tree of this
            // provisioning may be alive), then the cheap attachment check. The walk runs once
            // per payload, in `supervise`, right before the payload can exist.
            let provision = retained.as_ref().unwrap();
            provision.require_confirmed_cleanup()?;
            provision.check_attachments()?;
        }
        // A trusted direct caller may retain and reuse a context. An existing
        // guard must not admit another tool after its background tree started.
        retained.as_ref().unwrap().require_confirmed_cleanup()
    }
}

impl Sandbox {
    /// Host-only observation of this process's owned Job; never exposed as a tool.
    #[doc(hidden)]
    pub fn windows_process_tree_snapshot(&self, workspace: &Workspace) -> Result<Value> {
        Ok(self.pin_windows_process_tree(workspace)?.0)
    }

    /// Return non-inheritable query/synchronize handles in process_ids order.
    /// Their object identities remain pinned after the Job membership check.
    #[doc(hidden)]
    pub fn pin_windows_process_tree(
        &self,
        workspace: &Workspace,
    ) -> Result<(Value, Vec<OwnedHandle>)> {
        let tree = active_trees()
            .lock()
            .unwrap()
            .get(&workspace.identity)
            .and_then(Weak::upgrade)
            .ok_or_else(|| {
                WorkerError::new(
                    "unknown_job",
                    "No active local process-tree Job for this workspace",
                )
            })?;
        let info = limits(raw(&tree.job))?;
        let mut storage =
            vec![0usize; 2 + info.BasicLimitInformation.ActiveProcessLimit as usize + 32];
        let list = storage
            .as_mut_ptr()
            .cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
        if unsafe {
            QueryInformationJobObject(
                raw(&tree.job),
                JobObjectBasicProcessIdList,
                list.cast(),
                (storage.len() * size_of::<usize>()) as u32,
                null_mut(),
            )
        } == 0
        {
            return Err(failure("Snapshot exact owned Job members"));
        }
        let count = unsafe { (*list).NumberOfProcessIdsInList } as usize;
        if unsafe { (*list).NumberOfAssignedProcesses } as usize != count {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "Incomplete Job membership observation",
            ));
        }
        let ids = unsafe { std::slice::from_raw_parts((*list).ProcessIdList.as_ptr(), count) };
        let mut processes = Vec::new();
        let mut pinned = Vec::new();
        for id in ids {
            let handle = unsafe {
                own(OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                    0,
                    *id as u32,
                ))?
            };
            let mut member = 0;
            if unsafe { IsProcessInJob(raw(&handle), raw(&tree.job), &mut member) } == 0
                || member == 0
            {
                return Err(failure("Pin exact Job member"));
            }
            processes.push(*id as u32);
            pinned.push(handle);
        }
        Ok((
            json!({"active_processes":tree.active()?,"process_ids":processes,"membership_verified":true,"runner_pid":tree.pid,"desktop":tree.desktop_name.lock().unwrap().clone(),
            "limits":{"ui_restrictions":ui_restrictions(raw(&tree.job))?,"processes":info.BasicLimitInformation.ActiveProcessLimit,"memory_bytes":info.JobMemoryLimit,"cpu_seconds":info.BasicLimitInformation.PerJobUserTimeLimit/10_000_000,
            "kill_on_close":info.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE != 0,"die_on_unhandled_exception":info.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION != 0,"breakaway":info.BasicLimitInformation.LimitFlags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK|JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK)!=0}}),
            pinned,
        ))
    }
}

/// The failure rule for a run with approved hosts, from the lease after the admission: the
/// provisioning state it recorded (Off, `Unavailable { code, .. }`, Proxy). Without a lease, or
/// before the admission recorded a provisioning, it passes and the backend decides at launch
/// (`windows_net_run::prepare_provision`), which stays the authority (D7-12).
pub(super) fn network_readiness(lease: Option<&WorkspaceLease>) -> Result<()> {
    let Some(lease) = lease else {
        return Ok(());
    };
    let guard = lease.windows_tree.lock().unwrap();
    match guard.as_ref() {
        Some(p) => windows_net_run::access_ready(&p.network),
        None => Ok(()),
    }
}

/// Whether the configured Windows tree was provisioned with the network option, read from its
/// manifest the way `ww sandbox net allow --global` does (no admission, no verification, no
/// lease). A manifest that cannot be read passes: the sandbox itself is reported as broken
/// elsewhere, and the launch decides.
pub(super) fn network_support(sandbox: &Sandbox) -> Result<()> {
    let Some(config) = sandbox.native.windows_process_tree.as_ref() else {
        return Ok(());
    };
    let provisioned = std::fs::read(&config.provisioning)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .map(|manifest| manifest.get("network_proxy").is_some_and(Value::is_object));
    match provisioned {
        Some(false) => windows_net_run::access_ready(&windows_provision::NetworkAccess::Off),
        _ => Ok(()),
    }
}

/// What the doctor reports for `capabilities.network_proxy`: the provisioning's network state
/// after the launch verification, and a failed fence verdict that this process cached for the
/// manifest (which stays until `ww` restarts).
///
/// The error is the fixed text of the failure rule (it can reach the model). The second value is
/// the stored cause of an `Unavailable` provisioning, **for the local doctor report only**
/// (`capabilities.network_proxy.cause`); it is never part of an error.
pub(super) async fn network_state(sandbox: &Sandbox) -> (Result<()>, Option<String>) {
    let p = match provisioning_for_network(sandbox).await {
        Ok(p) => p,
        Err(error) => return (Err(error), None),
    };
    let cause = windows_net_run::access_cause(&p.network);
    let state = windows_net_run::access_ready(&p.network).and_then(|()| {
        windows_net_run::cached_verdict(&p.manifest_digest, windows_net_run::global_cache())
    });
    (state, cause)
}

async fn provisioning_for_network(sandbox: &Sandbox) -> Result<windows_provision::Provisioning> {
    let config = sandbox.native.windows_process_tree.as_ref().unwrap();
    let manifest: Value = serde_json::from_slice(&std::fs::read(&config.provisioning)?)?;
    let path = manifest["workspace"]
        .as_str()
        .ok_or_else(|| WorkerError::new("sandbox_unavailable", "Missing provisioned workspace"))?;
    let workspace = Workspace::open(path).await?;
    windows_provision::load(&config.provisioning, &workspace.path)
}

pub(super) async fn doctor(sandbox: &Sandbox) -> Result<Value> {
    let config = sandbox.native.windows_process_tree.as_ref().unwrap();
    let metadata = std::fs::metadata(&config.provisioning)?;
    if metadata.len() > 65536 {
        return Err(WorkerError::new(
            "sandbox_unavailable",
            "Provisioning manifest exceeds limit",
        ));
    }
    let manifest: Value = serde_json::from_slice(&std::fs::read(&config.provisioning)?)?;
    let path = manifest["workspace"]
        .as_str()
        .ok_or_else(|| WorkerError::new("sandbox_unavailable", "Missing provisioned workspace"))?;
    let workspace = Workspace::open(path).await?;
    let descriptor = description(sandbox, &workspace, true)?;
    let argv = vec![
        system_directory()?
            .join("cmd.exe")
            .to_string_lossy()
            .into_owned(),
        "/d".into(),
        "/c".into(),
        "exit".into(),
        "0".into(),
    ];
    // The doctor probe never uses the network, whatever hosts are approved.
    let output = run_supervised(
        sandbox,
        &workspace,
        true,
        &argv,
        ".",
        CancellationToken::new(),
        None,
        None,
        None,
        BTreeMap::new(),
        None,
        None,
        true,
    )
    .await?;
    if output.exit_code != Some(0) || output.cancelled || output.timed_out {
        let stderr: String = output.stderr.chars().take(2048).collect();
        return Err(WorkerError::new(
            "sandbox_probe_failed",
            format!(
                "Provisioned Windows runner startup/exit probe failed: exit {:?}, timed_out {}, cancelled {}, stderr {stderr:?}",
                output.exit_code, output.timed_out, output.cancelled
            ),
        ));
    }
    Ok(descriptor)
}

#[cfg(test)]
mod exit_tests {
    use super::*;
    use std::os::windows::process::CommandExt;

    #[test]
    fn reserve_payload_slot_before_resuming_fixed_job_members() {
        let mut requested: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        requested.BasicLimitInformation.LimitFlags = payload_job_flags();
        requested.BasicLimitInformation.ActiveProcessLimit = 2;
        let outer = create_verified_job(&requested).unwrap();
        let leaf = create_payload_job().unwrap();
        let image = wide(system_directory().unwrap().join("cmd.exe")).unwrap();
        let jobs = [raw(&outer)];
        let mut attributes = Attributes::new().unwrap();
        attributes
            .set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)
            .unwrap();
        let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.lpAttributeList = attributes.pointer;
        let spawn = || {
            let mut command = wide("cmd.exe /d /c exit 37").unwrap();
            let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
            assert_ne!(
                unsafe {
                    CreateProcessW(
                        image.as_ptr(),
                        command.as_mut_ptr(),
                        null(),
                        null(),
                        0,
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | DETACHED_PROCESS,
                        null(),
                        null(),
                        &startup.StartupInfo,
                        &mut info,
                    )
                },
                0,
                "{}",
                std::io::Error::last_os_error(),
            );
            unsafe { (own(info.hProcess).unwrap(), own(info.hThread).unwrap()) }
        };
        let runner = spawn();
        let payload = spawn();
        bind_payload_job(raw(&outer), raw(&leaf), raw(&payload.0)).unwrap();
        assert_eq!(
            ui_restrictions(raw(&outer)).unwrap(),
            REQUIRED_UI_RESTRICTIONS
        );
        let mut runner_in_leaf = 0;
        assert_ne!(
            unsafe { IsProcessInJob(raw(&runner.0), raw(&leaf), &mut runner_in_leaf) },
            0
        );
        assert_eq!(runner_in_leaf, 0);
        for (process, thread) in [payload, runner] {
            assert_eq!(unsafe { ResumeThread(raw(&thread)) }, 1);
            assert_eq!(
                unsafe { WaitForSingleObject(raw(&process), 10_000) },
                WAIT_OBJECT_0
            );
            assert_eq!(confirmed_payload_exit(raw(&process), 37).unwrap(), 37);
        }
    }

    #[test]
    fn every_payload_job_requires_silent_crash_handling() {
        for flags in [tree_job_flags(), payload_job_flags()] {
            assert_ne!(flags & JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, 0);
            assert_ne!(flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0);
            assert_eq!(
                flags & (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK),
                0
            );
        }
        // A Job the kernel reports without the flag fails the leaf bind check.
        let leaf = create_payload_job().unwrap();
        assert_ne!(
            limits(raw(&leaf)).unwrap().BasicLimitInformation.LimitFlags
                & JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
            0
        );
        let mut stripped: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        stripped.BasicLimitInformation.LimitFlags =
            payload_job_flags() & !JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        stripped.BasicLimitInformation.ActiveProcessLimit = 1;
        let bare = create_verified_job(&stripped).unwrap();
        let outer = create_verified_job(&{
            let mut o: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            o.BasicLimitInformation.LimitFlags = payload_job_flags();
            o.BasicLimitInformation.ActiveProcessLimit = 2;
            o
        })
        .unwrap();
        let mut command = std::process::Command::new(system_directory().unwrap().join("cmd.exe"));
        command
            .args(["/d", "/c", "exit", "0"])
            .creation_flags(CREATE_SUSPENDED | CREATE_NO_WINDOW);
        let child = command.spawn().unwrap();
        let result = bind_payload_job(raw(&outer), raw(&bare), child.as_raw_handle());
        unsafe { TerminateProcess(child.as_raw_handle(), 1) };
        let mut child = child;
        let _ = child.wait();
        assert!(
            result.is_err(),
            "a payload Job without the flag must be refused"
        );
    }

    #[test]
    fn an_executable_keeps_the_verbatim_spelling_only_when_the_ordinary_one_is_too_long() {
        let fixture = tempfile::tempdir().unwrap();
        let mut dir = fixture.path().canonicalize().unwrap();
        let short = dir.join("tool.exe");
        std::fs::write(&short, []).unwrap();
        let launched = launch_spelling(&short).unwrap();
        assert!(!launched.to_string_lossy().starts_with(r"\\?\"));
        while dir.as_os_str().len() < 300 {
            dir.push("a-rather-long-directory-name");
        }
        std::fs::create_dir_all(&dir).unwrap();
        let long = dir.join("tool.exe");
        std::fs::write(&long, []).unwrap();
        // Verbatim stays: the DOS spelling would exceed MAX_PATH.
        assert_eq!(launch_spelling(&long).unwrap(), long);
        // And resolve_program accepts it under its (long) workspace.
        let args = resolve_program(
            &[long.to_string_lossy().into_owned()],
            &dir,
            &[],
            &BTreeMap::new(),
        )
        .unwrap();
        assert_eq!(PathBuf::from(&args[0]), long);
    }

    #[test]
    fn a_program_whose_spelling_changes_identity_is_refused_as_path_denied() {
        let fixture = tempfile::tempdir().unwrap();
        let base = fixture.path().canonicalize().unwrap();
        // `odd.` names another directory once the verbatim prefix is removed.
        let odd = base.join("odd.");
        std::fs::create_dir(&odd).unwrap();
        let program = odd.join("tool.exe");
        std::fs::write(&program, []).unwrap();
        let error = resolve_program(
            &[program.to_string_lossy().into_owned()],
            &base,
            &[],
            &BTreeMap::new(),
        )
        .unwrap_err();
        assert_eq!(error.code, "path_denied");
        assert!(error.message.contains("identity"), "{}", error.message);
    }

    #[test]
    fn verbatim_local_paths_get_the_ordinary_spelling_and_others_stay() {
        let fixture = tempfile::tempdir().unwrap();
        let canonical = fixture.path().canonicalize().unwrap();
        assert!(canonical.to_string_lossy().starts_with(r"\\?\"));
        let plain = ordinary_spelling(&canonical).unwrap();
        assert_eq!(plain.to_string_lossy(), canonical.to_string_lossy()[4..]);
        // Already ordinary, UNC and verbatim-UNC spellings are returned unchanged.
        for same in [
            r"C:\Windows",
            r"\\server\share\x",
            r"\\?\UNC\server\share\x",
        ] {
            assert_eq!(ordinary_spelling(Path::new(same)).unwrap(), Path::new(same));
        }
        // A name that does not resolve back to the same path is refused.
        assert_eq!(ordinary_spelling(&canonical.join("missing")), None);
        let other = canonical.join("a");
        std::fs::create_dir(&other).unwrap();
        // `a.` normalizes to `a` under DOS rules, so the verbatim spelling names another path.
        assert_eq!(ordinary_spelling(&canonical.join("a.")), None);
        assert!(ordinary_spelling(&other).is_some());
    }

    #[test]
    fn bare_compiler_names_are_bound_to_the_provisioned_toolchain() {
        let fixture = tempfile::tempdir().unwrap();
        let base = fixture.path().canonicalize().unwrap();
        let workspace = base.join("workspace");
        let bin = base.join("tools");
        std::fs::create_dir(&workspace).unwrap();
        std::fs::create_dir(&bin).unwrap();
        for path in [
            workspace.join("cargo.exe"),
            bin.join("cargo.exe"),
            bin.join("pinned-rustc.exe"),
        ] {
            std::fs::write(path, []).unwrap();
        }
        let roots = [bin.clone()];
        let mut environment = BTreeMap::from([
            ("PATH".into(), bin.display().to_string()),
            (
                "RUSTC".into(),
                bin.join("pinned-rustc.exe").display().to_string(),
            ),
        ]);
        let lookup = |name: &str, env: &BTreeMap<String, String>| {
            resolve_program(&[name.into()], &workspace, &roots, env)
                .map(|args| PathBuf::from(&args[0]))
        };
        assert_eq!(
            lookup("cargo", &environment).unwrap(),
            ordinary_spelling(&bin.join("cargo.exe").canonicalize().unwrap()).unwrap()
        );
        assert_eq!(
            lookup("rustc.exe", &environment).unwrap(),
            ordinary_spelling(&bin.join("pinned-rustc.exe").canonicalize().unwrap()).unwrap()
        );
        assert!(lookup("cargo", &BTreeMap::new()).is_err());
        // The launched image has the ordinary spelling, never `\\?\` (cmd derives COMSPEC from it).
        let launched = lookup("cargo", &environment).unwrap();
        assert!(
            !launched.to_string_lossy().starts_with(r"\\?\"),
            "{launched:?}"
        );
        assert_eq!(
            launched.canonicalize().unwrap(),
            bin.join("cargo.exe").canonicalize().unwrap()
        );
        assert_eq!(
            lookup(r".\cargo.exe", &environment).unwrap(),
            ordinary_spelling(&workspace.join("cargo.exe").canonicalize().unwrap()).unwrap()
        );
        environment.insert("PATH".into(), workspace.display().to_string());
        assert!(lookup("Cargo.EXE", &environment).is_err());
        assert!(lookup(r"C:cargo.exe", &environment).is_err());
    }

    #[test]
    fn require_signaled_payload_with_its_own_exit_code() {
        assert!(confirmed_payload_exit(unsafe { GetCurrentProcess() }, 0).is_err());
        let mut child = std::process::Command::new(system_directory().unwrap().join("cmd.exe"))
            .args(["/d", "/c", "exit", "37"])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        assert_eq!(child.wait().unwrap().code(), Some(37));
        assert!(confirmed_payload_exit(child.as_raw_handle(), 0).is_err());
        assert_eq!(
            confirmed_payload_exit(child.as_raw_handle(), 37).unwrap(),
            37
        );
    }

    /// A real private pipe: a proxy token that straddles two reads (and one more drain after
    /// the writer is gone) is replaced in the capture and in the live output, with the
    /// redactor kept across the calls. The chunk logic itself is tested everywhere in
    /// `runtime::redact`; this test runs `drain_chunks` and `finish_stream` for real.
    #[test]
    fn a_proxy_token_split_across_drain_calls_of_a_pipe_is_redacted() {
        use std::io::Write;
        const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sid = windows_provision::current_sid().unwrap();
        let name = format!(r"\\.\pipe\werk-redact-test-{}", uuid::Uuid::new_v4());
        let mut pipe = Pipe::create(&name, true, &sid, &sid).unwrap();
        let mut client = std::fs::OpenOptions::new().write(true).open(&name).unwrap();
        let mut connected = false;
        for _ in 0..200 {
            if pipe.connect(std::process::id()).unwrap() {
                connected = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(connected, "the test's own client connects");
        let live = Some(Arc::new(LiveOutput::default()));
        let mut capture = Capture::with_redactor(1 << 16, proxy_token_redactor(Some(TOKEN)));
        let (first, second) = TOKEN.split_at(23);
        client
            .write_all(format!("before {first}").as_bytes())
            .unwrap();
        pipe.drain(&mut capture, &live, false).unwrap();
        assert_eq!(
            capture.bytes, b"before ",
            "a possible token start is withheld"
        );
        client
            .write_all(format!("{second} after").as_bytes())
            .unwrap();
        pipe.drain(&mut capture, &live, false).unwrap();
        drop(client);
        pipe.drain_until_empty(&mut capture, &live, false).unwrap();
        finish_stream(&mut capture, &live, false);
        assert_eq!(capture.bytes, b"before <redacted> after");
        let log = live.as_ref().unwrap().stdout.blocking_lock();
        assert_eq!(log.bytes, b"before <redacted> after");
        assert_eq!(log.total, b"before <redacted> after".len());
        assert!(
            live.as_ref()
                .unwrap()
                .stderr
                .blocking_lock()
                .bytes
                .is_empty()
        );
    }
}
