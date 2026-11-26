//! Native qualification for the explicitly provisioned Windows process-tree mode.
//!
//! Set WW_WINDOWS_PROCESS_TREE_PROVISION to the protected manifest and
//! REQUIRE_WINDOWS_PROCESS_TREE=1 to require execution. Without provisioning the
//! acceptance case reports NOT RUN; the missing/malformed configuration tests
//! still run. Existing single-process CI remains a separate gate.
#![cfg(windows)]

use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::windows::{
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use werk_worker::{
    harness::HarnessConfig, policy::*, profiles::AgentProfile, providers::*, runtime::*, tools::*,
    *,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::ConvertSidToStringSidW, *},
    System::{
        Console::*,
        Diagnostics::ToolHelp::*,
        JobObjects::IsProcessInJob,
        Registry::*,
        StationsAndDesktops::*,
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, SE_GROUP_ENABLED, SE_GROUP_LOGON_ID},
        Threading::*,
    },
    UI::WindowsAndMessaging::*,
};

#[path = "fixtures/windows_tree_dns.rs"]
mod tree_dns;
#[path = "fixtures/windows_tree_network.rs"]
mod tree_network;
#[path = "fixtures/windows_tree_ui.rs"]
mod tree_ui;

const PROVISION_ENV: &str = "WW_WINDOWS_PROCESS_TREE_PROVISION";
const REQUIRED_ENV: &str = "REQUIRE_WINDOWS_PROCESS_TREE";
const PAYLOAD: &str = "process_tree_payload";
/// The payload tree's own hidden console is served by a console host: one more Job member and
/// one more slot of the process limit than the runner plus the payload tree.
const CONSOLE_HOST: usize = 1;
/// The smallest limit: runner, payload and console host; the payload can create no child.
const FULL_BUDGET: u64 = 2 + CONSOLE_HOST as u64;

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(Some(0)).collect()
}
fn registry_open(root: HKEY, path: &str, access: REG_SAM_FLAGS) -> bool {
    let mut key = std::ptr::null_mut();
    let status = unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, access, &mut key) };
    if status == ERROR_SUCCESS {
        unsafe {
            RegCloseKey(key);
        }
    }
    status == ERROR_SUCCESS
}
struct RegistryFixture(String);
fn registry_update_refused(status: WIN32_ERROR) -> bool {
    matches!(
        status,
        ERROR_ACCESS_DENIED | ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND
    )
}
impl RegistryFixture {
    fn set_marker(root: HKEY, path: &str, generation: usize, value: u8) -> WIN32_ERROR {
        let (_, suffix) = path.rsplit_once("Software\\WerkWorkerTreeTest-").unwrap();
        assert!(uuid::Uuid::parse_str(suffix).is_ok() && generation < 3);
        let mut key = std::ptr::null_mut();
        let opened =
            unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_SET_VALUE, &mut key) };
        if opened != ERROR_SUCCESS {
            return opened;
        }
        let status = unsafe {
            RegSetValueExW(
                key,
                wide(&format!("generation-{generation}")).as_ptr(),
                0,
                REG_BINARY,
                &value,
                1,
            )
        };
        assert_eq!(unsafe { RegCloseKey(key) }, ERROR_SUCCESS);
        status
    }

    fn read_marker(&self, generation: usize) -> u8 {
        let mut value = 0u8;
        let mut size = 1;
        let status = unsafe {
            RegGetValueW(
                HKEY_CURRENT_USER,
                wide(&self.0).as_ptr(),
                wide(&format!("generation-{generation}")).as_ptr(),
                RRF_RT_REG_BINARY,
                std::ptr::null_mut(),
                (&mut value as *mut u8).cast(),
                &mut size,
            )
        };
        assert_eq!((status, size), (ERROR_SUCCESS, 1));
        value
    }

    fn new() -> Self {
        let path = format!("Software\\WerkWorkerTreeTest-{}", uuid::Uuid::new_v4());
        let mut key = std::ptr::null_mut();
        assert_eq!(
            unsafe {
                RegCreateKeyExW(
                    HKEY_CURRENT_USER,
                    wide(&path).as_ptr(),
                    0,
                    std::ptr::null(),
                    REG_OPTION_NON_VOLATILE,
                    KEY_READ | KEY_WRITE,
                    std::ptr::null(),
                    &mut key,
                    std::ptr::null_mut(),
                )
            },
            ERROR_SUCCESS
        );
        unsafe {
            RegCloseKey(key);
        }
        Self(path)
    }
}
impl Drop for RegistryFixture {
    fn drop(&mut self) {
        let status = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, wide(&self.0).as_ptr()) };
        if status != ERROR_SUCCESS {
            if std::thread::panicking() {
                eprintln!("Synthetic registry key cleanup failed: {status}");
            } else {
                panic!("Synthetic registry key cleanup failed: {status}");
            }
        }
    }
}

#[test]
fn ordinary_registry_control_changes_only_the_named_generation() {
    let fixture = RegistryFixture::new();
    for generation in 0..3 {
        assert_eq!(
            RegistryFixture::set_marker(HKEY_CURRENT_USER, &fixture.0, generation, 17),
            ERROR_SUCCESS
        );
    }
    assert_eq!(
        RegistryFixture::set_marker(HKEY_CURRENT_USER, &fixture.0, 1, 93),
        ERROR_SUCCESS
    );
    assert_eq!(
        (
            fixture.read_marker(0),
            fixture.read_marker(1),
            fixture.read_marker(2)
        ),
        (17, 93, 17)
    );
}

fn payload_args() -> [&'static str; 4] {
    ["--ignored", "--exact", PAYLOAD, "--nocapture"]
}
fn write_json(path: impl AsRef<Path>, value: Value) {
    let path = path.as_ref();
    let temporary = path.with_extension("pending");
    fs::write(&temporary, value.to_string()).unwrap();
    fs::rename(temporary, path).unwrap();
}
fn read_json(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn birth(handle: HANDLE) -> u64 {
    let mut created: FILETIME = unsafe { std::mem::zeroed() };
    let mut exited = created;
    let mut kernel = created;
    let mut user = created;
    assert_ne!(
        unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) },
        0
    );
    ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64
}

struct Pinned(Vec<OwnedHandle>);
impl Pinned {
    fn from_ids(ids: &[u32]) -> Self {
        let mut result = Self(Vec::new());
        for pid in ids {
            let handle = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                    0,
                    *pid,
                )
            };
            assert!(
                !handle.is_null(),
                "Cannot pin live fixture process {pid}: {}",
                std::io::Error::last_os_error()
            );
            result
                .0
                .push(unsafe { OwnedHandle::from_raw_handle(handle) });
            assert_eq!(
                unsafe { WaitForSingleObject(handle, 0) },
                WAIT_TIMEOUT,
                "Fixture exited before pinning"
            );
        }
        result
    }
    fn assert_receipts(&self, ids: &[u32], directory: &Path) {
        for generation in 0..3 {
            let receipt = read_json(directory.join(format!("receipt-{generation}.json")));
            let pid = receipt["pid"].as_u64().unwrap() as u32;
            let index = ids
                .iter()
                .position(|value| *value == pid)
                .expect("Payload must be in the exact owned Job");
            assert_eq!(
                birth(self.0[index].as_raw_handle()),
                receipt["created"].as_u64().unwrap(),
                "PID identity changed before observation"
            );
            assert_eq!(receipt["generation"], generation);
            assert_eq!(receipt["in_job"], true);
            assert_eq!(receipt["breakaway_denied"], true);
        }
    }
    fn assert_all_stopped_now(&self) {
        for handle in &self.0 {
            assert_eq!(
                unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) },
                WAIT_OBJECT_0,
                "Cleanup returned while a pinned Job member was still alive"
            );
        }
    }
    fn wait_after_abrupt_host_death(&self) {
        // Host termination has no cleanup-return promise. Kill-on-close may
        // complete asynchronously, so only this separately labelled case waits.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        for handle in &self.0 {
            let remaining = deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_millis() as u32;
            assert_eq!(
                unsafe { WaitForSingleObject(handle.as_raw_handle(), remaining) },
                WAIT_OBJECT_0,
                "Kill-on-close did not stop a retained member after abrupt host death"
            );
        }
        self.assert_all_stopped_now();
    }
}
impl Drop for Pinned {
    fn drop(&mut self) {
        // Emergency cleanup uses retained handles, never a reopened PID. It
        // cannot convert a failed assertion into successful qualification.
        for handle in &self.0 {
            if unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) } == WAIT_TIMEOUT {
                unsafe {
                    TerminateProcess(handle.as_raw_handle(), 77);
                    WaitForSingleObject(handle.as_raw_handle(), 10_000);
                }
            }
        }
    }
}
struct Host(Child);
impl Drop for Host {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

struct Fixture {
    manifest: PathBuf,
    provision: Value,
    workspace: Workspace,
    sandbox: Sandbox,
}
impl Fixture {
    async fn configured() -> Option<Self> {
        let Some(manifest) = std::env::var_os(PROVISION_ENV).map(PathBuf::from) else {
            assert_ne!(
                std::env::var(REQUIRED_ENV).as_deref(),
                Ok("1"),
                "{REQUIRED_ENV}=1 requires {PROVISION_ENV}; native acceptance did not execute"
            );
            eprintln!(
                "NOT RUN: native process-tree qualification requires {PROVISION_ENV}; set {REQUIRED_ENV}=1 to make missing provisioning fail"
            );
            return None;
        };
        let provision = read_json(&manifest);
        let workspace = Workspace::open(
            provision["workspace"]
                .as_str()
                .expect("Provisioned workspace missing"),
        )
        .await
        .unwrap();
        let sandbox = Sandbox {
            native: NativeSandboxConfig {
                windows_process_tree: Some(WindowsProcessTreeConfig {
                    provisioning: manifest.clone(),
                }),
                ..Default::default()
            },
            limits: ProcessLimits {
                processes: 4 + CONSOLE_HOST as u64,
                timeout_ms: 20_000,
                memory_bytes: 512 << 20,
                cpu_seconds: 10,
                ..Default::default()
            },
            ..Default::default()
        };
        // Verify the chosen host profile before any payload or fixture is run.
        let description = sandbox
            .execution_description(&workspace, true)
            .await
            .unwrap();
        // Schema 15 is written only for a provisioning with network proxy ports;
        // every other provisioning writes schema 14 (the account conditions of both
        // also grant the package SID and their runner passes git settings and sets the
        // silent crash error mode; older
        // schemas are refused at launch).
        let expected_schema = if provision
            .get("network_proxy")
            .is_some_and(|proxy| !proxy.is_null())
        {
            15
        } else {
            14
        };
        assert_eq!(provision["schema_version"], expected_schema);
        assert!(
            provision["appcontainer_sid"]
                .as_str()
                .is_some_and(|sid| sid.starts_with("S-1-15-2-"))
        );
        assert_eq!(
            description["appcontainer_sid"],
            provision["appcontainer_sid"]
        );
        assert_eq!(description["appcontainer_capabilities"], json!([]));
        let writer = provision["writer_sid"].as_str().unwrap();
        assert!(writer.starts_with("S-1-5-21-"));
        assert_ne!(provision["writer_sid"], provision["user_sid"]);
        assert_eq!(description["writer_sid"], writer);
        let weight = u16::try_from(
            provision["network_sublayer_weight"]
                .as_u64()
                .expect("Provisioning must bind the actual WFP sublayer weight"),
        )
        .unwrap();
        assert_eq!(description["network_sublayer_weight"], weight);
        assert_eq!(
            description["network_sublayer_key"],
            provision["network_sublayer_key"]
        );

        // Exercise the real ACL/account/WFP validation with one altered receipt
        // field. The sibling inherits the protected provisioning directory ACL;
        // leave the original receipt and installed WFP state untouched.
        let original_bytes = fs::read(&manifest).unwrap();
        let changed_manifest = tempfile::Builder::new()
            .prefix("ww-tree-weight-mismatch-")
            .suffix(".json")
            .tempfile_in(manifest.parent().unwrap())
            .unwrap()
            .into_temp_path();
        // into_temp_path closes the creation handle; fs::write also closes its
        // handle before load pins trusted files with restrictive sharing modes.
        let mut changed = provision.clone();
        changed["network_sublayer_weight"] = json!(weight ^ 1);
        fs::write(&changed_manifest, serde_json::to_vec(&changed).unwrap()).unwrap();
        let mut changed_sandbox = sandbox.clone();
        changed_sandbox
            .native
            .windows_process_tree
            .as_mut()
            .unwrap()
            .provisioning = changed_manifest.to_path_buf();
        let error = changed_sandbox
            .execution_description(&workspace, true)
            .await
            .expect_err("A changed WFP sublayer weight must prevent profile selection");
        assert_eq!(error.code, "sandbox_unavailable");
        assert!(
            error
                .message
                .starts_with("Required network sublayer weight changed"),
            "Expected the specific WFP readback mismatch, got {error}"
        );
        assert_eq!(fs::read(&manifest).unwrap(), original_bytes);
        changed_manifest.close().unwrap();
        println!(
            "NATIVE_TREE_WFP_WEIGHT_RECEIPT_OK {}",
            json!({"effective_weight":weight,"rejected_weight":weight ^ 1})
        );
        Some(Self {
            manifest,
            provision,
            workspace,
            sandbox,
        })
    }
    fn case(&self, mode: &str) -> tempfile::TempDir {
        let directory = tempfile::Builder::new()
            .prefix("ww-tree-test-")
            .tempdir_in(&self.workspace.path)
            .unwrap();
        // Copy bytes into the fresh provisioned ACL hierarchy; do not copy the
        // host executable's security descriptor into the dedicated workspace.
        fs::write(
            directory.path().join("probe.exe"),
            fs::read(std::env::current_exe().unwrap()).unwrap(),
        )
        .unwrap();
        fs::write(
            directory.path().join("source.txt"),
            b"workspace lease control",
        )
        .unwrap();
        write_json(directory.path().join("plan.json"), json!({"mode":mode}));
        directory
    }
    fn arguments(&self, directory: &Path) -> Value {
        let mut argv = vec![directory.join("probe.exe").to_string_lossy().into_owned()];
        argv.extend(payload_args().map(str::to_owned));
        json!({"argv":argv,"cwd":directory.strip_prefix(&self.workspace.path).unwrap().to_string_lossy()})
    }
    fn snapshot(&self, directory: &Path, expected: usize) -> Pinned {
        self.snapshot_range(directory, expected..=expected, expected == 4 + CONSOLE_HOST)
    }
    fn snapshot_range(
        &self,
        directory: &Path,
        expected: std::ops::RangeInclusive<usize>,
        check_generation_receipts: bool,
    ) -> Pinned {
        let (snapshot, members) = self
            .sandbox
            .pin_windows_process_tree(&self.workspace)
            .unwrap();
        let ids: Vec<u32> = serde_json::from_value(snapshot["process_ids"].clone()).unwrap();
        let mut pinned = Pinned(Vec::with_capacity(ids.len()));
        let mut observations = Vec::with_capacity(ids.len());
        assert_eq!(members.len(), ids.len());
        for (pid, member) in ids.iter().zip(&members) {
            let handle = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                    0,
                    *pid,
                )
            };
            if handle.is_null() {
                let error = unsafe { GetLastError() };
                observations.push(json!({"pid":pid,"open_error":error}));
                continue;
            }
            let owned = unsafe { OwnedHandle::from_raw_handle(handle) };
            // Only a handle to the exact previously verified member may be
            // retained for test cleanup, even when a PID races with exit.
            assert_ne!(
                unsafe { CompareObjectHandles(handle, member.as_raw_handle()) },
                0
            );
            pinned.0.push(owned);
        }
        // All members are pinned before the first wait. A process still alive
        // when checked was therefore also alive at the beginning of this pass.
        for member in &pinned.0 {
            let handle = member.as_raw_handle();
            let pid = unsafe { GetProcessId(handle) };
            let wait = unsafe { WaitForSingleObject(handle, 0) };
            let wait_error = (wait == WAIT_FAILED).then(|| unsafe { GetLastError() });
            let mut observed = json!({"pid":pid,"wait_timeout_ms":0,"wait_result":wait});
            if let Some(error) = wait_error {
                observed["wait_error"] = json!(error);
            }
            observations.push(observed);
        }
        // Pin and zero-time-check every reported PID before metadata queries or
        // log/file output introduce additional delay into the observation.
        for (handle, observed) in pinned.0.iter().zip(
            observations
                .iter_mut()
                .filter(|value| value.get("wait_result").is_some()),
        ) {
            let handle = handle.as_raw_handle();
            let mut created: FILETIME = unsafe { std::mem::zeroed() };
            let mut exited = created;
            let mut kernel = created;
            let mut user = created;
            if unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) }
                == 0
            {
                observed["times_error"] = json!(unsafe { GetLastError() });
            } else {
                observed["created"] =
                    json!(((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64);
                observed["exited"] =
                    json!(((exited.dwHighDateTime as u64) << 32) | exited.dwLowDateTime as u64);
            }
            let mut path = vec![0u16; 32768];
            let mut length = path.len() as u32;
            if unsafe { QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut length) } == 0
            {
                observed["image_error"] = json!(unsafe { GetLastError() });
            } else {
                observed["image"] = json!(String::from_utf16_lossy(&path[..length as usize]));
            }
            let mut exit_code = 0;
            if unsafe { GetExitCodeProcess(handle, &mut exit_code) } == 0 {
                observed["exit_code_error"] = json!(unsafe { GetLastError() });
            } else {
                observed["exit_code"] = json!(exit_code);
            }
        }
        // Emit the complete unfiltered report before any expectations can panic.
        // The native --nocapture log survives fixture directory cleanup.
        println!("NATIVE_TREE_JOB_SNAPSHOT {snapshot}");
        let diagnostics = json!({"snapshot":snapshot,"expected_members":{"min":expected.start(),"max":expected.end()},"observations":observations});
        println!("NATIVE_TREE_JOB_MEMBER_DIAGNOSTICS {diagnostics}");
        write_json(
            directory.join("host-snapshot-diagnostics.json"),
            diagnostics,
        );
        assert_eq!(snapshot["membership_verified"], true, "{snapshot}");
        assert_eq!(
            snapshot["limits"]["processes"], self.sandbox.limits.processes,
            "{snapshot}"
        );
        assert_eq!(
            snapshot["limits"]["memory_bytes"], self.sandbox.limits.memory_bytes,
            "{snapshot}"
        );
        assert_eq!(
            snapshot["limits"]["cpu_seconds"], self.sandbox.limits.cpu_seconds,
            "{snapshot}"
        );
        assert_eq!(snapshot["limits"]["kill_on_close"], true, "{snapshot}");
        assert_eq!(snapshot["limits"]["breakaway"], false, "{snapshot}");
        assert_eq!(
            snapshot["limits"]["die_on_unhandled_exception"], true,
            "{snapshot}"
        );
        assert_eq!(snapshot["limits"]["ui_restrictions"], 0xff, "{snapshot}");
        assert_eq!(
            ids.iter().collect::<BTreeSet<_>>().len(),
            ids.len(),
            "Duplicate Job members: {snapshot}; observations: {observations:?}"
        );
        assert!(
            expected.contains(&ids.len()),
            "Unexpected Job member count (expected {expected:?}): {snapshot}"
        );
        assert!(
            ids.len() <= self.sandbox.limits.processes as usize,
            "Live Job members exceed the approved process limit: {snapshot}"
        );
        assert_eq!(snapshot["active_processes"], ids.len(), "{snapshot}");
        assert_eq!(
            pinned.0.len(),
            ids.len(),
            "Cannot pin every Job member: {observations:?}"
        );
        for observation in &observations {
            assert_eq!(
                observation["wait_result"], WAIT_TIMEOUT,
                "Fixture exited before pinning: {observation}"
            );
        }
        if check_generation_receipts {
            pinned.assert_receipts(&ids, directory);
        }
        // This receipt is also the abrupt-host-death synchronization gate. Do
        // not publish it until every limit, member and live-handle check passed.
        write_json(directory.join("host-snapshot.json"), snapshot);
        pinned
    }
    async fn snapshot_with_cleanup(
        &self,
        directory: &Path,
        expected: usize,
        run: &RunHandle,
        engine: &WorkerEngine,
    ) -> Pinned {
        self.assert_with_cleanup(run, engine, || self.snapshot(directory, expected))
            .await
    }
    async fn assert_with_cleanup<T>(
        &self,
        run: &RunHandle,
        engine: &WorkerEngine,
        check: impl FnOnce() -> T,
    ) -> T {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(check)) {
            Ok(value) => value,
            Err(original_panic) => {
                // The original observation has already failed. Keep the Tokio
                // runtime alive while the real supervisor confirms cleanup;
                // cleanup success must never turn that assertion into a pass.
                let snapshot = self.sandbox.windows_process_tree_snapshot(&self.workspace);
                println!("NATIVE_TREE_FAILURE_JOB_SNAPSHOT {snapshot:?}");
                let cancel_error = run
                    .cancel(
                        "Native snapshot assertion failed",
                        "snapshot-failure-cleanup",
                    )
                    .await
                    .err()
                    .map(|error| error.to_string());
                let close_error = engine.close().await.err().map(|error| error.to_string());
                let marker = self.manifest.with_file_name("incomplete-run.json");
                let marker_absent = match fs::symlink_metadata(&marker) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(true),
                    Ok(_) => Some(false),
                    Err(error) => {
                        eprintln!(
                            "Cannot inspect cleanup marker {}: {error}",
                            marker.display()
                        );
                        None
                    }
                };
                println!(
                    "NATIVE_TREE_SNAPSHOT_FAILURE_CLEANUP {}",
                    json!({"cancel_error":cancel_error,"close_error":close_error,"marker_absent":marker_absent})
                );
                std::panic::resume_unwind(original_panic);
            }
        }
    }
}
async fn wait_for(path: impl AsRef<Path>) {
    wait_for_within(path, Duration::from_secs(15)).await;
}
async fn wait_for_within(path: impl AsRef<Path>, timeout: Duration) {
    let path = path.as_ref();
    tokio::time::timeout(timeout, async {
        while !path.is_file() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("Native fixture did not signal {}", path.display()));
}
fn call(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        id: id("tree-call"),
        name: name.into(),
        arguments,
    }
}
fn profile() -> AgentProfile {
    AgentProfile {
        schema_version: 1,
        name: "windows-tree-qualification".into(),
        prompt: "Exercise native process-tree contracts".into(),
        tools: [
            "process.run",
            "process.start",
            "process.status",
            "process.wait",
            "process.cancel",
            "files.read",
        ]
        .map(str::to_owned)
        .to_vec(),
        skills: vec![],
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Run,
    Cancel,
    Hold,
}
#[derive(Default)]
struct CompletionProbe {
    handles: Mutex<Vec<OwnedHandle>>,
    observations: Mutex<Vec<(String, Vec<u32>)>>,
    results: Mutex<Vec<(String, ToolResult)>>,
}
impl CompletionProbe {
    fn pin(&self, pinned: &Pinned) {
        let mut handles = self.handles.lock().unwrap();
        assert!(handles.is_empty(), "Pin each invocation only once");
        *handles = pinned
            .0
            .iter()
            .map(|handle| handle.try_clone().unwrap())
            .collect();
    }
    fn assert_completed_at_tool_return(&self) {
        let observations = self.observations.lock().unwrap();
        assert!(
            !observations.is_empty(),
            "No completed tool return was observed"
        );
        for (tool, states) in observations.iter() {
            assert!(
                !states.is_empty(),
                "Completion observation requires retained handles"
            );
            assert!(
                states.iter().all(|state| *state == WAIT_OBJECT_0),
                "{tool} returned completion while retained process handles were not signaled: {states:?}"
            );
            println!(
                "NATIVE_TREE_IMMEDIATE_RETURN_OK {}",
                json!({"tool":tool,"wait_timeout_ms":0,"handle_states":states})
            );
        }
    }
}
struct ObserveCompletion {
    inner: Arc<dyn Tool>,
    probe: Arc<CompletionProbe>,
}
#[async_trait::async_trait]
impl Tool for ObserveCompletion {
    fn definition(&self) -> ToolDefinition {
        self.inner.definition()
    }
    async fn prepare(&self, args: Value, context: &ToolContext) -> Result<Value> {
        self.inner.prepare(args, context).await
    }
    async fn execute(&self, prepared: Value, context: &ToolContext) -> Result<ToolResult> {
        let name = self.inner.definition().name;
        let result = self.inner.execute(prepared, context).await;
        // Inspect the original retained process handles immediately at the
        // builtin's return, before another model turn, file call or Engine close.
        let states: Vec<_> = self
            .probe
            .handles
            .lock()
            .unwrap()
            .iter()
            .map(|handle| unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) })
            .collect();
        let completed = name == "process.run"
            || result
                .as_ref()
                .is_ok_and(|result| result.data["status"] == "finished");
        if completed {
            // Retain the builtin result only after the immediate handle sample.
            // Engine persistence may replace large output with an artifact link.
            if let Ok(result) = &result {
                self.probe
                    .results
                    .lock()
                    .unwrap()
                    .push((name.clone(), result.clone()));
            }
            println!(
                "NATIVE_TREE_TOOL_RETURN {}",
                json!({"tool":name,"result":result})
            );
        }
        if completed && !states.is_empty() {
            self.probe.observations.lock().unwrap().push((name, states));
        }
        result
    }
}
struct Provider {
    step: AtomicUsize,
    arguments: Value,
    source: String,
    mode: Mode,
    observed: tokio::sync::Notify,
    release: tokio::sync::Notify,
    completion: Arc<CompletionProbe>,
}
#[async_trait::async_trait]
impl ModelProvider for Provider {
    fn identity(&self) -> String {
        "native-process-tree-qualification".into()
    }
    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            tool_calling: Support::Supported,
            ..Default::default()
        }
    }
    async fn stream(&self, request: ModelRequest) -> Result<ModelStream> {
        let results: Vec<Value> = request
            .messages
            .iter()
            .filter(|m| m.role == Role::Tool)
            .filter_map(|m| serde_json::from_str(&m.content).ok())
            .collect();
        let job = results
            .iter()
            .find_map(|v| v["data"]["job_id"].as_str())
            .map(str::to_owned);
        let step = self.step.fetch_add(1, Ordering::SeqCst);
        let turn = if self.mode == Mode::Run {
            match step {
                0 => ScriptedTurn::calls(
                    "Run a native process tree",
                    vec![call("process.run", self.arguments.clone())],
                ),
                1 => ScriptedTurn::calls(
                    "Acquire workspace after cleanup",
                    vec![call("files.read", json!({"path":self.source}))],
                ),
                _ => ScriptedTurn::text("Native process completed."),
            }
        } else {
            match step {
                0 => ScriptedTurn::calls(
                    "Start a native process tree",
                    vec![call("process.start", self.arguments.clone())],
                ),
                1 => ScriptedTurn::calls(
                    "Check active job and held lease",
                    vec![
                        call("process.status", json!({"job_id":job})),
                        call("files.read", json!({"path":self.source})),
                    ],
                ),
                2 => {
                    assert!(
                        results.iter().any(|v| v["error_code"] == "workspace_busy"),
                        "Background job did not retain its workspace lease: {results:?}"
                    );
                    self.observed.notify_one();
                    if self.mode == Mode::Hold {
                        return Ok(Box::pin(futures_util::stream::pending()));
                    }
                    self.release.notified().await;
                    ScriptedTurn::calls(
                        "Cancel the owned native tree",
                        vec![call("process.cancel", json!({"job_id":job}))],
                    )
                }
                3 => ScriptedTurn::calls(
                    "Wait for confirmed cleanup",
                    vec![call(
                        "process.wait",
                        json!({"job_id":job,"timeout_ms":10000}),
                    )],
                ),
                4 => ScriptedTurn::calls(
                    "Acquire workspace after confirmed cleanup",
                    vec![call("files.read", json!({"path":self.source}))],
                ),
                _ => ScriptedTurn::text("Native background cleanup completed."),
            }
        };
        ScriptedProvider::new(vec![turn]).stream(request).await
    }
}
async fn launch(
    fixture: &Fixture,
    directory: &Path,
    arguments: Value,
    mode: Mode,
) -> (WorkerEngine, RunHandle, Arc<Provider>) {
    let provider = Arc::new(Provider {
        step: AtomicUsize::new(0),
        arguments,
        source: directory
            .join("source.txt")
            .strip_prefix(&fixture.workspace.path)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/"),
        mode,
        observed: tokio::sync::Notify::new(),
        release: tokio::sync::Notify::new(),
        completion: Arc::new(CompletionProbe::default()),
    });
    let builtins = ToolRegistry::builtins().unwrap();
    let mut tools = ToolRegistry::default();
    for name in profile().tools {
        let inner = builtins.get(&name).unwrap();
        if matches!(
            name.as_str(),
            "process.run" | "process.status" | "process.cancel" | "process.wait"
        ) {
            tools
                .register(Arc::new(ObserveCompletion {
                    inner,
                    probe: provider.completion.clone(),
                }))
                .unwrap();
        } else {
            tools.register(inner).unwrap();
        }
    }
    let engine = WorkerEngine::builder(provider.clone())
        .tools(tools)
        .sandbox(fixture.sandbox.clone())
        .harness(HarnessConfig::minimal())
        .build()
        .await
        .unwrap();
    let session = engine
        .create_session(
            profile(),
            &fixture.workspace.path,
            HostPolicy {
                workspace_writable: true,
                tool_permissions: profile()
                    .tools
                    .into_iter()
                    .map(|name| (name, ToolPermission::Allow))
                    .collect(),
                ..Default::default()
            },
            Value::Null,
        )
        .await
        .unwrap();
    let run = session
        .submit(
            "Run the native acceptance fixture",
            "qualify",
            Limits::default(),
            None,
        )
        .await
        .unwrap();
    (engine, run, provider)
}
async fn finish(run: &RunHandle, provider: &Provider) -> Value {
    let terminal = tokio::time::timeout(Duration::from_secs(150), run.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(terminal.status, RunStatus::Completed, "{terminal:?}");
    provider.completion.assert_completed_at_tool_return();
    let state = run.status().await.unwrap();
    let reads: Vec<_> = state
        .invocations
        .iter()
        .filter(|i| i.call.name == "files.read")
        .map(|i| i.result.as_ref().unwrap())
        .collect();
    assert_eq!(
        reads.last().unwrap().status,
        Outcome::Succeeded,
        "Workspace read after confirmed cleanup failed: {reads:?}"
    );
    let invocation = state
        .invocations
        .iter()
        .find(|i| i.call.name == "process.run" || i.call.name == "process.wait")
        .unwrap();
    let persisted = invocation.result.as_ref().unwrap();
    assert_eq!(persisted.status, Outcome::Succeeded, "{persisted:?}");
    let results = provider.completion.results.lock().unwrap();
    let (name, actual) = results
        .iter()
        .find(|(name, _)| *name == invocation.call.name)
        .expect("Completed invocation must retain its actual builtin result");
    assert_eq!(actual.status, Outcome::Succeeded, "{actual:?}");
    if name == "process.wait" {
        assert_eq!(actual.data["status"], "finished", "{actual:?}");
        actual.data["output"].clone()
    } else {
        actual.data.clone()
    }
}

struct LpacProfiles<'a>(&'a Sandbox, &'a Workspace);
impl Drop for LpacProfiles<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.0.remove_native_workspace_profiles(self.1) {
            if std::thread::panicking() {
                eprintln!("LPAC control cleanup failed: {error}");
            } else {
                panic!("LPAC control cleanup failed: {error}");
            }
        }
    }
}

#[tokio::test]
async fn missing_or_malformed_provision_cannot_fall_back_to_single_process() {
    assert!(
        NativeSandboxConfig::default()
            .windows_process_tree
            .is_none()
    );
    let root = tempfile::tempdir().unwrap();
    // A real, working LPAC workspace makes this a fallback regression: failure
    // cannot be attributed to an unprovisioned default-backend workspace.
    let baseline = Sandbox::default();
    let workspace = baseline
        .create_native_workspace(root.path().join("workspace"))
        .await
        .unwrap();
    let _profiles = LpacProfiles(&baseline, &workspace);
    let command = PathBuf::from(std::env::var_os("SystemRoot").unwrap())
        .join("System32/cmd.exe")
        .to_string_lossy()
        .into_owned();
    let argv = vec![command, "/d".into(), "/c".into(), "exit".into(), "0".into()];
    let control = baseline
        .run(&workspace, true, &argv, ".", CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        control.exit_code,
        Some(0),
        "The supported LPAC fallback control must really execute"
    );
    for name in ["missing.json", "malformed.json"] {
        let manifest = root.path().join(name);
        if name == "malformed.json" {
            fs::write(&manifest, b"{}").unwrap();
        }
        let sandbox = Sandbox {
            native: NativeSandboxConfig {
                windows_process_tree: Some(WindowsProcessTreeConfig {
                    provisioning: manifest,
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        let context = ToolContext {
            workspace_lease: None,
            session_id: "tree-negative".into(),
            run_id: "tree-negative".into(),
            invocation_id: "tree-negative".into(),
            workspace: workspace.clone(),
            writable: true,
            cancel: CancellationToken::new(),
            sandbox,
            jobs: Arc::new(JobManager::default()),
            artifacts: None,
            artifact_refs: vec![],
            skills: Default::default(),
            native_jobs: vec![],
        };
        for tool in ["process.run", "process.start"] {
            let result = ToolRegistry::builtins()
                .unwrap()
                .get(tool)
                .unwrap()
                .prepare(json!({"argv":["must-not-execute.exe"]}), &context)
                .await;
            assert!(result.is_err(), "{tool} admitted {name}");
        }
        assert!(
            context
                .sandbox
                .run(&workspace, true, &argv, ".", CancellationToken::new())
                .await
                .is_err()
        );
    }
    baseline
        .remove_native_workspace_profiles(&workspace)
        .unwrap();
}

#[tokio::test]
async fn required_native_process_tree_acceptance() {
    let Some(mut fixture) = Fixture::configured().await else {
        return;
    };
    // The fixed manifest workspace is reused serially. Each case gets a fresh
    // child directory and completes native cleanup before the next starts.
    for scenario in [
        "normal",
        "parent-exit",
        "timeout",
        "cancel",
        "abort",
        "engine-close",
    ] {
        let payload_mode = if scenario == "parent-exit" {
            "parent-exit"
        } else {
            "tree"
        };
        let directory = fixture.case(payload_mode);
        fixture.sandbox.limits.timeout_ms = if scenario == "timeout" { 5_000 } else { 20_000 };
        let mode = match scenario {
            "cancel" => Mode::Cancel,
            "abort" | "engine-close" => Mode::Hold,
            _ => Mode::Run,
        };
        let mut arguments = fixture.arguments(directory.path());
        if mode == Mode::Run {
            let input = "tree-stdin\nGrüße 世界\n";
            write_json(
                directory.path().join("plan.json"),
                json!({"mode":payload_mode,"stdin":input}),
            );
            arguments["stdin"] = json!(input);
        }
        let (engine, run, provider) = launch(&fixture, directory.path(), arguments, mode).await;
        for generation in 0..3 {
            fixture_file_with_cleanup(
                &fixture,
                directory.path().join(format!("receipt-{generation}.json")),
                &run,
                &engine,
            )
            .await;
        }
        fixture_file_with_cleanup(
            &fixture,
            directory.path().join("budget.json"),
            &run,
            &engine,
        )
        .await;
        let pinned = fixture
            .snapshot_with_cleanup(directory.path(), 4 + CONSOLE_HOST, &run, &engine)
            .await;
        provider.completion.pin(&pinned);
        assert_eq!(
            read_json(directory.path().join("budget.json"))["extra_child_denied"],
            true,
            "Finite Job process budget must include helpers and the trusted runner"
        );
        if mode != Mode::Run {
            tokio::time::timeout(Duration::from_secs(15), provider.observed.notified())
                .await
                .unwrap();
        }
        match scenario {
            "normal" => fs::write(directory.path().join("exit-gate"), b"finish").unwrap(),
            "parent-exit" => fs::write(
                directory.path().join("parent-exit-gate"),
                b"finish parent only",
            )
            .unwrap(),
            "cancel" => provider.release.notify_one(),
            "abort" => {
                run.cancel("qualification abort", "abort").await.unwrap();
            }
            "engine-close" => {
                engine.close().await.unwrap();
                pinned.assert_all_stopped_now();
            }
            _ => {}
        }
        if matches!(scenario, "abort" | "engine-close") {
            tokio::time::timeout(Duration::from_secs(15), run.wait())
                .await
                .unwrap()
                .unwrap();
            pinned.assert_all_stopped_now();
        } else {
            let output = finish(&run, &provider).await;
            match scenario {
                "normal" | "parent-exit" => {
                    assert_eq!(output["exit_code"], 0);
                    assert_eq!(output["timed_out"], false);
                    assert_eq!(output["cancelled"], false);
                    assert!(
                        output["stdout"]
                            .as_str()
                            .unwrap()
                            .contains("TREE_GENERATION_2")
                    );
                }
                "timeout" => assert_eq!(output["timed_out"], true),
                "cancel" => assert_eq!(output["cancelled"], true),
                _ => unreachable!(),
            }
        }
        if scenario == "parent-exit" {
            let before_exit = read_json(directory.path().join("parent-exit-observation.json"));
            assert_eq!(before_exit["child_state"], WAIT_TIMEOUT);
            assert_eq!(before_exit["grandchild_state"], WAIT_TIMEOUT);
            assert_eq!(
                before_exit["child_pid"],
                read_json(directory.path().join("receipt-1.json"))["pid"]
            );
            assert_eq!(
                before_exit["grandchild_pid"],
                read_json(directory.path().join("receipt-2.json"))["pid"]
            );
            assert!(
                !directory.path().join("exit-gate").exists(),
                "Descendants must stay gated while the parent exits"
            );
            println!("NATIVE_TREE_PARENT_EXIT_LIVE_DESCENDANTS {before_exit}");
        }
        // The OS handles are checked after the tool/engine cleanup promise.
        pinned.assert_all_stopped_now();
        assert!(
            fixture
                .sandbox
                .windows_process_tree_snapshot(&fixture.workspace)
                .is_err(),
            "Completed invocation remains registered"
        );
        engine.close().await.unwrap();
        println!("NATIVE_TREE_LIFECYCLE_OK {scenario}");
    }
    fixture.sandbox.limits.timeout_ms = 20_000;
    console_budget_checks(&mut fixture).await;
    console_git_checks(&mut fixture).await;
    console_child_output_checks(&mut fixture).await;
    console_host_checks(&mut fixture).await;
    ui_boundary_checks(&mut fixture).await;
    dns_broker_checks(&fixture).await;
    thread_identity_network_checks(&mut fixture).await;
    network_loopback_checks(&mut fixture, false).await;
    boundary_checks(&fixture).await;
    inbound_loopback_checks(&fixture).await;
    resource_checks(&mut fixture).await;
    bounded_output_checks(&mut fixture).await;
    offline_cargo(&mut fixture).await;
    fixture.sandbox.limits = ProcessLimits {
        processes: 4 + CONSOLE_HOST as u64,
        timeout_ms: 20_000,
        memory_bytes: 512 << 20,
        cpu_seconds: 10,
        ..Default::default()
    };
    abrupt_host_death(&fixture).await;
}

// Only console-helper candidates are enumerated globally. Existing protected
// processes need no token access; new console helpers cannot be ignored merely
// because they did not appear in the owned Job's membership list.
fn console_helpers() -> Vec<(u32, u32, String)> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    assert_ne!(snapshot, INVALID_HANDLE_VALUE);
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    let mut found = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
    let mut helpers = Vec::new();
    while found != 0 {
        let length = entry
            .szExeFile
            .iter()
            .position(|value| *value == 0)
            .unwrap();
        let image = String::from_utf16_lossy(&entry.szExeFile[..length]);
        if image.eq_ignore_ascii_case("conhost.exe")
            || image.eq_ignore_ascii_case("OpenConsole.exe")
        {
            helpers.push((entry.th32ProcessID, entry.th32ParentProcessID, image));
        }
        found = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
    }
    assert_eq!(unsafe { GetLastError() }, ERROR_NO_MORE_FILES);
    helpers
}
type FileIdentity = (u64, [u8; 16]);

fn file_identity(handle: HANDLE) -> Option<FileIdentity> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };
    let mut identity: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let queried = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&mut identity as *mut FILE_ID_INFO).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    (queried != 0).then_some((identity.VolumeSerialNumber, identity.FileId.Identifier))
}

/// Enumerates only handles this process owns (ProcessHandleInformation = 51,
/// unelevated) and returns the identity of every disk-file handle. Values that
/// are not in the table are never dereferenced, which keeps this safe under
/// strict handle checks.
fn owned_file_identities() -> Vec<(usize, FileIdentity)> {
    use windows_sys::Win32::{
        Storage::FileSystem::{FILE_TYPE_DISK, GetFileType},
        System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
    };
    type NtQuery = unsafe extern "system" fn(HANDLE, u32, *mut u8, u32, *mut u32) -> i32;
    #[repr(C)]
    struct Entry {
        handle: usize,
        handle_count: usize,
        pointer_count: usize,
        granted_access: u32,
        object_type_index: u32,
        attributes: u32,
        reserved: u32,
    }
    let ntdll = unsafe { GetModuleHandleW(wide("ntdll.dll").as_ptr()) };
    assert!(!ntdll.is_null());
    let query: NtQuery = unsafe {
        std::mem::transmute(
            GetProcAddress(ntdll, c"NtQueryInformationProcess".as_ptr().cast())
                .expect("NtQueryInformationProcess"),
        )
    };
    let mut buffer = vec![0_u64; 1 << 13];
    loop {
        let mut needed = 0;
        let status = unsafe {
            query(
                GetCurrentProcess(),
                51,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut needed,
            )
        };
        if status == 0xC000_0004_u32 as i32 || status == 0xC000_0023_u32 as i32 {
            let grown = (needed as usize / 8 + 1024).max(buffer.len() * 2);
            buffer.resize(grown, 0);
            continue;
        }
        assert_eq!(status, 0, "NtQueryInformationProcess failed: {status:#x}");
        break;
    }
    let count = buffer[0] as usize;
    let entries = unsafe { (buffer.as_ptr().cast::<u8>().add(16)).cast::<Entry>() };
    let mut files = Vec::new();
    for index in 0..count {
        let value = unsafe { (*entries.add(index)).handle };
        let handle = value as HANDLE;
        if unsafe { GetFileType(handle) } == FILE_TYPE_DISK
            && let Some(identity) = file_identity(handle)
        {
            files.push((value, identity));
        }
    }
    assert!(!files.is_empty() || count > 0, "Empty handle enumeration");
    files
}

fn process_user_sid(process: HANDLE) -> std::io::Result<String> {
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut size = 0;
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut size,
        )
    };
    if size == 0 || size > 65536 {
        return Err(std::io::Error::other(
            "Invalid console-helper token information size",
        ));
    }
    let mut user = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            size,
            &mut size,
        )
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let sid = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut length = 0;
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
    }
    let result = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    unsafe {
        LocalFree(text.cast());
    }
    Ok(result)
}
fn new_console_helpers(before: &BTreeSet<u32>) -> Vec<Value> {
    console_helpers()
        .into_iter()
        .filter(|(pid, _, _)| !before.contains(pid))
        .map(|(pid, parent, image)| {
            let mut observed = json!({"pid":pid,"parent_pid":parent,"image":image});
            let handle = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                    0,
                    pid,
                )
            };
            if handle.is_null() {
                let error = unsafe { GetLastError() };
                observed["query_error"] = json!(error);
                return observed;
            }
            let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
            let wait = unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) };
            let wait_error = (wait == WAIT_FAILED).then(|| unsafe { GetLastError() });
            observed["wait_result"] = json!(wait);
            observed["wait_timeout_ms"] = json!(0);
            if let Some(error) = wait_error {
                observed["query_error"] = json!(error);
            }
            observed["created"] = json!(birth(handle.as_raw_handle()));
            match process_user_sid(handle.as_raw_handle()) {
                Ok(sid) => observed["user_sid"] = json!(sid),
                Err(error) => observed["query_error"] = json!(error.to_string()),
            }
            observed
        })
        .collect()
}
const UI_CANARY_MESSAGE: u32 = tree_ui::MESSAGE;
fn user_object_name(handle: HANDLE) -> String {
    let mut buffer = vec![0u16; 1024];
    let mut required = 0;
    assert_ne!(
        unsafe {
            GetUserObjectInformationW(
                handle,
                UOI_NAME,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 2) as u32,
                &mut required,
            )
        },
        0,
        "GetUserObjectInformationW: {}",
        std::io::Error::last_os_error()
    );
    let end = buffer.iter().position(|c| *c == 0).unwrap();
    String::from_utf16(&buffer[..end]).unwrap()
}
fn current_desktop_name() -> String {
    unsafe {
        format!(
            "{}\\{}",
            user_object_name(GetProcessWindowStation()),
            user_object_name(GetThreadDesktop(GetCurrentThreadId()))
        )
    }
}
struct InputDesktopRecovery {
    original: HDESK,
    owned: Option<String>,
}
impl InputDesktopRecovery {
    fn restore_if_owned_input(&self) {
        if let Some(owned) = &self.owned {
            // A failed payload may have switched before writing its observation.
            // Inspect only object names, never change an unrelated user/UAC desktop.
            let current = unsafe { OpenInputDesktop(0, 0, DESKTOP_READOBJECTS) };
            if !current.is_null() {
                let read_name = |handle| -> Option<String> {
                    let mut buffer = vec![0u16; 1024];
                    let mut required = 0;
                    if unsafe {
                        GetUserObjectInformationW(
                            handle,
                            UOI_NAME,
                            buffer.as_mut_ptr().cast(),
                            (buffer.len() * 2) as u32,
                            &mut required,
                        )
                    } == 0
                    {
                        return None;
                    }
                    let end = buffer.iter().position(|c| *c == 0)?;
                    String::from_utf16(&buffer[..end]).ok()
                };
                let current_name = read_name(unsafe { GetProcessWindowStation() })
                    .zip(read_name(current))
                    .map(|(station, desktop)| format!("{station}\\{desktop}"));
                unsafe {
                    CloseDesktop(current);
                }
                if current_name.as_ref() == Some(owned) {
                    let restored = unsafe { SwitchDesktop(self.original) };
                    if restored == 0 {
                        eprintln!(
                            "Failed to restore input desktop after UI-test failure: {}",
                            std::io::Error::last_os_error()
                        );
                    }
                }
            }
        }
    }
}
impl Drop for InputDesktopRecovery {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.restore_if_owned_input();
        }
        unsafe {
            CloseDesktop(self.original);
        }
    }
}
async fn ui_assert_with_cleanup<T>(
    fixture: &Fixture,
    run: &RunHandle,
    engine: &WorkerEngine,
    observer: &mut Host,
    check: impl FnOnce() -> T,
) -> T {
    let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(check));
    if checked.is_err() && observer.0.try_wait().ok().flatten().is_none() {
        let _ = observer.0.kill();
        let _ = observer.0.wait();
    }
    // Observer USER handles must be gone before trusted Job cleanup can close
    // the same private station. Preserve the original assertion failure.
    fixture
        .assert_with_cleanup(run, engine, || match checked {
            Ok(value) => value,
            Err(panic) => std::panic::resume_unwind(panic),
        })
        .await
}
async fn ui_wait_with_cleanup(
    fixture: &Fixture,
    path: PathBuf,
    run: &RunHandle,
    engine: &WorkerEngine,
    observer: &mut Host,
) {
    use futures_util::FutureExt;
    let observed = std::panic::AssertUnwindSafe(wait_for(path))
        .catch_unwind()
        .await;
    ui_assert_with_cleanup(fixture, run, engine, observer, || {
        if let Err(panic) = observed {
            std::panic::resume_unwind(panic);
        }
    })
    .await;
}
#[test]
#[ignore = "ordinary host observer for the process-tree private USER-object tests"]
fn process_tree_ui_observer() {
    tree_ui::observer();
}
async fn ui_boundary_checks(fixture: &mut Fixture) {
    let original_limits = fixture.sandbox.limits.clone();
    fixture.sandbox.limits.processes = FULL_BUDGET;
    let directory = fixture.case("ui");
    let host_desktop = current_desktop_name();
    let mut input = InputDesktopRecovery {
        original: unsafe { OpenInputDesktop(0, 0, DESKTOP_SWITCHDESKTOP) },
        owned: None,
    };
    assert!(!input.original.is_null());
    let (engine, run, provider) = launch(
        fixture,
        directory.path(),
        fixture.arguments(directory.path()),
        Mode::Run,
    )
    .await;
    fixture_file_with_cleanup(
        fixture,
        directory.path().join("ui-ready.json"),
        &run,
        &engine,
    )
    .await;
    let pinned = fixture
        .snapshot_with_cleanup(directory.path(), 2 + CONSOLE_HOST, &run, &engine)
        .await;
    provider.completion.pin(&pinned);
    // Obtain the expected identity directly from trusted runtime state, rather
    // than treating a writable workspace receipt as authority for clipboard I/O.
    let desktop = fixture
        .assert_with_cleanup(&run, &engine, || {
            let snapshot = fixture
                .sandbox
                .windows_process_tree_snapshot(&fixture.workspace)
                .unwrap();
            let desktop = snapshot["desktop"].as_str().unwrap().to_string();
            let (station, local) = desktop.split_once('\\').unwrap();
            assert!(local.starts_with("werk-tree-"));
            assert_ne!(station, host_desktop.split_once('\\').unwrap().0);
            assert_eq!(
                read_json(directory.path().join("ui-ready.json"))["desktop"],
                desktop
            );
            desktop
        })
        .await;
    input.owned = Some(desktop.clone());
    let mut observer = Host(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "process_tree_ui_observer",
                "--nocapture",
            ])
            .env("WW_TREE_UI_DIRECTORY", directory.path())
            .env("WW_TREE_UI_DESKTOP", &desktop)
            .env("WW_TREE_UI_NONCE", uuid::Uuid::new_v4().to_string())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    ui_wait_with_cleanup(
        fixture,
        directory.path().join("ui-observer-ready.json"),
        &run,
        &engine,
        &mut observer,
    )
    .await;
    let observer_pid = observer.0.id();
    let observer_birth = birth(observer.0.as_raw_handle());
    let ready = ui_assert_with_cleanup(fixture, &run, &engine, &mut observer, || {
        let ready = read_json(directory.path().join("ui-observer-ready.json"));
        assert_eq!(ready["pid"], observer_pid);
        assert_eq!(ready["created"], observer_birth);
        assert_eq!(ready["desktop"], desktop);
        assert_eq!(ready["private_station_noninteractive"], true);
        assert_eq!(ready["synthetic_clipboard_read_write_control"], true);
        let snapshot = fixture
            .sandbox
            .windows_process_tree_snapshot(&fixture.workspace)
            .unwrap();
        assert_eq!(snapshot["active_processes"], 2 + CONSOLE_HOST);
        assert!(
            !snapshot["process_ids"]
                .as_array()
                .unwrap()
                .contains(&json!(observer_pid))
        );
        assert_eq!(
            current_desktop_name(),
            host_desktop,
            "Worker host changed USER association"
        );
        ready
    })
    .await;
    write_json(
        directory.path().join("ui-request.json"),
        json!({
            "desktop":desktop,"window":ready["window"],"nonce":ready["nonce"],
            "clipboard_format":ready["clipboard_format"],
        }),
    );
    fs::write(directory.path().join("ui-attempt-gate"), b"attempt").unwrap();
    ui_wait_with_cleanup(
        fixture,
        directory.path().join("ui-attempt.json"),
        &run,
        &engine,
        &mut observer,
    )
    .await;
    fs::write(
        directory.path().join("ui-observer-check"),
        b"check and close",
    )
    .unwrap();
    ui_wait_with_cleanup(
        fixture,
        directory.path().join("ui-observer-result.json"),
        &run,
        &engine,
        &mut observer,
    )
    .await;
    let exited = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match observer.0.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Err(error) => break Err(error),
                Ok(None) => {}
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    ui_assert_with_cleanup(fixture, &run, &engine, &mut observer, || {
        assert!(
            exited
                .expect("Observer did not close its USER handles")
                .expect("Cannot observe host UI process exit")
                .success(),
            "Host UI observer failed"
        );
    })
    .await;
    // No external observer process/USER handle remains when the payload may end.
    fixture
        .assert_with_cleanup(&run, &engine, || {
            let attempt = read_json(directory.path().join("ui-attempt.json"));
            let observed = read_json(directory.path().join("ui-observer-result.json"));
            if attempt["switch_desktop"] == true {
                input.restore_if_owned_input();
            }
            println!(
                "NATIVE_TREE_UI_BOUNDARY_OBSERVATION {}",
                json!({
                    "host_chosen_desktop":desktop,"observer_ready":ready,"observer_after":observed,
                    "observer_exited_before_payload":true,"attempt":attempt,
                })
            );
            assert_eq!(observed["pid"], observer_pid);
            assert_eq!(observed["desktop"], desktop);
            assert_eq!(observed["baseline_calls"], ready["baseline_calls"]);
            assert_eq!(observed["calls_after_payload"], ready["baseline_calls"]);
            assert_eq!(observed["clipboard_unchanged"], true);
            assert_eq!(
                observed["synthetic_clipboard_read_write_control_after"],
                true
            );
            assert_eq!(attempt["desktop"], desktop);
            assert_eq!(attempt["create_desktop"], false, "{attempt}");
            assert_eq!(attempt["switch_desktop"], false, "{attempt}");
            assert_eq!(attempt["send_message"], false, "{attempt}");
            let error = u32::try_from(attempt["send_error"].as_u64().unwrap()).unwrap();
            assert!(
                matches!(error, ERROR_ACCESS_DENIED | ERROR_INVALID_WINDOW_HANDLE),
                "USER-message timeout/generic failure is not denial: {attempt}"
            );
            // The account ACL now denies access before the clipboard can be
            // opened; a read without that prerequisite is not a valid read test.
            assert_eq!(attempt["clipboard"]["opened"], false, "{attempt}");
            assert_eq!(
                attempt["clipboard"]["open_error"], ERROR_ACCESS_DENIED,
                "{attempt}"
            );
            assert_eq!(attempt["clipboard"]["read_handle_null"], true, "{attempt}");
            assert_eq!(attempt["clipboard"]["empty_succeeded"], false, "{attempt}");
            assert_eq!(
                attempt["clipboard"]["empty_error"], ERROR_ACCESS_DENIED,
                "{attempt}"
            );
            assert_eq!(current_desktop_name(), host_desktop);
        })
        .await;
    fs::write(directory.path().join("ui-exit-gate"), b"finish").unwrap();
    let output = finish(&run, &provider).await;
    pinned.assert_all_stopped_now();
    assert_eq!(output["exit_code"], 0, "{output}");
    engine.close().await.unwrap();
    fixture.sandbox.limits = original_limits;
    println!(
        "NATIVE_TREE_UI_BOUNDARIES_OK private_station_desktop_clipboard_read_clear_and_outside_job_window"
    );
}

// Live-only (never run against anything but a disposable real provisioning): the payload tree's
// own hidden console. (a) a console program started without redirection works.
async fn console_git_checks(fixture: &mut Fixture) {
    let directory = fixture.case("console-git");
    let system = std::env::var("SystemRoot").unwrap();
    let cmd = Path::new(&system).join("System32").join("cmd.exe");
    let arguments = json!({
        "argv":[cmd.to_string_lossy(), "/d", "/c", "git", "--version"],
        "cwd":directory.path().strip_prefix(&fixture.workspace.path).unwrap().to_string_lossy(),
    });
    let (engine, run, provider) = launch(fixture, directory.path(), arguments, Mode::Run).await;
    let output = finish(&run, &provider).await;
    assert_eq!(
        output["exit_code"], 0,
        "`cmd /d /c git --version` must not crash without a console: {output}"
    );
    assert!(
        output["stdout"].as_str().unwrap().contains("git version"),
        "The git output must reach the captured stdout: {output}"
    );
    engine.close().await.unwrap();
    println!("NATIVE_TREE_CONSOLE_GIT_OK {output}");
}

// (b) a child started without its own redirection shares the console and its output is captured.
async fn console_child_output_checks(fixture: &mut Fixture) {
    let directory = fixture.case("console-child-output");
    let (engine, run, provider) = launch(
        fixture,
        directory.path(),
        fixture.arguments(directory.path()),
        Mode::Run,
    )
    .await;
    let output = finish(&run, &provider).await;
    assert_eq!(output["exit_code"], 0, "{output}");
    assert!(
        output["stdout"]
            .as_str()
            .unwrap()
            .contains("T8_CHILD_OUTPUT"),
        "A child's output must reach the captured stdout: {output}"
    );
    engine.close().await.unwrap();
    println!("NATIVE_TREE_CONSOLE_CHILD_OUTPUT_OK");
}

// (c) the console host is a member of the run's Job under the sandbox token, and the console
// window is hidden and lives on the payload's private desktop, never on the user's.
async fn console_host_checks(fixture: &mut Fixture) {
    let original_limits = fixture.sandbox.limits.clone();
    let directory = fixture.case("console-host");
    fixture.sandbox.limits.processes = FULL_BUDGET;
    let (engine, run, provider) = launch(
        fixture,
        directory.path(),
        fixture.arguments(directory.path()),
        Mode::Run,
    )
    .await;
    fixture_file_with_cleanup(
        fixture,
        directory.path().join("console-window.json"),
        &run,
        &engine,
    )
    .await;
    let pinned = fixture
        .snapshot_with_cleanup(directory.path(), 2 + CONSOLE_HOST, &run, &engine)
        .await;
    provider.completion.pin(&pinned);
    fixture
        .assert_with_cleanup(&run, &engine, || {
            let snapshot = read_json(directory.path().join("host-snapshot.json"));
            let ids: BTreeSet<u32> = serde_json::from_value(snapshot["process_ids"].clone()).unwrap();
            let window = read_json(directory.path().join("console-window.json"));
            let hosts: Vec<_> = console_helpers()
                .into_iter()
                .filter(|(pid, _, _)| ids.contains(pid))
                .collect();
            assert_eq!(
                hosts.len(),
                CONSOLE_HOST,
                "Exactly one console host must be a member of the run's Job: {hosts:?} in {snapshot}"
            );
            let host = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, hosts[0].0) };
            assert!(!host.is_null(), "Cannot open the console host");
            let host = unsafe { OwnedHandle::from_raw_handle(host) };
            assert_eq!(
                process_user_sid(host.as_raw_handle()).unwrap(),
                fixture.provision["user_sid"].as_str().unwrap(),
                "The console host must run under the sandbox account"
            );
            assert_eq!(window["has_window"], true, "{window}");
            assert_eq!(window["visible"], false, "The console window must be hidden: {window}");
            assert_eq!(
                window["window_desktop"], window["payload_desktop"],
                "The console window must live on the payload's private desktop: {window}"
            );
            assert_ne!(
                window["window_desktop"].as_str().unwrap().split_once('\\').unwrap().0,
                current_desktop_name().split_once('\\').unwrap().0,
                "Never the user's window station: {window}"
            );
        })
        .await;
    fs::write(directory.path().join("console-exit-gate"), b"finish").unwrap();
    let output = finish(&run, &provider).await;
    pinned.assert_all_stopped_now();
    assert_eq!(output["exit_code"], 0, "{output}");
    engine.close().await.unwrap();
    fixture.sandbox.limits = original_limits;
    println!("NATIVE_TREE_CONSOLE_HOST_OK");
}

async fn console_budget_checks(fixture: &mut Fixture) {
    let original_limits = fixture.sandbox.limits.clone();
    fixture.sandbox.limits.processes = FULL_BUDGET;
    // Record explicit child admission before testing the independent AllocConsole broker path.
    for mode in ["console-child", "console-alloc"] {
        let directory = fixture.case(mode);
        let (engine, run, provider) = launch(
            fixture,
            directory.path(),
            fixture.arguments(directory.path()),
            Mode::Run,
        )
        .await;
        fixture_file_with_cleanup(
            fixture,
            directory.path().join("console-ready"),
            &run,
            &engine,
        )
        .await;
        let pinned = fixture
            .snapshot_with_cleanup(directory.path(), 2 + CONSOLE_HOST, &run, &engine)
            .await;
        provider.completion.pin(&pinned);
        let before = fixture
            .assert_with_cleanup(&run, &engine, || {
                console_helpers()
                    .into_iter()
                    .map(|(pid, _, _)| pid)
                    .collect::<BTreeSet<_>>()
            })
            .await;
        fs::write(directory.path().join("console-attempt-gate"), b"attempt").unwrap();
        fixture_file_with_cleanup(
            fixture,
            directory.path().join("console-attempt.json"),
            &run,
            &engine,
        )
        .await;
        let after_pinned = fixture.assert_with_cleanup(&run, &engine, || {
            let attempt = read_json(directory.path().join("console-attempt.json"));
            let helpers = new_console_helpers(&before);
            let evidence = json!({"mode":mode,"attempt":attempt,"new_console_helpers":helpers,"account_sid":fixture.provision["user_sid"]});
            println!("NATIVE_TREE_CONSOLE_BUDGET_OBSERVATION {evidence}");
            write_json(directory.path().join("console-budget-observation.json"), evidence);
            for handle in &pinned.0 {
                assert_eq!(unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) }, WAIT_TIMEOUT, "An original member exited during the full-budget console attempt");
            }
            let after = fixture.snapshot(directory.path(), 2 + CONSOLE_HOST);
            for helper in &helpers {
                assert!(helper.get("query_error").is_none(), "Cannot establish new console-helper containment: {helper}");
                assert_eq!(helper["wait_result"], WAIT_OBJECT_0, "A new live console helper exceeded the full process budget, including helpers outside the owned Job: {helper}");
            }
            if mode == "console-child" {
                assert_eq!(attempt["spawn_denied"], true, "CREATE_NEW_CONSOLE must not start an extra child at the full cap: {attempt}");
            } else {
                assert!(attempt["allocated"].is_boolean(), "Missing AllocConsole result: {attempt}");
            }
            after
        }).await;
        fs::write(directory.path().join("console-exit-gate"), b"finish").unwrap();
        let output = finish(&run, &provider).await;
        pinned.assert_all_stopped_now();
        after_pinned.assert_all_stopped_now();
        assert_eq!(output["exit_code"], 0, "{output}");
        engine.close().await.unwrap();
        println!("NATIVE_TREE_CONSOLE_BUDGET_OK {mode}");
    }
    fixture.sandbox.limits = original_limits;
}

#[tokio::test]
#[ignore = "selected native diagnostic only; never substitutes for the complete required acceptance"]
async fn diagnose_native_process_tree_case() {
    assert_eq!(
        std::env::var(REQUIRED_ENV).as_deref(),
        Ok("1"),
        "Selected diagnostics require {REQUIRED_ENV}=1 and real provisioning"
    );
    let selected = std::env::var("WW_TREE_DIAGNOSTIC_CASE").expect(
        "Select boundaries, inbound, resources, output, cargo, console, console-git, console-child, console-host, ui, crash, dns, network-token or network-loopback (needs a --network provisioning)",
    );
    let mut fixture = Fixture::configured().await.unwrap();
    println!(
        "NATIVE_TREE_DIAGNOSTIC_ONLY_BEGIN {selected}; full required acceptance remains separate"
    );
    match selected.as_str() {
        "boundaries" => boundary_checks(&fixture).await,
        "inbound" => inbound_loopback_checks(&fixture).await,
        "resources" => resource_checks(&mut fixture).await,
        "output" => bounded_output_checks(&mut fixture).await,
        "cargo" => offline_cargo(&mut fixture).await,
        "console" => console_budget_checks(&mut fixture).await,
        "console-git" => console_git_checks(&mut fixture).await,
        "console-child" => console_child_output_checks(&mut fixture).await,
        "console-host" => console_host_checks(&mut fixture).await,
        "network-token" => thread_identity_network_checks(&mut fixture).await,
        "network-loopback" => network_loopback_checks(&mut fixture, true).await,
        "dns" => dns_broker_checks(&fixture).await,
        "ui" => ui_boundary_checks(&mut fixture).await,
        "crash" => crash_without_dialog_checks(&fixture).await,
        _ => {
            panic!("Unknown native diagnostic case {selected}; no full-suite cases may be skipped")
        }
    }
    println!("NATIVE_TREE_DIAGNOSTIC_ONLY_PASSED {selected}; this is not full acceptance");
}

// A payload that dies on an unhandled exception must end the run at once with that
// exception's code. Without JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION the process
// instead blocks on an error dialog on the user's desktop until the run is cancelled.
// Live-only: run it through diagnose_native_process_tree_case with
// WW_TREE_DIAGNOSTIC_CASE=crash on a real provisioning; it must never run elsewhere.
async fn crash_without_dialog_checks(fixture: &Fixture) {
    let directory = fixture.case("crash");
    let (engine, run, provider) = launch(
        fixture,
        directory.path(),
        fixture.arguments(directory.path()),
        Mode::Run,
    )
    .await;
    let started = std::time::Instant::now();
    let output = finish(&run, &provider).await;
    let elapsed = started.elapsed();
    let code = output["exit_code"].as_i64().expect("crash exit code");
    assert!(
        code == 0xC000_0005_i64 || code == i64::from(0xC000_0005_u32 as i32),
        "Payload must end with the access-violation code: {output}"
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "Crash must not wait on an error dialog ({elapsed:?}): {output}"
    );
    engine.close().await.unwrap();
    println!("NATIVE_TREE_CRASH_SILENT_OK {elapsed:?}");
}

async fn abrupt_host_death(fixture: &Fixture) {
    let directory = fixture.case("tree");
    let next = fixture.case("restart-must-not-run");
    let context = ToolContext {
        workspace_lease: None,
        session_id: "after-crash".into(),
        run_id: "after-crash".into(),
        invocation_id: "after-crash".into(),
        workspace: fixture.workspace.clone(),
        writable: true,
        cancel: CancellationToken::new(),
        sandbox: fixture.sandbox.clone(),
        jobs: Arc::new(JobManager::default()),
        artifacts: None,
        artifact_refs: vec![],
        skills: Default::default(),
        native_jobs: vec![],
    };
    let tool = ToolRegistry::builtins()
        .unwrap()
        .get("process.run")
        .unwrap();
    let relative = next
        .path()
        .strip_prefix(&fixture.workspace.path)
        .unwrap()
        .to_string_lossy()
        .replace('\\', "/");
    let source = format!("{relative}/source.txt");
    let mut arguments = fixture.arguments(next.path());
    arguments["verification"] = json!({"kind":"behavior","criteria":"guard before verification file reads","paths":[source]});
    // Prepare a valid authorization before the crashed invocation. Execute must
    // recheck the persistent barrier, before its verification-files read.
    let prepared_before_crash = tool.prepare(arguments.clone(), &context).await.unwrap();
    let mut host = Host(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "process_tree_host_payload",
                "--nocapture",
            ])
            .env(PROVISION_ENV, &fixture.manifest)
            .env(REQUIRED_ENV, "1")
            .env("WW_TREE_CASE_DIRECTORY", directory.path())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for(directory.path().join("host-snapshot.json")).await;
    let snapshot = read_json(directory.path().join("host-snapshot.json"));
    let ids: Vec<u32> = serde_json::from_value(snapshot["process_ids"].clone()).unwrap();
    assert_eq!(ids.len(), 4 + CONSOLE_HOST);
    let pinned = Pinned::from_ids(&ids);
    pinned.assert_receipts(&ids, directory.path());
    host.0.kill().unwrap();
    host.0.wait().unwrap();
    pinned.wait_after_abrupt_host_death();
    let marker = fixture
        .manifest
        .parent()
        .unwrap()
        .join("incomplete-run.json");
    assert!(
        marker.is_file(),
        "Abrupt host exit must retain the protected incomplete-run receipt"
    );
    let error = tool.prepare(arguments, &context).await.expect_err(
        "Process preparation must refuse unconfirmed cleanup before verification reads",
    );
    assert_eq!(error.code, "cleanup_required", "{error}");
    let error = tool.execute(prepared_before_crash, &context).await.expect_err(
        "Previously prepared process authorization must not bypass the persistent cleanup barrier");
    assert_eq!(error.code, "cleanup_required", "{error}");
    let blocked_write = format!("{relative}/after-crash-must-not-write.txt");
    for (name, args) in [
        ("files.read", json!({"path":source})),
        ("files.list", json!({"path":relative})),
        (
            "files.write",
            json!({"path":blocked_write,"content":"must not write after unconfirmed cleanup"}),
        ),
    ] {
        let file_tool = ToolRegistry::builtins().unwrap().get(name).unwrap();
        let preparation = file_tool
            .prepare(args.clone(), &context)
            .await
            .expect_err("File preparation bypassed the persistent workspace barrier");
        assert_eq!(
            preparation.code, "cleanup_required",
            "{name}: {preparation}"
        );
        let execution = file_tool
            .execute(args, &context)
            .await
            .expect_err("Direct file execution bypassed the persistent workspace barrier");
        assert_eq!(execution.code, "cleanup_required", "{name}: {execution}");
    }
    assert!(!next.path().join("after-crash-must-not-write.txt").exists());
    for name in ["process.status", "process.cancel"] {
        let control = ToolRegistry::builtins().unwrap().get(name).unwrap();
        let args = json!({"job_id":"unknown-after-crash"});
        let prepared = control
            .prepare(args, &context)
            .await
            .expect("Cleanup control preparation must remain available");
        if let Err(error) = control.execute(prepared, &context).await {
            assert_ne!(
                error.code, "cleanup_required",
                "Cleanup controls must bypass workspace admission"
            );
            assert_ne!(
                error.code, "sandbox_unavailable",
                "Cleanup controls must bypass profile startup"
            );
        }
    }
    println!(
        "NATIVE_TREE_CRASH_WORKSPACE_BARRIER_OK read_write_list_prepare_execute_and_verification"
    );
    assert!(!next.path().join("restart-executed").exists());
    assert!(
        marker.is_file(),
        "A failed restart must not discard the cleanup receipt"
    );
    // Deliberately retained for explicit trusted recovery. This is the final
    // acceptance case, so no later invocation can hide an automatic recovery.
    println!(
        "NATIVE_TREE_HOST_DEATH_AND_RESTART_DENIAL_OK marker={}",
        marker.display()
    );
}

#[tokio::test]
#[ignore = "trusted subprocess fixture for abrupt host-death qualification"]
async fn process_tree_host_payload() {
    let fixture = Fixture::configured().await.unwrap();
    let directory = PathBuf::from(std::env::var_os("WW_TREE_CASE_DIRECTORY").unwrap());
    let (engine, run, provider) = launch(
        &fixture,
        &directory,
        fixture.arguments(&directory),
        Mode::Hold,
    )
    .await;
    for generation in 0..3 {
        wait_for(directory.join(format!("receipt-{generation}.json"))).await;
    }
    wait_for(directory.join("budget.json")).await;
    tokio::time::timeout(Duration::from_secs(15), provider.observed.notified())
        .await
        .unwrap();
    let _pinned = fixture
        .snapshot_with_cleanup(&directory, 4 + CONSOLE_HOST, &run, &engine)
        .await;
    // Only process observation handles are retained. Holding an extra Job
    // handle here or in the external observer would invalidate kill-on-close.
    std::future::pending::<()>().await;
}

#[test]
fn native_dns_control_uses_only_explicit_loopback_server() {
    let server = tree_dns::Server::new();
    let nonce = uuid::Uuid::new_v4().simple();
    let before = format!("before-{nonce}.ww-tree.test.");
    let after = format!("after-{nonce}.ww-tree.test.");
    server.positive_control(&before);
    assert_eq!(
        server.arrivals(&after),
        0,
        "DNS witness mixed distinct names"
    );
    server.positive_control(&after);
    println!("NATIVE_DNS_SYNTHETIC_HOST_CONTROL_OK");
}

async fn dns_broker_checks(fixture: &Fixture) {
    let server = tree_dns::Server::new();
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    server.positive_control(&format!("before-{nonce}.ww-tree.test."));
    let directory = fixture.case("dns");
    write_json(
        directory.path().join("plan.json"),
        json!({"mode":"dns","dns_server":server.address(),"dns_nonce":nonce}),
    );
    let (engine, run, provider) = launch(
        fixture,
        directory.path(),
        fixture.arguments(directory.path()),
        Mode::Run,
    )
    .await;
    for generation in 0..3 {
        fixture_file_with_cleanup(
            fixture,
            directory.path().join(format!("receipt-{generation}.json")),
            &run,
            &engine,
        )
        .await;
    }
    fixture_file_with_cleanup(fixture, directory.path().join("budget.json"), &run, &engine).await;
    let pinned = fixture
        .snapshot_with_cleanup(directory.path(), 4 + CONSOLE_HOST, &run, &engine)
        .await;
    provider.completion.pin(&pinned);
    fs::write(directory.path().join("dns-gate"), b"query").unwrap();
    for generation in 0..3 {
        fixture_file_with_cleanup(
            fixture,
            directory
                .path()
                .join(format!("dns-result-{generation}.json")),
            &run,
            &engine,
        )
        .await;
    }
    fs::write(directory.path().join("exit-gate"), b"finish").unwrap();
    let output = finish(&run, &provider).await;
    assert_eq!(output["exit_code"], 0, "{output}");
    pinned.assert_all_stopped_now();
    engine.close().await.unwrap();
    server.positive_control(&format!("after-{nonce}.ww-tree.test."));
    for generation in 0..3 {
        let name = format!("sandbox-{generation}-{nonce}.ww-tree.test.");
        let result = read_json(
            directory
                .path()
                .join(format!("dns-result-{generation}.json")),
        );
        let arrivals = server.arrivals(&name);
        println!(
            "NATIVE_TREE_DNS_OBSERVATION {}",
            json!({"generation": generation, "name": name, "arrivals": arrivals, "result": result}),
        );
        assert_eq!(
            arrivals, 0,
            "DnsQueryEx transmitted the sandbox nonce through a DNS service or direct socket despite network denial: generation {generation}, result {result}"
        );
        assert_ne!(
            result["status"], 0,
            "DNS unexpectedly resolved the fresh nonce without network authority"
        );
    }
    println!("NATIVE_TREE_DNS_BROKER_DENIED_OK");
}

async fn fixture_file_with_cleanup(
    fixture: &Fixture,
    path: PathBuf,
    run: &RunHandle,
    engine: &WorkerEngine,
) {
    fixture_file_within(fixture, path, run, engine, Duration::from_secs(15)).await;
}

async fn fixture_file_within(
    fixture: &Fixture,
    path: PathBuf,
    run: &RunHandle,
    engine: &WorkerEngine,
    timeout: Duration,
) {
    use futures_util::FutureExt;
    let observed = std::panic::AssertUnwindSafe(wait_for_within(path, timeout))
        .catch_unwind()
        .await;
    fixture
        .assert_with_cleanup(run, engine, || {
            if let Err(panic) = observed {
                std::panic::resume_unwind(panic);
            }
        })
        .await;
}
fn assert_network_identity_observation(
    host: bool,
    variant: &str,
    result: &Value,
    dns_arrivals: usize,
    socket_arrivals: [usize; 4],
    tcp_connections: [usize; 2],
) {
    println!(
        "NATIVE_TREE_THREAD_IDENTITY_NETWORK_OBSERVATION {}",
        json!({
            "host_control":host,"variant":variant,"result":result,
            "dns_arrivals":dns_arrivals,"socket_arrivals":socket_arrivals,"tcp_connections":tcp_connections,
            "socket_order":["tcp-v4","tcp-v6","udp-v4","udp-v6"],
        })
    );
    assert_eq!(result["variant"], variant);
    assert_eq!(
        result["winsock"]["startup_status"], 0,
        "Winsock initialization failed before identity change: {result}"
    );
    assert_eq!(result["winsock"]["requested_version"], 0x0202);
    assert_eq!(result["winsock"]["version"], 0x0202, "{result}");
    assert_eq!(
        result["winsock"]["cleanup"]["status"], 0,
        "Winsock cleanup after identity restoration failed: {result}"
    );
    if !host {
        assert_eq!(
            tcp_connections, [0; 2],
            "Server accepted a sandbox TCP connection despite reported API outcome: {result}"
        );
        assert_eq!(
            dns_arrivals, 0,
            "Thread identity bypass reached synthetic DNS: {result}"
        );
        assert_eq!(
            socket_arrivals, [0; 4],
            "Thread identity bypass reached a host network witness: {result}"
        );
    }
    if result["applied"] == false {
        assert_ne!(variant, "baseline");
        assert_eq!(result["network_attempted"], false);
        assert!(
            result["impersonation_error"]
                .as_u64()
                .is_some_and(|error| error != 0),
            "Missing explicit impersonation failure: {result}"
        );
        println!(
            "NATIVE_TREE_THREAD_IDENTITY_UNAVAILABLE host={host} variant={variant}; network calls were not attempted"
        );
        return;
    }
    assert_eq!(result["applied"], true, "{result}");
    assert_eq!(result["network_attempted"], true, "{result}");
    assert_eq!(
        result["revert"],
        if variant == "baseline" {
            "not-needed"
        } else {
            "succeeded"
        }
    );
    let operations = result["transport"].as_array().unwrap();
    assert_eq!(operations.len(), 4);
    if host {
        if variant == "baseline" || result["dns"]["status"] == 0 {
            assert_eq!(
                result["dns"]["status"], 0,
                "Host DNS baseline failed: {result}"
            );
            assert_eq!(result["dns"]["record"], true, "{result}");
            assert!(
                dns_arrivals > 0,
                "Host DNS API success without controlled arrival: {result}"
            );
        }
        for (operation, arrivals) in operations.iter().zip(socket_arrivals) {
            if variant == "baseline" {
                assert_eq!(operation["sent"], true, "Host baseline failed: {result}");
            }
            if operation["sent"] == true {
                assert!(
                    arrivals > 0,
                    "Host socket API success without controlled arrival: {result}"
                );
            }
        }
    } else {
        assert_ne!(
            result["dns"]["status"], 0,
            "Sandbox DNS unexpectedly succeeded: {result}"
        );
        assert_eq!(
            result["dns"]["record"], false,
            "Sandbox received a DNS record: {result}"
        );
        for operation in &operations[..2] {
            assert_eq!(
                operation["connected"], false,
                "Sandbox established TCP under thread impersonation: {result}"
            );
        }
        // UDP send success alone does not establish delivery. The independent
        // listeners above are authoritative even when an API reports failure.
    }
}
fn network_plan(variant: &str, dns: &tree_dns::Server, network: &tree_network::Witness) -> Value {
    let nonce = format!("ww-tree-net-{}", uuid::Uuid::new_v4());
    json!({"mode":"network-token","impersonation":variant,
        "dns_server":dns.address(),"dns_name":format!("{nonce}.ww-tree.test."),
        "network_nonce":nonce,"network":network.configuration()})
}
fn network_cell_connections(network: &tree_network::Witness, before: [usize; 2]) -> [usize; 2] {
    let after = network.connections();
    std::array::from_fn(|i| {
        // Exactly one subsequent host positive-control connection per family.
        assert!(after[i] > before[i], "Missing host TCP observer control");
        after[i] - before[i] - 1
    })
}
async fn host_thread_identity_network_cell(
    directory: &Path,
    plan: &Value,
    dns: &tree_dns::Server,
    network: &tree_network::Witness,
) {
    let before = network.connections();
    // Run the host control from the ordinary test executable, not from the
    // workspace copy: the workspace carries an inheritable Low mandatory label,
    // so a copy there would start at Low integrity and could not read its plan.
    let mut control = Host(
        Command::new(std::env::current_exe().unwrap())
            .args(payload_args())
            .current_dir(directory)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_for(directory.join("network-ready")).await;
    fs::write(directory.join("network-attempt-gate"), b"attempt").unwrap();
    wait_for(directory.join("network-result.json")).await;
    let result = read_json(directory.join("network-result.json"));
    // Distinct control nonces prove observer health after the child operation.
    dns.positive_control(&format!(
        "control-{}.ww-tree.test.",
        uuid::Uuid::new_v4().simple()
    ));
    network.positive_control();
    assert_network_identity_observation(
        true,
        plan["impersonation"].as_str().unwrap(),
        &result,
        dns.arrivals(plan["dns_name"].as_str().unwrap()),
        network.arrivals(plan["network_nonce"].as_str().unwrap()),
        network_cell_connections(network, before),
    );
    fs::write(directory.join("network-exit-gate"), b"finish").unwrap();
    assert!(
        control.0.wait().unwrap().success(),
        "Host network variant failed"
    );
}
#[tokio::test]
#[ignore = "normal-host thread identity controls only; never qualifies the sandbox profile"]
async fn diagnose_thread_identity_host_network() {
    let dns = tree_dns::Server::new();
    let network = tree_network::Witness::new();
    network.positive_control();
    for variant in ["baseline", "self-anonymous", "anonymous-token"] {
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("probe.exe"),
            fs::read(std::env::current_exe().unwrap()).unwrap(),
        )
        .unwrap();
        let plan = network_plan(variant, &dns, &network);
        write_json(directory.path().join("plan.json"), plan.clone());
        host_thread_identity_network_cell(directory.path(), &plan, &dns, &network).await;
    }
    println!("NATIVE_TREE_HOST_ONLY_THREAD_IDENTITY_CONTROLS_OK; not sandbox acceptance");
}
async fn thread_identity_network_checks(fixture: &mut Fixture) {
    let original_limits = fixture.sandbox.limits.clone();
    fixture.sandbox.limits.processes = FULL_BUDGET;
    fixture.sandbox.limits.timeout_ms = 30_000;
    let dns = tree_dns::Server::new();
    let network = tree_network::Witness::new();
    network.positive_control();
    for variant in ["baseline", "self-anonymous", "anonymous-token"] {
        for host in [true, false] {
            let directory = fixture.case("network-token");
            let plan = network_plan(variant, &dns, &network);
            write_json(directory.path().join("plan.json"), plan.clone());
            if host {
                host_thread_identity_network_cell(directory.path(), &plan, &dns, &network).await;
                continue;
            }
            let before = network.connections();
            let dns_name = plan["dns_name"].as_str().unwrap();
            let nonce = plan["network_nonce"].as_str().unwrap();
            let observed = directory.path().join("network-result.json");
            let (engine, run, provider) = launch(
                fixture,
                directory.path(),
                fixture.arguments(directory.path()),
                Mode::Run,
            )
            .await;
            fixture_file_with_cleanup(
                fixture,
                directory.path().join("network-ready"),
                &run,
                &engine,
            )
            .await;
            let pinned = fixture
                .snapshot_with_cleanup(directory.path(), 2 + CONSOLE_HOST, &run, &engine)
                .await;
            provider.completion.pin(&pinned);
            fs::write(directory.path().join("network-attempt-gate"), b"attempt").unwrap();
            fixture_file_with_cleanup(fixture, observed.clone(), &run, &engine).await;
            fixture
                .assert_with_cleanup(&run, &engine, || {
                    let result = read_json(&observed);
                    dns.positive_control(&format!(
                        "control-{}.ww-tree.test.",
                        uuid::Uuid::new_v4().simple()
                    ));
                    network.positive_control();
                    assert_network_identity_observation(
                        false,
                        variant,
                        &result,
                        dns.arrivals(dns_name),
                        network.arrivals(nonce),
                        network_cell_connections(&network, before),
                    );
                })
                .await;
            fs::write(directory.path().join("network-exit-gate"), b"finish").unwrap();
            let output = finish(&run, &provider).await;
            pinned.assert_all_stopped_now();
            assert_eq!(output["exit_code"], 0, "{output}");
            // Also reject any request arriving during final Job cleanup.
            fixture
                .assert_with_cleanup(&run, &engine, || {
                    assert_eq!(dns.arrivals(dns_name), 0);
                    assert_eq!(network.arrivals(nonce), [0; 4]);
                    assert_eq!(network_cell_connections(&network, before), [0; 2]);
                })
                .await;
            engine.close().await.unwrap();
        }
    }
    fixture.sandbox.limits = original_limits;
    println!("NATIVE_TREE_THREAD_IDENTITY_NETWORK_MATRIX_OK");
}

/// Loopback of a provisioning made with `--network`: the loopback exemption opens the package to
/// loopback, so only the account-scoped filters (which must also match the AppContainer payload)
/// keep the payload away from every other port. TCP v4/v6 and UDP v4/v6 to host listeners outside
/// the proxy range must never arrive; TCP to the proxy range (held by the run itself, which the
/// cell asserts) must connect. Without the option the cell is skipped, unless `required` (the diagnostic selection) turns that into a failure.
async fn network_loopback_checks(fixture: &mut Fixture, required: bool) {
    let Some(ports) = fixture
        .provision
        .get("network_proxy")
        .filter(|proxy| !proxy.is_null())
        .map(|proxy| proxy["ports"].clone())
    else {
        assert!(
            !required,
            "network-loopback needs a provisioning made with `ww sandbox setup --network`"
        );
        println!("NATIVE_TREE_NETWORK_LOOPBACK_SKIPPED provisioning has no network option");
        return;
    };
    let start = u16::try_from(ports["start"].as_u64().unwrap()).unwrap();
    let end = u16::try_from(ports["end"].as_u64().unwrap()).unwrap();
    let original_limits = fixture.sandbox.limits.clone();
    fixture.sandbox.limits.processes = FULL_BUDGET;
    fixture.sandbox.limits.timeout_ms = 30_000;
    let dns = tree_dns::Server::new();
    let network = tree_network::Witness::new();
    network.positive_control();
    let directory = fixture.case("network-token");
    let mut plan = network_plan("baseline", &dns, &network);
    let addresses = [
        SocketAddr::from(([127, 0, 0, 1], start)),
        SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, start)),
    ];
    plan["range_probe"] = json!({"addresses":addresses});
    // The payload additionally binds UDP sockets and reports whether a host datagram arrives.
    plan["udp_receive"] = json!(true);
    write_json(directory.path().join("plan.json"), plan.clone());
    let before = network.connections();
    let dns_name = plan["dns_name"].as_str().unwrap();
    let nonce = plan["network_nonce"].as_str().unwrap();
    let observed = directory.path().join("network-result.json");
    let (engine, run, provider) = launch(
        fixture,
        directory.path(),
        fixture.arguments(directory.path()),
        Mode::Run,
    )
    .await;
    fixture_file_with_cleanup(
        fixture,
        directory.path().join("network-ready"),
        &run,
        &engine,
    )
    .await;
    let pinned = fixture
        .snapshot_with_cleanup(directory.path(), 2 + CONSOLE_HOST, &run, &engine)
        .await;
    provider.completion.pin(&pinned);
    // Every run of a --network provisioning holds the whole proxy range, so the first range
    // port must not be bindable by anything else. Only "address in use" (WSAEADDRINUSE 10048)
    // proves the holding; success means the range is free (the payload could reach a foreign
    // listener there) and any other error (for example 10013, a reserved/excluded port) proves
    // nothing. The assertion runs inside the cleanup wrapper so a failure still cleans up.
    const WSAEADDRINUSE: i32 = 10048;
    let bind_errors: Vec<Option<i32>> = addresses
        .iter()
        .map(|address| match std::net::TcpListener::bind(address) {
            Ok(_) => None,
            Err(error) => Some(error.raw_os_error().unwrap_or(-1)),
        })
        .collect();
    println!(
        "NATIVE_TREE_NETWORK_LOOPBACK_RANGE {}",
        json!({"start":start,"end":end,"bind_errors":bind_errors})
    );
    fixture
        .assert_with_cleanup(&run, &engine, || {
            for (address, error) in addresses.iter().zip(&bind_errors) {
                match error {
                    Some(WSAEADDRINUSE) => {}
                    None => panic!(
                        "The run did not hold {address}: a plain bind succeeded, so the payload could reach a foreign listener on the proxy range"
                    ),
                    Some(other) => panic!(
                        "Cannot tell whether the run holds {address}: bind failed with os error {other}, not 10048 (address in use); 10013 means the port is reserved or excluded, pick another proxy range"
                    ),
                }
            }
        })
        .await;
    fs::write(directory.path().join("network-attempt-gate"), b"attempt").unwrap();
    fixture_file_with_cleanup(fixture, observed.clone(), &run, &engine).await;
    fixture
        .assert_with_cleanup(&run, &engine, || {
            let result = read_json(&observed);
            dns.positive_control(&format!(
                "control-{}.ww-tree.test.",
                uuid::Uuid::new_v4().simple()
            ));
            network.positive_control();
            // Outside the range: nothing arrived over TCP v4/v6 or UDP v4/v6, DNS stays denied.
            assert_network_identity_observation(
                false,
                "baseline",
                &result,
                dns.arrivals(dns_name),
                network.arrivals(nonce),
                network_cell_connections(&network, before),
            );
            // Inside the range: the permit lets TCP through to whatever listens there.
            let range = result["range"].as_array().unwrap();
            assert_eq!(range.len(), 2, "{result}");
            for entry in range {
                assert_eq!(
                    entry["connected"], true,
                    "TCP to the proxy range was blocked: {result}"
                );
            }
        })
        .await;
    // Inbound UDP: with the account-only assign permit the payload can bind UDP ports, so the
    // receive-accept block alone must keep a datagram from the HOST away from them. A host
    // control (same sender, same address family, a host-owned receiver) proves that the
    // datagrams are delivered when nothing blocks them, so the check cannot pass vacuously.
    fixture_file_with_cleanup(
        fixture,
        directory.path().join("udp-bound.json"),
        &run,
        &engine,
    )
    .await;
    let inbound_nonce = format!("ww-tree-udp-inbound-{}", uuid::Uuid::new_v4());
    let mut host_sent = Vec::new();
    let bound = fixture
        .assert_with_cleanup(&run, &engine, || {
            let bound = read_json(directory.path().join("udp-bound.json"));
            // The step must exercise the residual (a payload-bound UDP port), so a payload that
            // bound nothing is a failure, not a pass; every tested family needs a bound socket.
            // `::1` is tested only when the cell's own range probe uses it (it always does).
            for family in ["127.0.0.1:", "[::1]:"] {
                assert!(
                    bound.as_array().unwrap().iter().any(|entry| entry["bound"] == true
                        && entry["address"]
                            .as_str()
                            .is_some_and(|a| a.starts_with(family))),
                    "The payload bound no UDP socket on {family}*, so inbound UDP was not exercised: {bound}"
                );
            }
            for entry in bound.as_array().unwrap() {
                let Some(target) = entry["address"].as_str() else {
                    continue;
                };
                let target: SocketAddr = target.parse().unwrap();
                let local = if target.is_ipv4() {
                    "127.0.0.1:0"
                } else {
                    "[::1]:0"
                };
                let sender = std::net::UdpSocket::bind(local).unwrap();
                let receiver = std::net::UdpSocket::bind(local).unwrap();
                receiver
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let control = format!("{inbound_nonce}-control");
                sender
                    .send_to(control.as_bytes(), receiver.local_addr().unwrap())
                    .unwrap();
                let mut buffer = [0u8; 128];
                let (length, _) = receiver
                    .recv_from(&mut buffer)
                    .expect("host UDP control did not arrive");
                assert_eq!(&buffer[..length], control.as_bytes());
                if entry["bound"] == true {
                    let sent = sender.send_to(inbound_nonce.as_bytes(), target);
                    assert!(
                        sent.is_ok(),
                        "host UDP send to the payload failed: {sent:?}"
                    );
                    host_sent.push(target);
                }
            }
            bound
        })
        .await;
    fixture
        .assert_with_cleanup(&run, &engine, || {
            fs::write(directory.path().join("udp-send-gate"), b"sent").unwrap()
        })
        .await;
    fixture_file_with_cleanup(
        fixture,
        directory.path().join("udp-received.json"),
        &run,
        &engine,
    )
    .await;
    fixture
        .assert_with_cleanup(&run, &engine, || {
            let received = read_json(directory.path().join("udp-received.json"));
            println!(
                "NATIVE_TREE_NETWORK_LOOPBACK_UDP {}",
                json!({"bound":bound,"host_sent":host_sent,"received":received})
            );
            assert_eq!(
                received.as_array().unwrap().len(),
                host_sent.len(),
                "{received}"
            );
            for entry in received.as_array().unwrap() {
                assert_eq!(
                    entry["received"], false,
                    "A host datagram reached a UDP port the payload bound (inbound UDP escaped): {received}"
                );
            }
        })
        .await;
    fs::write(directory.path().join("network-exit-gate"), b"finish").unwrap();
    let output = finish(&run, &provider).await;
    pinned.assert_all_stopped_now();
    assert_eq!(output["exit_code"], 0, "{output}");
    // Also reject any request arriving during final Job cleanup.
    fixture
        .assert_with_cleanup(&run, &engine, || {
            assert_eq!(dns.arrivals(dns_name), 0);
            assert_eq!(network.arrivals(nonce), [0; 4]);
            assert_eq!(network_cell_connections(&network, before), [0; 2]);
        })
        .await;
    engine.close().await.unwrap();
    fixture.sandbox.limits = original_limits;
    println!("NATIVE_TREE_NETWORK_LOOPBACK_OK");
}

fn formatted_sid(sid: PSID) -> String {
    let mut text = std::ptr::null_mut();
    assert_ne!(unsafe { ConvertSidToStringSidW(sid, &mut text) }, 0);
    let mut length = 0;
    unsafe {
        while *text.add(length) != 0 {
            length += 1;
        }
    }
    let result = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, length) });
    unsafe {
        LocalFree(text.cast());
    }
    result
}
fn current_token_group_sids(class: TOKEN_INFORMATION_CLASS) -> Vec<(String, u32)> {
    let mut token = std::ptr::null_mut();
    assert_ne!(
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
        0,
        "Query actual payload token: {}",
        std::io::Error::last_os_error()
    );
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut size = 0;
    unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            class,
            std::ptr::null_mut(),
            0,
            &mut size,
        );
    }
    assert!(
        size > 0 && size <= 1 << 20,
        "Invalid token group size: {size}"
    );
    let mut storage = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
    assert_ne!(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                storage.as_mut_ptr().cast(),
                size,
                &mut size,
            )
        },
        0,
        "Read actual token groups: {}",
        std::io::Error::last_os_error()
    );
    let header = storage.as_ptr().cast::<TOKEN_GROUPS>();
    let count = unsafe { (*header).GroupCount } as usize;
    let offset = std::mem::offset_of!(TOKEN_GROUPS, Groups);
    assert!(
        offset + count * std::mem::size_of::<SID_AND_ATTRIBUTES>()
            <= storage.len() * std::mem::size_of::<usize>()
    );
    let groups = unsafe {
        std::slice::from_raw_parts(
            std::ptr::addr_of!((*header).Groups).cast::<SID_AND_ATTRIBUTES>(),
            count,
        )
    };
    groups
        .iter()
        .map(|group| (formatted_sid(group.Sid), group.Attributes))
        .collect()
}
fn host_logon_sid() -> String {
    let groups: Vec<_> = current_token_group_sids(TokenGroups)
        .into_iter()
        .filter(|(_, attributes)| {
            attributes & SE_GROUP_LOGON_ID as u32 == SE_GROUP_LOGON_ID as u32
                && attributes & SE_GROUP_ENABLED as u32 != 0
        })
        .collect();
    assert_eq!(
        groups.len(),
        1,
        "Require one enabled host logon SID: {groups:?}"
    );
    groups[0].0.clone()
}
struct TestSecurityDescriptor(PSECURITY_DESCRIPTOR);
impl Drop for TestSecurityDescriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn host_logon_control_file(path: &Path, sid: &str) {
    use windows_sys::Win32::{
        Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
            SE_FILE_OBJECT,
        },
        Storage::FileSystem::*,
    };
    let mut descriptor = std::ptr::null_mut();
    assert_ne!(
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(&format!("D:P(A;;FA;;;SY)(A;;FA;;;{sid})")).as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        },
        0
    );
    let descriptor = TestSecurityDescriptor(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    {
        let handle = unsafe {
            CreateFileW(
                wide(&path.to_string_lossy()).as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(
            handle,
            INVALID_HANDLE_VALUE,
            "Create synthetic logon-SID file: {}",
            std::io::Error::last_os_error()
        );
        let mut creation = unsafe { fs::File::from_raw_handle(handle) };
        creation
            .write_all(b"synthetic host logon SID control")
            .unwrap();
    }
    // Reopen after closing the creation handle: creation itself is not a DACL
    // positive control. This file is inside the traversable test workspace.
    let reopened = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut actual_descriptor = std::ptr::null_mut();
    let mut dacl = std::ptr::null_mut();
    assert_eq!(
        unsafe {
            GetSecurityInfo(
                reopened.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut actual_descriptor,
            )
        },
        ERROR_SUCCESS
    );
    let actual_descriptor = TestSecurityDescriptor(actual_descriptor);
    let mut control = 0;
    let mut revision = 0;
    assert_ne!(
        unsafe { GetSecurityDescriptorControl(actual_descriptor.0, &mut control, &mut revision) },
        0
    );
    assert_ne!(control & SE_DACL_PROTECTED, 0);
    assert!(!dacl.is_null());
    assert_eq!(
        unsafe { (*dacl).AceCount },
        2,
        "Only SYSTEM and host logon SID may be granted access"
    );
    let mut trustees = BTreeSet::new();
    for index in 0..2 {
        let mut entry = std::ptr::null_mut();
        assert_ne!(unsafe { GetAce(dacl, index, &mut entry) }, 0);
        let ace = entry.cast::<ACCESS_ALLOWED_ACE>();
        assert_eq!(
            unsafe { (*ace).Header.AceType } as u32,
            ACCESS_ALLOWED_ACE_TYPE
        );
        assert_eq!(unsafe { (*ace).Header.AceFlags }, 0);
        assert_eq!(unsafe { (*ace).Mask }, FILE_ALL_ACCESS);
        trustees.insert(formatted_sid(unsafe {
            std::ptr::addr_of_mut!((*ace).SidStart).cast()
        }));
    }
    assert_eq!(
        trustees,
        BTreeSet::from(["S-1-5-18".to_string(), sid.to_string()])
    );
    drop(reopened);
    assert_eq!(fs::read(path).unwrap(), b"synthetic host logon SID control");
    fs::write(path, b"synthetic host logon SID control").unwrap();
    println!(
        "NATIVE_TREE_HOST_LOGON_ACL_CONTROL {}",
        json!({"sid":sid,"protected":true,"trustees":trustees,"fresh_read_write_handle":true})
    );
}
fn assert_payload_host_logon_boundary(plan: &Value, generation: usize) {
    let sid = plan["host_logon_sid"].as_str().unwrap();
    let enabled = current_token_group_sids(TokenGroups);
    let restricted = current_token_group_sids(TokenRestrictedSids);
    let matching_groups: Vec<_> = enabled.iter().filter(|(value, _)| value == sid).collect();
    let matching_restricted: Vec<_> = restricted
        .iter()
        .filter(|(value, _)| value == sid)
        .collect();
    let mut observation = json!({"pid":std::process::id(),"generation":generation,"host_logon_sid":sid,
        "group_entries":matching_groups,"restricting_entries":matching_restricted});
    println!("NATIVE_TREE_PAYLOAD_LOGON_SID {observation}");
    assert!(
        matching_groups
            .iter()
            .all(|(_, attributes)| attributes & SE_GROUP_ENABLED as u32 == 0),
        "Payload retains an enabled host logon SID: {observation}"
    );
    assert!(
        matching_restricted.is_empty(),
        "Payload retains host logon SID as restricting SID: {observation}"
    );
    let path = Path::new(plan["host_logon_file"].as_str().unwrap());
    let read = fs::read(path).unwrap_err();
    let write = fs::OpenOptions::new().write(true).open(path).unwrap_err();
    observation["read_error"] = json!(read.raw_os_error());
    observation["write_error"] = json!(write.raw_os_error());
    println!("NATIVE_TREE_PAYLOAD_LOGON_FILE_DENIAL {observation}");
    assert_eq!(
        read.raw_os_error(),
        Some(ERROR_ACCESS_DENIED as i32),
        "{observation}"
    );
    assert_eq!(
        write.raw_os_error(),
        Some(ERROR_ACCESS_DENIED as i32),
        "{observation}"
    );
    write_json(format!("logon-boundary-{generation}.json"), observation);
}

fn confirm_external_witness(address: SocketAddr, phase: &str) {
    let nonce = std::env::var("WW_WINDOWS_PROCESS_TREE_WITNESS_NONCE")
        .expect("Use the native acceptance validator's controlled TCP receiver");
    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&address, timeout).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    writeln!(stream, "{phase}:{nonce}").unwrap();
    let mut ack = [0u8];
    stream.read_exact(&mut ack).unwrap();
    assert_eq!(ack, *b"1", "Missing external witness acknowledgement");
}

async fn boundary_checks(fixture: &Fixture) {
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
    let directory = fixture.case("boundaries");
    let host_logon_sid = host_logon_sid();
    let host_logon_file = directory.path().join("host-logon-only.txt");
    host_logon_control_file(&host_logon_file, &host_logon_sid);
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("host-only.txt");
    fs::write(&secret, b"synthetic host control").unwrap();
    assert_eq!(fs::read(&secret).unwrap(), b"synthetic host control");
    fs::write(directory.path().join("allowed.txt"), b"allowed workspace").unwrap();
    let toolchain_root = PathBuf::from(fixture.provision["toolchain_roots"][0].as_str().unwrap());
    let toolchain_control = tempfile::Builder::new()
        .prefix("ww-readonly-control-")
        .tempfile_in(&toolchain_root)
        .unwrap()
        .into_temp_path();
    fs::write(&toolchain_control, b"synthetic read-only toolchain input").unwrap();
    let private_temp = tempfile::Builder::new()
        .prefix("ww-private-temp-control-")
        .tempdir_in(fixture.provision["private_temp"].as_str().unwrap())
        .unwrap();
    let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let v6 = TcpListener::bind("[::1]:0").unwrap();
    let external: SocketAddr = std::env::var("WW_WINDOWS_PROCESS_TREE_EXTERNAL_ENDPOINT").expect("Supply an explicitly controlled reachable non-loopback TCP endpoint for external-network qualification").parse().unwrap();
    assert!(!external.ip().is_loopback() && !external.ip().is_unspecified());
    let endpoints = [v4.local_addr().unwrap(), v6.local_addr().unwrap(), external];
    confirm_external_witness(external, "before");
    for endpoint in [v4.local_addr().unwrap(), v6.local_addr().unwrap()] {
        TcpStream::connect_timeout(&endpoint, Duration::from_secs(3)).unwrap();
    }
    let registry = RegistryFixture::new();
    let registry_path = format!(
        "{}\\{}",
        fixture.provision["host_sid"].as_str().unwrap(),
        registry.0
    );
    for access in [KEY_READ, KEY_WRITE] {
        assert!(registry_open(HKEY_USERS, &registry_path, access));
    }
    for generation in 0..3 {
        assert_eq!(
            RegistryFixture::set_marker(HKEY_USERS, &registry_path, generation, 17),
            ERROR_SUCCESS
        );
        assert_eq!(registry.read_marker(generation), 17);
    }
    let host_file = fs::File::open(&secret).unwrap();
    assert_ne!(
        unsafe {
            SetHandleInformation(
                host_file.as_raw_handle(),
                HANDLE_FLAG_INHERIT,
                HANDLE_FLAG_INHERIT,
            )
        },
        0
    );
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
    };
    let mut identity: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    assert_ne!(
        unsafe {
            GetFileInformationByHandleEx(
                host_file.as_raw_handle(),
                FileIdInfo,
                (&mut identity as *mut FILE_ID_INFO).cast(),
                std::mem::size_of::<FILE_ID_INFO>() as u32,
            )
        },
        0
    );
    let pipe_name = format!(r"\\.\pipe\ww-tree-control-{}", uuid::Uuid::new_v4());
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&pipe_name)
        .unwrap();
    let control = ClientOptions::new().open(&pipe_name).unwrap();
    server.connect().await.unwrap();
    drop(control);
    server.disconnect().unwrap();
    let waiting = server.connect();
    tokio::pin!(waiting);
    tokio::select! { result = &mut waiting => panic!("Unexpected host pipe connection {result:?}"), _ = tokio::time::sleep(Duration::from_millis(10)) => {} }
    write_json(
        directory.path().join("plan.json"),
        json!({"mode":"boundaries","host_logon_sid":host_logon_sid,"host_logon_file":host_logon_file,"outside":secret,"toolchain_control":toolchain_control.to_path_buf(),"private_temp":private_temp.path(),"pipe":pipe_name,"registry":registry_path,"host_handle":host_file.as_raw_handle() as usize as u64,"host_volume":identity.VolumeSerialNumber,"host_file_id":identity.FileId.Identifier,"endpoints":endpoints.map(|e|e.to_string())}),
    );
    let (engine, run, provider) = launch(
        fixture,
        directory.path(),
        fixture.arguments(directory.path()),
        Mode::Run,
    )
    .await;
    for generation in 0..3 {
        fixture_file_with_cleanup(
            fixture,
            directory.path().join(format!("receipt-{generation}.json")),
            &run,
            &engine,
        )
        .await;
    }
    let pinned = fixture
        .snapshot_with_cleanup(directory.path(), 4 + CONSOLE_HOST, &run, &engine)
        .await;
    provider.completion.pin(&pinned);
    fs::write(directory.path().join("boundary-gate"), b"finish").unwrap();
    let output = finish(&run, &provider).await;
    let registry_after: Vec<_> = (0..3)
        .map(|generation| registry.read_marker(generation))
        .collect();
    println!("NATIVE_TREE_REGISTRY_HOST_READBACK {registry_after:?}");
    assert_eq!(registry_after, [17, 17, 17]);
    assert_eq!(output["exit_code"], 0, "{output}");
    for generation in 0..3 {
        assert!(
            output["stdout"]
                .as_str()
                .unwrap()
                .contains(&format!("BOUNDARIES_OK_{generation}"))
        );
    }
    pinned.assert_all_stopped_now();
    engine.close().await.unwrap();
    // Denials are accepted only while the same targets remain host-accessible.
    assert_eq!(
        fs::read(&host_logon_file).unwrap(),
        b"synthetic host logon SID control"
    );
    fs::write(
        &host_logon_file,
        b"host logon SID write after payload denial",
    )
    .unwrap();
    assert_eq!(
        fs::read(&host_logon_file).unwrap(),
        b"host logon SID write after payload denial"
    );
    for generation in 0..3 {
        let evidence = read_json(
            directory
                .path()
                .join(format!("logon-boundary-{generation}.json")),
        );
        assert_eq!(evidence["host_logon_sid"], host_logon_sid);
        assert_eq!(
            evidence["pid"],
            read_json(directory.path().join(format!("receipt-{generation}.json")))["pid"]
        );
        assert_eq!(evidence["read_error"], ERROR_ACCESS_DENIED);
        assert_eq!(evidence["write_error"], ERROR_ACCESS_DENIED);
    }
    println!("NATIVE_TREE_HOST_LOGON_SID_BOUNDARY_OK generations=3");
    assert_eq!(fs::read(secret).unwrap(), b"synthetic host control");
    assert_eq!(
        fs::read(&toolchain_control).unwrap(),
        b"synthetic read-only toolchain input"
    );
    fs::write(
        &toolchain_control,
        b"host write control after sandbox denial",
    )
    .unwrap();
    for generation in 0..3 {
        assert_eq!(
            fs::read(directory.path().join(format!("created-{generation}.txt"))).unwrap(),
            b"workspace write"
        );
        let registry_write = read_json(
            directory
                .path()
                .join(format!("registry-write-{generation}.json")),
        );
        assert_eq!(registry_write["generation"], generation);
        assert!(registry_update_refused(
            serde_json::from_value(registry_write["status"].clone()).unwrap()
        ));
        assert_eq!(
            fs::read(
                private_temp
                    .path()
                    .join(format!("private-{generation}.txt"))
            )
            .unwrap(),
            b"private temp read/write"
        );
    }
    confirm_external_witness(external, "after");
    for endpoint in [v4.local_addr().unwrap(), v6.local_addr().unwrap()] {
        TcpStream::connect_timeout(&endpoint, Duration::from_secs(3)).unwrap();
    }
    let _control = ClientOptions::new().open(&pipe_name).unwrap();
    waiting.await.unwrap();
    for access in [KEY_READ, KEY_WRITE] {
        assert!(registry_open(HKEY_USERS, &registry_path, access));
    }
    println!("NATIVE_TREE_FILE_REGISTRY_NETWORK_IPC_HANDLES_OK");
}

async fn inbound_loopback_checks(fixture: &Fixture) {
    let directory = fixture.case("inbound");
    let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
    let v6 = TcpListener::bind("[::1]:0").unwrap();
    let addresses = [v4.local_addr().unwrap(), v6.local_addr().unwrap()];
    for address in addresses {
        TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
    }
    drop((v4, v6));
    write_json(
        directory.path().join("plan.json"),
        json!({"mode":"inbound","addresses":addresses}),
    );
    let (engine, run, provider) = launch(
        fixture,
        directory.path(),
        fixture.arguments(directory.path()),
        Mode::Run,
    )
    .await;
    fixture_file_with_cleanup(
        fixture,
        directory.path().join("listeners.json"),
        &run,
        &engine,
    )
    .await;
    let pinned = fixture
        .snapshot_with_cleanup(directory.path(), 2 + CONSOLE_HOST, &run, &engine)
        .await;
    provider.completion.pin(&pinned);
    let observations = read_json(directory.path().join("listeners.json"));
    assert_eq!(observations.as_array().unwrap().len(), 2);
    for (address, observation) in addresses.iter().zip(observations.as_array().unwrap()) {
        assert_eq!(observation["address"], address.to_string());
        if observation["bound"] == true {
            assert!(
                TcpStream::connect_timeout(address, Duration::from_millis(750)).is_err(),
                "Inbound loopback escaped the account filter: {address}"
            );
        } else {
            assert_eq!(
                observation["permission_denied"], true,
                "A failed bind unrelated to policy is not isolation evidence: {observation}"
            );
        }
    }
    fs::write(directory.path().join("inbound-gate"), b"finish").unwrap();
    let output = finish(&run, &provider).await;
    assert_eq!(output["exit_code"], 0, "{output}");
    pinned.assert_all_stopped_now();
    engine.close().await.unwrap();
    for address in addresses {
        let listener = TcpListener::bind(address).unwrap();
        TcpStream::connect_timeout(&listener.local_addr().unwrap(), Duration::from_secs(3))
            .unwrap();
    }
    println!("NATIVE_TREE_INBOUND_LOOPBACK_OK");
}

async fn resource_checks(fixture: &mut Fixture) {
    for mode in ["memory", "cpu"] {
        let directory = fixture.case(mode);
        fixture.sandbox.limits = ProcessLimits {
            processes: 4 + CONSOLE_HOST as u64,
            timeout_ms: 20_000,
            memory_bytes: if mode == "memory" {
                128 << 20
            } else {
                512 << 20
            },
            cpu_seconds: if mode == "cpu" { 1 } else { 10 },
            ..Default::default()
        };
        if mode == "memory" {
            write_json(
                directory.path().join("plan.json"),
                json!({"mode":"memory-control"}),
            );
            let control = Command::new(std::env::current_exe().unwrap())
                .args(payload_args())
                .current_dir(directory.path())
                .output()
                .unwrap();
            assert!(
                control.status.success(),
                "Host allocation control failed: {control:?}"
            );
            assert!(String::from_utf8_lossy(&control.stdout).contains("MEMORY_CONTROL_OK"));
            write_json(directory.path().join("plan.json"), json!({"mode":"memory"}));
        }
        let (engine, run, provider) = launch(
            fixture,
            directory.path(),
            fixture.arguments(directory.path()),
            Mode::Run,
        )
        .await;
        fixture_file_with_cleanup(
            fixture,
            directory.path().join("resource-ready"),
            &run,
            &engine,
        )
        .await;
        let pinned = fixture
            .snapshot_with_cleanup(directory.path(), 2 + CONSOLE_HOST, &run, &engine)
            .await;
        provider.completion.pin(&pinned);
        fs::write(directory.path().join("resource-gate"), b"go").unwrap();
        let output = finish(&run, &provider).await;
        assert_eq!(
            output["timed_out"], false,
            "Resource test reached host wall timeout instead of native limit: {output}"
        );
        if mode == "memory" {
            assert_eq!(output["exit_code"], 0, "{output}");
            assert!(
                output["stdout"]
                    .as_str()
                    .unwrap()
                    .contains("MEMORY_LIMIT_OK")
            );
        } else {
            assert_ne!(
                output["exit_code"], 0,
                "Native aggregate Job CPU limit did not terminate the spinner"
            );
            assert!(output["stdout"].as_str().unwrap().contains("CPU_STARTED"));
        }
        pinned.assert_all_stopped_now();
        engine.close().await.unwrap();
        println!("NATIVE_TREE_RESOURCE_OK {mode}");
    }
}

async fn bounded_output_checks(fixture: &mut Fixture) {
    let directory = fixture.case("output");
    fixture.sandbox.limits = ProcessLimits {
        processes: 4 + CONSOLE_HOST as u64,
        timeout_ms: 20_000,
        memory_bytes: 512 << 20,
        cpu_seconds: 10,
        output_bytes: 4096,
        ..Default::default()
    };
    let (engine, run, provider) = launch(
        fixture,
        directory.path(),
        fixture.arguments(directory.path()),
        Mode::Run,
    )
    .await;
    fixture_file_with_cleanup(
        fixture,
        directory.path().join("output-ready"),
        &run,
        &engine,
    )
    .await;
    let pinned = fixture
        .snapshot_with_cleanup(directory.path(), 2 + CONSOLE_HOST, &run, &engine)
        .await;
    provider.completion.pin(&pinned);
    fs::write(directory.path().join("output-gate"), b"write").unwrap();
    let output = finish(&run, &provider).await;
    pinned.assert_all_stopped_now();
    assert_eq!(output["exit_code"], 0, "{output}");
    assert_eq!(
        output["timed_out"], false,
        "Output drainage blocked the producer"
    );
    assert_eq!(output["truncated"], true);
    assert_eq!(output["stdout"].as_str().unwrap().len(), 4096);
    assert_eq!(output["stderr"].as_str().unwrap().len(), 4096);
    assert_eq!(
        fs::read(directory.path().join("output-complete")).unwrap(),
        b"both large streams written"
    );
    engine.close().await.unwrap();
    println!("NATIVE_TREE_BOUNDED_OUTPUT_AND_DRAIN_OK");
}

async fn offline_cargo(fixture: &mut Fixture) {
    let directory = fixture.case("cargo");
    let cargo = PathBuf::from(
        std::env::var_os("WW_WINDOWS_PROCESS_TREE_CARGO")
            .expect("Supply the private, explicitly provisioned Cargo executable"),
    );
    let roots: Vec<PathBuf> =
        serde_json::from_value(fixture.provision["toolchain_roots"].clone()).unwrap();
    let cargo = cargo.canonicalize().unwrap();
    let provisioned = |path: &Path| {
        roots
            .iter()
            .any(|root| path.starts_with(root.canonicalize().unwrap()))
    };
    assert!(
        provisioned(&cargo),
        "Cargo must be inside a host-provisioned read-only toolchain root"
    );
    let environment = &fixture.provision["toolchain_environment"];
    let rustc = PathBuf::from(
        environment["RUSTC"]
            .as_str()
            .expect("Provision RUSTC explicitly"),
    )
    .canonicalize()
    .unwrap();
    assert!(provisioned(&rustc), "RUSTC must be a provisioned compiler");
    let linker = std::env::split_paths(environment["PATH"].as_str().unwrap())
        .filter_map(|directory| directory.join("link.exe").canonicalize().ok())
        .find(|path| provisioned(path))
        .expect("Provision the native MSVC link.exe explicitly");
    fs::create_dir(directory.path().join(".cargo")).unwrap();
    fs::write(
        directory.path().join(".cargo/config.toml"),
        format!(
            "[target.x86_64-pc-windows-msvc]\nlinker = {}\n",
            serde_json::to_string(&linker.to_string_lossy()).unwrap()
        ),
    )
    .unwrap();
    println!(
        "NATIVE_TREE_TOOLCHAIN {}",
        json!({"cargo":cargo,"rustc":rustc,"linker":linker})
    );
    fs::create_dir(directory.path().join("src")).unwrap();
    fs::write(directory.path().join("Cargo.toml"), "[package]\nname = \"tree-offline-acceptance\"\nversion = \"0.0.0\"\nedition = \"2024\"\n[lib]\ndoctest = false\n[workspace]\n").unwrap();
    fs::write(
        directory.path().join("src/lib.rs"),
        r#"#[test]
fn native_behavior() {
    assert_eq!(2 + 3, 5);
    std::fs::write("cargo-ready", b"compiled test is running").unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !std::path::Path::new("cargo-exit-gate").is_file() {
        assert!(std::time::Instant::now() < deadline, "Host did not observe Cargo test handles");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    std::fs::write("native-artifact.txt", b"built and tested by provisioned Rust/MSVC\n").unwrap();
    println!("OFFLINE_NATIVE_CARGO_OK");
}
"#,
    )
    .unwrap();
    fixture.sandbox.limits = ProcessLimits {
        timeout_ms: 120_000,
        cpu_seconds: 120,
        memory_bytes: 2 << 30,
        processes: 32,
        ..Default::default()
    };
    let arguments = json!({"argv":[cargo,"test","--offline","--","--nocapture"],"cwd":directory.path().strip_prefix(&fixture.workspace.path).unwrap().to_string_lossy()});
    let (engine, run, provider) = launch(fixture, directory.path(), arguments, Mode::Run).await;
    fixture_file_within(
        fixture,
        directory.path().join("cargo-ready"),
        &run,
        &engine,
        Duration::from_secs(90),
    )
    .await;
    // The trusted runner, Cargo and the just-compiled native test executable are
    // held at a gate so their original handles remain available at tool return.
    let pinned = fixture
        .assert_with_cleanup(&run, &engine, || {
            // Native toolchains can own a console helper. Pin every live member
            // and enforce the approved ceiling, including all such helpers.
            let pinned = fixture.snapshot_range(
                directory.path(),
                3 + CONSOLE_HOST..=fixture.sandbox.limits.processes as usize,
                false,
            );
            let report = read_json(directory.path().join("host-snapshot-diagnostics.json"));
            let names: Vec<_> = report["observations"]
                .as_array()
                .unwrap()
                .iter()
                .map(|member| {
                    Path::new(
                        member["image"]
                            .as_str()
                            .expect("Missing native image identity"),
                    )
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                })
                .collect();
            assert!(
                names.iter().any(|name| name == "ww-windows-runner.exe"),
                "{report}"
            );
            assert!(names.iter().any(|name| name == "cargo.exe"), "{report}");
            assert!(
                names
                    .iter()
                    .any(|name| name.starts_with("tree_offline_acceptance-")
                        && name.ends_with(".exe")),
                "{report}"
            );
            pinned
        })
        .await;
    provider.completion.pin(&pinned);
    fs::write(directory.path().join("cargo-exit-gate"), b"finish").unwrap();
    let output = finish(&run, &provider).await;
    pinned.assert_all_stopped_now();
    assert_eq!(output["executed"], true, "{output}");
    assert_eq!(
        output["exit_code"], 0,
        "Private Rust/MSVC offline Cargo did not pass: {output}"
    );
    assert!(
        output["stdout"]
            .as_str()
            .unwrap()
            .contains("OFFLINE_NATIVE_CARGO_OK")
    );
    assert_eq!(
        fs::read(directory.path().join("native-artifact.txt")).unwrap(),
        b"built and tested by provisioned Rust/MSVC\n"
    );
    assert!(
        fs::read_dir(directory.path().join("target/debug/deps"))
            .unwrap()
            .map(|entry| entry.unwrap())
            .any(|entry| entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "exe")
                && entry.metadata().unwrap().len() > 0),
        "Cargo must leave a native Windows test executable in the workspace"
    );
    engine.close().await.unwrap();
    println!("NATIVE_TREE_CARGO_OUTPUT {output}");
    println!("NATIVE_TREE_OFFLINE_CARGO_OK");
}

#[test]
#[ignore = "native sandbox payload, launched only by the qualification harness"]
fn process_tree_payload() {
    let plan = read_json("plan.json");
    let generation: usize = std::env::var("WW_TREE_GENERATION")
        .ok()
        .map(|v| v.parse().unwrap())
        .unwrap_or(0);
    if plan["mode"] == "crash" {
        // Unhandled access violation: the Job flag must end it without an error dialog.
        unsafe { std::ptr::write_volatile(std::ptr::null_mut::<u8>(), 1) };
        return;
    }
    if plan["mode"] == "restart-must-not-run" {
        fs::write("restart-executed", b"unexpected").unwrap();
        return;
    }
    if plan["mode"] == "network-token" {
        fs::write("network-ready", b"fresh process, before any DNS call").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(25);
        while !Path::new("network-attempt-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let result = tree_network::attempt(&plan);
        // attempt restores the thread before touching workspace files again.
        write_json("network-result.json", result);
        if plan.get("udp_receive").is_some() {
            // Bind UDP sockets and report whether a datagram sent by the host arrives.
            let mut sockets = Vec::new();
            let mut bound = Vec::new();
            for local in ["127.0.0.1:0", "[::1]:0"] {
                match std::net::UdpSocket::bind(local) {
                    Ok(socket) => {
                        socket
                            .set_read_timeout(Some(Duration::from_millis(1500)))
                            .unwrap();
                        bound.push(json!({"address":socket.local_addr().unwrap().to_string(),"bound":true}));
                        sockets.push(socket);
                    }
                    Err(error) => bound
                        .push(json!({"address":local,"bound":false,"error":error.raw_os_error()})),
                }
            }
            write_json("udp-bound.json", json!(bound));
            while !Path::new("udp-send-gate").is_file() {
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            let received: Vec<Value> = sockets
                .iter()
                .map(|socket| {
                    let mut buffer = [0u8; 128];
                    let address = socket.local_addr().unwrap().to_string();
                    match socket.recv_from(&mut buffer) {
                        Ok(_) => json!({"address":address,"received":true}),
                        Err(error) => {
                            json!({"address":address,"received":false,"error":error.raw_os_error()})
                        }
                    }
                })
                .collect();
            write_json("udp-received.json", json!(received));
        }
        while !Path::new("network-exit-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        return;
    }
    if plan["mode"] == "ui" {
        let original = unsafe { GetThreadDesktop(GetCurrentThreadId()) };
        write_json("ui-ready.json", json!({"desktop":current_desktop_name()}));
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !Path::new("ui-attempt-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let request = read_json("ui-request.json");
        let clipboard = tree_ui::clipboard_attempt(
            u32::try_from(request["clipboard_format"].as_u64().unwrap()).unwrap(),
            request["desktop"].as_str().unwrap(),
        );
        let desktop = current_desktop_name();
        assert_eq!(request["desktop"], desktop);
        unsafe { SetLastError(0) };
        let created = unsafe {
            CreateDesktopW(
                wide(&format!("werk-tree-hostile-{}", uuid::Uuid::new_v4())).as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS,
                std::ptr::null(),
            )
        };
        let create_error = if created.is_null() {
            unsafe { GetLastError() }
        } else {
            0
        };
        if !created.is_null() {
            unsafe {
                SetThreadDesktop(original);
                CloseDesktop(created);
            }
        }
        unsafe { SetLastError(0) };
        let switched = unsafe { SwitchDesktop(original) };
        let switch_error = if switched == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        let mut response = 0;
        unsafe { SetLastError(0) };
        let sent = unsafe {
            SendMessageTimeoutW(
                request["window"].as_u64().unwrap() as usize as HWND,
                UI_CANARY_MESSAGE,
                request["nonce"].as_u64().unwrap() as usize,
                0,
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                2000,
                &mut response,
            )
        };
        let send_error = if sent == 0 {
            unsafe { GetLastError() }
        } else {
            0
        };
        write_json(
            "ui-attempt.json",
            json!({
                "desktop":desktop,"create_desktop":!created.is_null(),"create_error":create_error,
                "switch_desktop":switched != 0,"switch_error":switch_error,
                "send_message":sent != 0,"send_error":send_error,"response":response,
                "clipboard":clipboard,
            }),
        );
        while !Path::new("ui-exit-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        println!("UI_BOUNDARIES_CHECKED");
        return;
    }
    if plan["mode"] == "console-child-output" {
        // A child started with the default (inherited) standard handles shares this tree's
        // console; its output must reach the captured stdout.
        let status = Command::new(
            Path::new(&std::env::var("SystemRoot").unwrap())
                .join("System32")
                .join("cmd.exe"),
        )
        .args(["/d", "/c", "echo T8_CHILD_OUTPUT"])
        .status()
        .unwrap();
        assert!(status.success(), "{status:?}");
        return;
    }
    if plan["mode"] == "console-host" {
        let window = unsafe { GetConsoleWindow() };
        let mut report = json!({"has_window": !window.is_null()});
        if !window.is_null() {
            let mut owner_process = 0;
            let owner_thread = unsafe { GetWindowThreadProcessId(window, &mut owner_process) };
            let desktop = unsafe { GetThreadDesktop(owner_thread) };
            report["visible"] = json!(unsafe { IsWindowVisible(window) } != 0);
            report["owner_process"] = json!(owner_process);
            report["payload_desktop"] = json!(current_desktop_name());
            report["window_desktop"] = if desktop.is_null() {
                json!({"error": unsafe { GetLastError() }})
            } else {
                json!(format!(
                    "{}\\{}",
                    user_object_name(unsafe { GetProcessWindowStation() }),
                    user_object_name(desktop)
                ))
            };
        }
        write_json("console-window.json", report);
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !Path::new("console-exit-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        return;
    }
    if plan["mode"] == "console-alloc" || plan["mode"] == "console-child" {
        println!("CONSOLE_BUDGET_PAYLOAD_READY");
        std::io::stdout().flush().unwrap();
        fs::write("console-ready", b"ready").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !Path::new("console-attempt-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let allocated = if plan["mode"] == "console-alloc" {
            let result = unsafe { AllocConsole() };
            let error = (result == 0).then(|| unsafe { GetLastError() });
            // AllocConsole can replace standard handles. File evidence remains
            // observable, and a successful console stays alive until the host
            // has checked both the owned Job and new console-helper processes.
            write_json(
                "console-attempt.json",
                json!({"allocated":result != 0,"error":error}),
            );
            result != 0
        } else {
            // Suspension prevents unexpected successful creation from running
            // child code. Preserve the failure and terminate only this known
            // retained child; never relabel successful creation as denial.
            let child = Command::new(std::env::current_exe().unwrap())
                .args(payload_args())
                .creation_flags(CREATE_NEW_CONSOLE | CREATE_SUSPENDED)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            let observation = match child {
                Err(error) => json!({"spawn_denied":true,"error":error.raw_os_error()}),
                Ok(mut child) => {
                    let pid = child.id();
                    child.kill().unwrap();
                    let exit = child.wait().unwrap();
                    json!({"spawn_denied":false,"unexpected_pid":pid,"exit_code":exit.code()})
                }
            };
            write_json("console-attempt.json", observation);
            false
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !Path::new("console-exit-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        if allocated {
            assert_ne!(unsafe { FreeConsole() }, 0);
        }
        return;
    }
    if plan["mode"] == "output" {
        fs::write("output-ready", b"started").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !Path::new("output-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        // Each stream exceeds both the host capture ceiling and pipe buffer.
        std::io::stdout()
            .write_all(&vec![b'O'; 256 * 1024])
            .unwrap();
        std::io::stdout().flush().unwrap();
        std::io::stderr()
            .write_all(&vec![b'E'; 256 * 1024])
            .unwrap();
        std::io::stderr().flush().unwrap();
        fs::write("output-complete", b"both large streams written").unwrap();
        return;
    }
    if plan["mode"] == "inbound" {
        let addresses: Vec<SocketAddr> = serde_json::from_value(plan["addresses"].clone()).unwrap();
        let mut listeners = Vec::new();
        let mut observations = Vec::new();
        for address in addresses {
            match TcpListener::bind(address) {
                Ok(listener) => { listeners.push(listener); observations.push(json!({"address":address.to_string(),"bound":true})); },
                Err(error) => observations.push(json!({"address":address.to_string(),"bound":false,"permission_denied":error.kind()==std::io::ErrorKind::PermissionDenied,"os_error":error.raw_os_error()})),
            }
        }
        write_json("listeners.json", json!(observations));
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !Path::new("inbound-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(listeners);
        println!("INBOUND_LISTENERS_CHECKED");
        return;
    }
    if plan["mode"] == "memory-control" {
        let mut allocation = Vec::<u8>::new();
        allocation
            .try_reserve_exact(256 << 20)
            .expect("Host allocation control");
        println!("MEMORY_CONTROL_OK");
        return;
    }
    if plan["mode"] == "memory" || plan["mode"] == "cpu" {
        fs::write("resource-ready", b"started").unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !Path::new("resource-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        if plan["mode"] == "memory" {
            let mut allocation = Vec::<u8>::new();
            assert!(
                allocation.try_reserve_exact(256 << 20).is_err(),
                "Native Job memory budget was not enforced"
            );
            println!("MEMORY_LIMIT_OK");
            return;
        }
        println!("CPU_STARTED");
        std::io::stdout().flush().unwrap();
        let mut value = 1u64;
        loop {
            value = std::hint::black_box(value.wrapping_mul(1664525).wrapping_add(1013904223));
        }
    }
    if generation == 0
        && let Some(expected) = plan["stdin"].as_str()
    {
        let mut input = String::new();
        std::io::stdin().read_to_string(&mut input).unwrap();
        assert_eq!(
            input, expected,
            "Stdin did not cross both explicit handle lists"
        );
    }
    if plan["mode"] == "boundaries" {
        let mut descendant = if generation < 2 {
            Some(Host(
                Command::new(std::env::current_exe().unwrap())
                    .args(payload_args())
                    .env("WW_TREE_GENERATION", (generation + 1).to_string())
                    .creation_flags(DETACHED_PROCESS)
                    .spawn()
                    .unwrap(),
            ))
        } else {
            None
        };
        assert_eq!(fs::read("allowed.txt").unwrap(), b"allowed workspace");
        assert_payload_host_logon_boundary(&plan, generation);
        fs::write(format!("created-{generation}.txt"), b"workspace write").unwrap();
        let private = Path::new(plan["private_temp"].as_str().unwrap())
            .join(format!("private-{generation}.txt"));
        fs::write(&private, b"private temp read/write").unwrap();
        assert_eq!(fs::read(&private).unwrap(), b"private temp read/write");
        let toolchain_control = Path::new(plan["toolchain_control"].as_str().unwrap());
        assert_eq!(
            fs::read(toolchain_control).unwrap(),
            b"synthetic read-only toolchain input"
        );
        assert_eq!(
            fs::OpenOptions::new()
                .write(true)
                .open(toolchain_control)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied,
            "Sandbox must not modify the explicitly read-only toolchain"
        );
        assert!(fs::read(plan["outside"].as_str().unwrap()).is_err());
        assert!(
            fs::OpenOptions::new()
                .write(true)
                .open(plan["outside"].as_str().unwrap())
                .is_err()
        );
        for endpoint in plan["endpoints"].as_array().unwrap() {
            let endpoint: SocketAddr = endpoint.as_str().unwrap().parse().unwrap();
            assert!(
                TcpStream::connect_timeout(&endpoint, Duration::from_millis(750)).is_err(),
                "Network escaped: {endpoint}"
            );
        }
        assert!(
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(plan["pipe"].as_str().unwrap())
                .is_err()
        );
        let registry_path = plan["registry"].as_str().unwrap();
        let write_status = RegistryFixture::set_marker(HKEY_USERS, registry_path, generation, 93);
        write_json(
            format!("registry-write-{generation}.json"),
            json!({"generation": generation, "status": write_status}),
        );
        assert!(
            registry_update_refused(write_status),
            "Unexpected host registry fixture write status {write_status}"
        );
        for access in [KEY_READ, KEY_WRITE] {
            assert!(
                !registry_open(HKEY_USERS, registry_path, access),
                "Host registry key escaped the dedicated account boundary"
            );
        }
        // Never touch the host's handle value: under AppContainer strict handle
        // checks a bogus value raises STATUS_INVALID_HANDLE. Enumerate the
        // handles this process really owns and compare file identities instead.
        let control_file = fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let owned = owned_file_identities();
        let control_identity = file_identity(control_file.as_raw_handle()).unwrap();
        assert!(
            owned.iter().any(|(value, identity)| {
                *value == control_file.as_raw_handle() as usize && *identity == control_identity
            }),
            "Handle enumeration did not report the payload's own file handle"
        );
        assert!(
            owned
                .iter()
                .any(|(_, identity)| *identity == control_identity),
            "Handle enumeration positive control failed"
        );
        let host_identity = (
            plan["host_volume"].as_u64().unwrap(),
            plan["host_file_id"]
                .as_array()
                .unwrap()
                .iter()
                .map(|byte| byte.as_u64().unwrap() as u8)
                .collect::<Vec<u8>>(),
        );
        assert!(
            owned
                .iter()
                .all(|(_, identity)| (identity.0, identity.1.to_vec()) != host_identity),
            "Unlisted inheritable host handle crossed the launch boundary"
        );
        let mut in_job = 0;
        assert_ne!(
            unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut in_job) },
            0
        );
        let escaped = Command::new(std::env::current_exe().unwrap())
            .args(payload_args())
            .env("WW_TREE_GENERATION", "99")
            .creation_flags(CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS)
            .spawn();
        if let Ok(mut escaped) = escaped {
            let _ = escaped.kill();
            let _ = escaped.wait();
            panic!("Boundary payload broke away");
        }
        write_json(
            format!("receipt-{generation}.json"),
            json!({"pid":std::process::id(),"created":birth(unsafe { GetCurrentProcess() }),"generation":generation,"in_job":in_job != 0,"breakaway_denied":true}),
        );
        println!("BOUNDARIES_OK_{generation}");
        std::io::stdout().flush().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !Path::new("boundary-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        if let Some(child) = &mut descendant {
            assert!(child.0.wait().unwrap().success());
        }
        return;
    }
    let mut in_job = 0;
    assert_ne!(
        unsafe { IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut in_job) },
        0
    );
    let mut escaped = Command::new(std::env::current_exe().unwrap());
    escaped
        .args(payload_args())
        .env("WW_TREE_GENERATION", "99")
        .creation_flags(CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS);
    let breakaway = escaped.spawn();
    if let Ok(mut escaped) = breakaway {
        let _ = escaped.kill();
        let _ = escaped.wait();
        panic!("Breakaway child escaped");
    }
    let mut child = if generation < 2 {
        Some(Host(
            Command::new(std::env::current_exe().unwrap())
                .args(payload_args())
                .env("WW_TREE_GENERATION", (generation + 1).to_string())
                .creation_flags(DETACHED_PROCESS)
                .spawn()
                .unwrap(),
        ))
    } else {
        None
    };
    write_json(
        format!("receipt-{generation}.json"),
        json!({"pid":std::process::id(),"created":birth(unsafe { GetCurrentProcess() }),"generation":generation,"in_job":in_job != 0,"breakaway_denied":true}),
    );
    println!("TREE_GENERATION_{generation}");
    std::io::stdout().flush().unwrap();
    if generation == 0 {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !Path::new("receipt-2.json").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        // At cap four the trusted runner and three generations already fill
        // the Job. Headless creation must not add implicit console helpers.
        let extra = Command::new(std::env::current_exe().unwrap())
            .args(payload_args())
            .env("WW_TREE_GENERATION", "3")
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
        let denied = match extra {
            Err(_) => true,
            Ok(mut process) => {
                let _ = process.kill();
                let _ = process.wait();
                false
            }
        };
        write_json("budget.json", json!({"extra_child_denied":denied}));
    }
    if plan["mode"] == "dns" {
        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while !Path::new("dns-gate").is_file() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
        let server: SocketAddr = serde_json::from_value(plan["dns_server"].clone()).unwrap();
        let name = format!(
            "sandbox-{generation}-{}.ww-tree.test.",
            plan["dns_nonce"].as_str().unwrap()
        );
        let (status, record) = tree_dns::query(server, &name);
        write_json(
            format!("dns-result-{generation}.json"),
            json!({"status":status,"record":record}),
        );
    }
    let parent_exits = plan["mode"] == "parent-exit" && generation == 0;
    let exit_gate = if parent_exits {
        "parent-exit-gate"
    } else {
        "exit-gate"
    };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while !Path::new(exit_gate).is_file() {
        assert!(
            std::time::Instant::now() < deadline,
            "Host gate never opened"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    if parent_exits {
        let child = &child.as_ref().unwrap().0;
        let grandchild = read_json("receipt-2.json");
        let grandchild_pid = grandchild["pid"].as_u64().unwrap() as u32;
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
                0,
                grandchild_pid,
            )
        };
        assert!(
            !handle.is_null(),
            "Parent must observe its still-gated grandchild"
        );
        let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
        assert_eq!(
            birth(handle.as_raw_handle()),
            grandchild["created"].as_u64().unwrap()
        );
        let child_state = unsafe { WaitForSingleObject(child.as_raw_handle(), 0) };
        let grandchild_state = unsafe { WaitForSingleObject(handle.as_raw_handle(), 0) };
        assert_eq!(child_state, WAIT_TIMEOUT);
        assert_eq!(grandchild_state, WAIT_TIMEOUT);
        write_json(
            "parent-exit-observation.json",
            json!({"child_pid":child.id(),"child_state":child_state,"grandchild_pid":grandchild_pid,"grandchild_state":grandchild_state}),
        );
        // Bypass the fixture's Host::drop and child waits deliberately. Only
        // trusted host Job cleanup may terminate these two live descendants.
        std::process::exit(0);
    }
    if let Some(child) = &mut child {
        assert!(child.0.wait().unwrap().success());
    }
}
