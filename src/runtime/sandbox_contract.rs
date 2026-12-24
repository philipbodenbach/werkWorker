//! Host-derived execution contracts are part of the existing approval hash.
use super::*;

pub const CONTRACT_VERSION: u32 = 2;

/// What `remove_native_workspace_profiles_and_acl` did with the workspace ACL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AclRestore {
    /// The ACL and Low integrity label set by create-workspace were removed.
    Restored,
    /// They were not exactly the ones set by create-workspace (or could not be changed).
    Left(String),
}

impl Sandbox {
    /// Describe effective authority without starting a program or changing ACLs.
    pub async fn execution_description(
        &self,
        workspace: &Workspace,
        writable: bool,
    ) -> Result<Value> {
        #[cfg(not(windows))]
        if self.native.windows_process_tree.is_some() {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "The selected Windows process-tree profile requires native Windows",
            ));
        }
        #[cfg(not(target_os = "linux"))]
        if self.native.linux_process_tree.is_some() {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "The selected Linux process-tree profile requires Linux",
            ));
        }
        #[cfg(not(target_os = "macos"))]
        if self.native.macos_process_tree.is_some() {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "The selected macOS process-tree profile requires macOS",
            ));
        }
        workspace.revalidate().await?;
        if self.limits.timeout_ms == 0
            || self.limits.memory_bytes == 0
            || self.limits.cpu_seconds == 0
            || self.limits.processes == 0
        {
            return Err(WorkerError::new(
                "invalid_limits",
                "Mandatory process limits must be nonzero",
            ));
        }
        #[cfg(target_os = "linux")]
        let mut description = {
            // The launcher is read and hashed here and executed later: the same trust check as
            // the start (design D-H15).
            let launcher = super::launcher_trust::trusted_launcher(&self.bubblewrap)?;
            let metadata = tokio::fs::metadata(&launcher).await?;
            if !metadata.is_file() || metadata.len() > 16 * 1024 * 1024 {
                return Err(WorkerError::new(
                    "sandbox_unavailable",
                    "Invalid Bubblewrap launcher",
                ));
            }
            let bytes = tokio::fs::read(&launcher).await?;
            if self.native.linux_process_tree.is_some() {
                linux_tree::description(self, workspace, &launcher, hash(bytes)).await?
            } else {
                json!({
                    "backend":"bubblewrap", "launcher":launcher, "launcher_sha256":hash(bytes),
                    "workspace_view":"/workspace", "network":false, "ipc":"private namespaces",
                    "host_home":false, "runtime_resources":[{"path":"/usr","access":"read-only"}],
                    "temporary_resources":"private /tmp", "descendants":"PID namespace teardown",
                    "host_exit_cleanup":true, "inode_bound_workspace":true,
                    "seccomp":linux_seccomp::descriptor(),
                    "start_gate":{"kind":"sh-script", "sha256":hash(linux_tree::GATE_SCRIPT)},
                    "resource_scope":"per-process rlimits; UID process ceiling, not aggregate cgroup quotas",
                    "protected_paths":crate::protected_paths::POLICY_VERSION,
                    "environment":linux_environment_entries()
                })
            }
        };
        #[cfg(target_os = "macos")]
        let mut description = if self.native.macos_process_tree.is_some() {
            macos_tree::description(self, workspace, writable)?
        } else {
            macos::description(self, workspace, writable)?
        };
        #[cfg(windows)]
        let mut description = if self.native.windows_process_tree.is_some() {
            windows_process_tree::description(self, workspace, writable)?
        } else {
            windows::description(workspace, writable, &self.limits)?
        };
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        let mut description = {
            return Err(WorkerError::new(
                "sandbox_unavailable",
                "No native process backend for this platform",
            ));
            #[allow(unreachable_code)]
            json!({})
        };
        description["contract_version"] = json!(CONTRACT_VERSION);
        description["workspace_identity"] = json!(workspace.identity);
        description["workspace_execution_identity"] = json!(workspace.execution_identity());
        description["persistent_workspace_identity"] =
            json!(workspace.supports_persistent_identity());
        description["workspace_path"] = json!(workspace.path);
        description["workspace_writable"] = json!(writable);
        // Only a verified proxy provisioning with approved hosts says anything but "no network".
        network_fields(&mut description, &self.native.net_allowlist);
        description["host_home"] = json!(false);
        description["limits"] = json!(self.limits);
        description["native_configuration"] = json!(self.native);
        Ok(description)
    }

    /// Recheck the exact host-derived contract immediately before dispatch.
    pub async fn verify_execution_description(
        &self,
        workspace: &Workspace,
        writable: bool,
        prepared: &Value,
    ) -> Result<()> {
        if prepared["contract_version"] != CONTRACT_VERSION {
            return Err(WorkerError::new(
                "sandbox_contract_changed",
                "Legacy or missing sandbox contract; prepare and approve the action again",
            ));
        }
        let actual = self.execution_description(workspace, writable).await?;
        if actual != *prepared {
            return Err(WorkerError::new(
                "sandbox_contract_changed",
                "Sandbox backend, workspace, resources, limits or reachable hosts changed after preparation; the action did not run. Prepare and approve it again.",
            ));
        }
        Ok(())
    }

    /// Explicit host operation: create a new dedicated Windows LPAC workspace.
    /// Existing directories are never adopted or recursively re-permissioned.
    pub async fn create_native_workspace(&self, path: impl AsRef<Path>) -> Result<Workspace> {
        #[cfg(windows)]
        {
            windows::create_workspace(path.as_ref()).await
        }
        #[cfg(not(windows))]
        {
            let _ = path;
            Err(WorkerError::new(
                "sandbox_unavailable",
                "Dedicated AppContainer workspace provisioning is a Windows host operation",
            ))
        }
    }

    /// Remove dedicated AppContainer profile storage after closing all workspace engines.
    /// This does not revoke tokens or remove the workspace ACL grants.
    pub fn remove_native_workspace_profiles(&self, workspace: &Workspace) -> Result<()> {
        #[cfg(windows)]
        {
            windows::remove_workspace_profiles(workspace)
        }
        #[cfg(not(windows))]
        {
            let _ = workspace;
            Err(WorkerError::new(
                "sandbox_unavailable",
                "AppContainer profile removal is Windows-only",
            ))
        }
    }

    /// Like [`Self::remove_native_workspace_profiles`], but first restores the workspace
    /// ACL and integrity label that `create_native_workspace` set, if they are still
    /// exactly what it set. The outcome says what happened to the ACL.
    pub fn remove_native_workspace_profiles_and_acl(
        &self,
        workspace: &Workspace,
    ) -> Result<AclRestore> {
        #[cfg(windows)]
        {
            let restore = windows::restore_workspace_acl(workspace)?;
            windows::remove_workspace_profiles(workspace)?;
            Ok(restore)
        }
        #[cfg(not(windows))]
        {
            let _ = workspace;
            Err(WorkerError::new(
                "sandbox_unavailable",
                "AppContainer profile removal is Windows-only",
            ))
        }
    }

    /// Capability report, including failures. A probe proves only its listed
    /// checks; browser isolation requires its own explicit native tests.
    pub async fn doctor(&self) -> Result<Value> {
        self.doctor_in(&std::env::temp_dir()).await
    }

    /// [`Self::doctor`] with an explicit parent for its scratch folder, which is always
    /// removed again, on every path (see [`ProbeDir`]).
    #[doc(hidden)]
    pub async fn doctor_in(&self, base: &Path) -> Result<Value> {
        if self.native.net_setup_error.is_some() {
            // The probe launches a process through the normal path, which refuses every start
            // while the user host list is unusable (D12). The doctor reports the sandbox, not
            // the list, so probe without the error. The list is reported on its own by the CLI
            // (`ww sandbox doctor`, its `--json` and the TUI panel read the file and name its
            // path, state and reason), which is where the model's refusal points. An SDK host
            // has the typed error in `net_setup_error`.
            let mut sandbox = self.clone();
            sandbox.native.net_setup_error = None;
            return Box::pin(sandbox.doctor_in(base)).await;
        }
        // The doctor reports the sandbox, not the approved hosts (D7-9, D7-14): its own probe
        // runs use a clone without hosts, so that a sandbox that cannot serve hosts still
        // reports its process tools as available. The descriptor and the network readiness
        // come from `self`. `net_setup_error` stays as it is (D12 is unchanged).
        let mut probe_sandbox = self.clone();
        probe_sandbox.native.net_allowlist = Default::default();
        probe_sandbox.native.net_allowlist_origins = Default::default();
        // The second value is the stored cause of an unavailable provisioning. It is **local
        // only**: it goes into this report for `ww sandbox doctor` and never into an error that
        // the model can see (those keep the fixed text of `net_failure`).
        let (network, network_cause): (Result<()>, Option<String>) = {
            #[cfg(windows)]
            let state = if self.native.windows_process_tree.is_some() {
                windows_process_tree::network_state(self).await
            } else {
                (self.network_support(), None)
            };
            #[cfg(not(windows))]
            let state = (self.network_support(), None);
            state
        };
        let network_proxy = network_proxy_report(network, network_cause);
        let mut probe = ProbeDir::create(base)?;
        let path = probe.path.clone();
        let files = async {
            let workspace = Workspace::open(&path).await?;
            workspace
                .write("probe", b"synthetic probe".to_vec(), None)
                .await?;
            if workspace.read("probe", 100).await? != b"synthetic probe"
                || workspace.read("../probe", 100).await.is_ok()
            {
                return Err(WorkerError::new(
                    "sandbox_probe_failed",
                    "Workspace confinement probe failed",
                ));
            }
            workspace.list(".", 10).await?;
            Ok::<_, WorkerError>(
                json!({"implemented":true,"available":true,"probe_verified":true,
                "verified":["create-only write","bounded read","listing","traversal rejection"],
                "identity":workspace.identity,
                "persistent_identity":workspace.supports_persistent_identity()}),
            )
        }
        .await;
        #[cfg(target_os = "linux")]
        let process = probe_sandbox.linux_probe(&path).await;
        #[cfg(target_os = "macos")]
        let process = async {
            // The probe workspace and its private review store sit side by side in the scratch
            // folder and go away together; the probe runs through the guarded launch path.
            let ws = path.join("ws");
            std::fs::create_dir(&ws)?;
            let workspace = Workspace::open(&ws).await?;
            let descriptor = self.execution_description(&workspace, false).await?;
            // The tree profile is probed with `cargo --version` through the full launch.
            let probe: Vec<String> = match &self.native.macos_process_tree {
                Some(tree) => vec![
                    tree.toolchain
                        .join("bin/cargo")
                        .to_string_lossy()
                        .into_owned(),
                    "--version".into(),
                ],
                None => vec!["/usr/bin/true".into()],
            };
            let result = super::review_guard::with_private_store(
                path.join("store"),
                probe_sandbox.run(&workspace, false, &probe, ".", CancellationToken::new()),
            )
            .await?;
            if result.exit_code != Some(0) || result.timed_out || result.cancelled {
                return Err(WorkerError::new(
                    "sandbox_probe_failed",
                    "Native process startup probe failed",
                ));
            }
            Ok(descriptor)
        }
        .await;
        #[cfg(windows)]
        let process = async {
            if self.native.windows_process_tree.is_some() {
                return windows_process_tree::doctor(self).await;
            }
            let workspace = windows::create_workspace(&path.join("process")).await?;
            let result = async {
                let descriptor = self.execution_description(&workspace, false).await?;
                let result = probe_sandbox
                    .run(
                        &workspace,
                        false,
                        &windows::probe_argv()?,
                        ".",
                        CancellationToken::new(),
                    )
                    .await?;
                if result.exit_code != Some(0) || result.timed_out || result.cancelled {
                    return Err(WorkerError::new(
                        "sandbox_probe_failed",
                        "Native process startup probe failed",
                    ));
                }
                Ok(descriptor)
            }
            .await;
            let profiles = windows::remove_workspace_profiles(&workspace);
            // The workspace pins the folder; release it before the folder is removed.
            drop(workspace);
            profiles?;
            result
        }
        .await;
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        let process: Result<Value> = Err(WorkerError::new(
            "sandbox_unavailable",
            "No native process backend",
        ));
        let file_report = files.unwrap_or_else(|error| json!({"implemented":cfg!(any(target_os="linux",target_os="macos",windows)),"available":false,"probe_verified":false,"error":error}));
        let process_report = match process {
            Ok(description) => json!({"implemented":true,"available":true,"probe_verified":true,
                "verified":["isolated native process startup and exit"],"contract":description}),
            Err(error) => {
                json!({"implemented":cfg!(any(target_os="linux",target_os="macos",windows)),"available":false,"probe_verified":false,"error":error})
            }
        };
        let browser_available = cfg!(target_os = "linux")
            && process_report["available"] == true
            && crate::browser::runtime_path().is_some();
        let browser = json!({"implemented":cfg!(target_os="linux"),"available":browser_available,
            "probe_verified":false,"reason":if cfg!(target_os="linux") {"Requires separate browser runtime and active browser conformance tests"} else {"Native process isolation does not implement isolated browser proxy/network transport"}});
        let cleanup = match probe.remove().await {
            Ok(()) => json!({"removed":true}),
            Err(error) => json!({"removed":false,"path":path,"error":error,
                "hint":"Remove it with `ww tmp purge --all --older-than-hours 0` (or delete the folder yourself)"}),
        };
        Ok(
            json!({"schema_version":2,"capabilities":{"files":file_report,"process":process_report,
            "network_proxy":network_proxy,
            "browser_check":browser,"browser_control":browser},"resource_limits":self.limits,
            "cleanup":cleanup}),
        )
    }

    /// Compatibility gate for callers that require an executable process backend.
    pub async fn require_process_backend(&self) -> Result<Value> {
        let report = self.doctor().await?;
        if report["capabilities"]["process"]["available"] != true {
            let error = &report["capabilities"]["process"]["error"];
            return Err(WorkerError::new(
                error["code"].as_str().unwrap_or("sandbox_unavailable"),
                error["message"]
                    .as_str()
                    .unwrap_or("Required native process isolation is unavailable"),
            ));
        }
        Ok(report)
    }
}

/// The doctor's scratch folder `werk_doctor_*`. Created first, removed by
/// [`ProbeDir::remove`] (which reports a failure) or, on any early return, error or
/// dropped future, by `Drop`. Removal never follows links or junctions out of the folder.
struct ProbeDir {
    path: PathBuf,
    done: bool,
}

impl ProbeDir {
    fn create(base: &Path) -> Result<Self> {
        let path = base.join(id("werk_doctor"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&path)?;
        Ok(Self { path, done: false })
    }

    /// Remove the folder, retrying briefly for transient errors (a probe process that is
    /// still exiting). A failure is returned, never hidden.
    async fn remove(&mut self) -> std::result::Result<(), String> {
        let mut attempt = 0;
        loop {
            match remove_probe_tree(&self.path) {
                Ok(()) => {
                    self.done = true;
                    return Ok(());
                }
                Err(error) if attempt < 20 && transient_removal_error(&error) => {
                    attempt += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(error) => {
                    self.done = true;
                    return Err(error.to_string());
                }
            }
        }
    }
}

impl Drop for ProbeDir {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        for _ in 0..5 {
            match remove_probe_tree(&self.path) {
                Ok(()) => return,
                Err(error) if transient_removal_error(&error) => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                Err(_) => return,
            }
        }
    }
}

/// `remove_dir_all` removes a symlink or junction as a link and does not enter its target.
///
/// NotFound counts as success only for the folder itself. After an apparent success the path
/// is checked once more: a folder that still exists (an entry made by a write that was still
/// running) is reported as "not empty", which the callers retry.
fn remove_probe_tree(path: &Path) -> std::io::Result<()> {
    match remove_attempt(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::DirectoryNotEmpty,
            "the probe folder still exists after its removal",
        )),
    }
}

#[cfg(not(test))]
fn remove_attempt(path: &Path) -> std::io::Result<()> {
    std::fs::remove_dir_all(path)
}

/// The network fields of a description, in one place: `network` is `"proxy"` exactly when the
/// backend reports `network_proxy.hosts > 0` (otherwise `false`), and a proxy description also
/// gets `hosts_digest` of `allowlist` (see [`add_hosts_digest`]).
fn network_fields(description: &mut Value, allowlist: &crate::net_proxy::Allowlist) {
    description["network"] = if description["network_proxy"]["hosts"]
        .as_u64()
        .is_some_and(|hosts| hosts > 0)
    {
        json!("proxy")
    } else {
        json!(false)
    };
    add_hosts_digest(description, allowlist);
}

/// Binds the description (and so every approval of it) to the exact set of approved hosts, not
/// only to their number (design 3.5): adds `hosts_digest` when `network` is `"proxy"`. Any other
/// description stays byte-for-byte as it was, so approvals of offline runs stay valid.
fn add_hosts_digest(description: &mut Value, allowlist: &crate::net_proxy::Allowlist) {
    if description["network"] == "proxy" {
        description["hosts_digest"] = json!(allowlist.digest());
    }
}

/// `capabilities.network_proxy` of the doctor report. `cause` is the stored cause of an
/// unavailable provisioning; it is added next to the (fixed) error and **only** there, for the
/// local `ww sandbox doctor`. It never becomes part of an error.
fn network_proxy_report(state: Result<()>, cause: Option<String>) -> Value {
    match state {
        Ok(()) => json!({"available":true}),
        Err(error) => {
            let mut report = json!({"available":false,"error":error});
            if let Some(cause) = cause {
                report["cause"] = json!(cause);
            }
            report
        }
    }
}

// Test seam: a thread-local number of removal attempts that fail with ENOTEMPTY without
// removing anything, as a write that is still running makes them fail.
#[cfg(test)]
thread_local! {
    static INJECTED_NOT_EMPTY: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    // Attempts that return `Ok(())` without removing anything (the "still exists after
    // success" case).
    static INJECTED_NO_OP: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn remove_attempt(path: &Path) -> std::io::Result<()> {
    let injected = INJECTED_NOT_EMPTY.with(|count| {
        let left = count.get();
        count.set(left.saturating_sub(1));
        left > 0
    });
    if injected {
        return Err(std::io::Error::from(std::io::ErrorKind::DirectoryNotEmpty));
    }
    let no_op = INJECTED_NO_OP.with(|count| {
        let left = count.get();
        count.set(left.saturating_sub(1));
        left > 0
    });
    if no_op {
        return Ok(());
    }
    std::fs::remove_dir_all(path)
}

fn transient_removal_error(error: &std::io::Error) -> bool {
    // Windows: 5 access denied and 32 sharing violation while a handle closes.
    // Unix: ENOTEMPTY (a write that was still running made an entry after the listing) and
    // EBUSY (a mount point or a file that is still being released).
    (cfg!(windows) && matches!(error.raw_os_error(), Some(5 | 32)))
        || (cfg!(unix)
            && matches!(
                error.kind(),
                std::io::ErrorKind::DirectoryNotEmpty | std::io::ErrorKind::ResourceBusy
            ))
}

#[cfg(test)]
mod probe_dir_tests {
    use super::*;

    fn leftovers(base: &Path) -> Vec<String> {
        std::fs::read_dir(base)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("werk_doctor_"))
            .collect()
    }

    #[tokio::test]
    async fn doctor_leaves_no_folder_on_success_or_error() {
        let base = tempfile::tempdir().unwrap();
        for sandbox in [
            Sandbox::default(),
            // Fails after the probe folder exists (the process probe is rejected).
            Sandbox {
                limits: ProcessLimits {
                    timeout_ms: 0,
                    ..Default::default()
                },
                bubblewrap: "/nonexistent/werkWorker-bwrap".into(),
                ..Default::default()
            },
        ] {
            let report = sandbox.doctor_in(base.path()).await.unwrap();
            assert_eq!(report["cleanup"]["removed"], true, "{report}");
            assert_eq!(leftovers(base.path()), Vec::<String>::new());
        }
    }

    #[tokio::test]
    async fn dropping_the_doctor_future_removes_the_folder() {
        let base = tempfile::tempdir().unwrap();
        let sandbox = Sandbox::default();
        let future = sandbox.doctor_in(base.path());
        // The folder is created on the first poll; then the future is dropped mid-flight.
        let _ = tokio::time::timeout(Duration::from_millis(1), future).await;
        assert_eq!(leftovers(base.path()), Vec::<String>::new());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn drop_retries_a_removal_that_fails_with_not_empty() {
        let base = tempfile::tempdir().unwrap();
        let probe = ProbeDir::create(base.path()).unwrap();
        std::fs::write(probe.path.join("late"), b"x").unwrap();
        INJECTED_NOT_EMPTY.with(|count| count.set(2));
        drop(probe);
        INJECTED_NOT_EMPTY.with(|count| count.set(0));
        assert_eq!(leftovers(base.path()), Vec::<String>::new());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn remove_retries_a_removal_that_fails_with_not_empty() {
        let base = tempfile::tempdir().unwrap();
        let mut probe = ProbeDir::create(base.path()).unwrap();
        std::fs::write(probe.path.join("late"), b"x").unwrap();
        INJECTED_NOT_EMPTY.with(|count| count.set(2));
        let result = probe.remove().await;
        INJECTED_NOT_EMPTY.with(|count| count.set(0));
        result.unwrap();
        assert_eq!(leftovers(base.path()), Vec::<String>::new());
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_still_exists_is_not_a_success() {
        let base = tempfile::tempdir().unwrap();
        let probe = ProbeDir::create(base.path()).unwrap();
        // The attempt reports success without removing: the check after it must turn that into
        // the transient kind, and the folder is still there; only a real removal ends it.
        INJECTED_NO_OP.with(|count| count.set(1));
        let error = remove_probe_tree(&probe.path).unwrap_err();
        assert!(transient_removal_error(&error), "{error}");
        assert!(probe.path.exists());
        remove_probe_tree(&probe.path).unwrap();
        assert!(!probe.path.exists());
    }

    #[tokio::test]
    async fn removal_handles_read_only_files_and_never_follows_links() {
        let base = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"x").unwrap();
        let mut probe = ProbeDir::create(base.path()).unwrap();
        let nested = probe.path.join("a").join("b");
        std::fs::create_dir_all(&nested).unwrap();
        let file = nested.join("ro");
        std::fs::write(&file, b"x").unwrap();
        let mut permissions = std::fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        std::fs::set_permissions(&file, permissions).unwrap();
        let link = probe.path.join("link");
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(outside.path(), &link).is_ok();
        #[cfg(windows)]
        let linked = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(outside.path())
            .output()
            .is_ok_and(|output| output.status.success());
        #[cfg(not(any(unix, windows)))]
        let linked = false;
        probe.remove().await.unwrap();
        assert_eq!(leftovers(base.path()), Vec::<String>::new());
        assert!(
            outside.path().join("keep").exists(),
            "link target was followed"
        );
        if !linked {
            eprintln!("note: could not create a link; link safety not exercised");
        }
    }
}

#[cfg(test)]
mod network_proxy_report_tests {
    use super::*;
    use crate::net_proxy::Allowlist;

    /// M4 and D7-14: the doctor reports whether the sandbox can serve approved hosts, and its
    /// own probe runs carry no hosts: approved hosts on a sandbox that cannot serve them never
    /// turn the process tools unavailable with a network code.
    #[tokio::test]
    async fn the_report_has_the_network_capability_and_the_probe_carries_no_hosts() {
        let base = tempfile::tempdir().unwrap();
        let mut sandbox = Sandbox::default();
        let plain = sandbox.doctor_in(base.path()).await.unwrap();
        let capability = &plain["capabilities"]["network_proxy"];
        assert_eq!(capability["available"], false, "{plain}");
        assert_eq!(
            capability["error"]["code"], "network_unavailable",
            "{plain}"
        );
        assert_eq!(plain["schema_version"], 2);
        sandbox.native.net_allowlist = Allowlist::from_entries(["example.com"]);
        let with_hosts = sandbox.doctor_in(base.path()).await.unwrap();
        assert_eq!(with_hosts["capabilities"]["network_proxy"], *capability);
        let code = |report: &Value| {
            report["capabilities"]["process"]["error"]["code"]
                .as_str()
                .map(str::to_owned)
        };
        assert_eq!(
            code(&with_hosts),
            code(&plain),
            "hosts must not change what the probe reports"
        );
        assert!(
            !code(&with_hosts)
                .unwrap_or_default()
                .starts_with("network_"),
            "{with_hosts}"
        );
        assert_eq!(
            with_hosts["capabilities"]["process"]["available"],
            plain["capabilities"]["process"]["available"]
        );
        // Nothing of the probe is left in the base folder.
        assert_eq!(std::fs::read_dir(base.path()).unwrap().count(), 0);
    }
}

#[cfg(test)]
mod hosts_digest_tests {
    use super::*;
    use crate::net_proxy::Allowlist;

    #[test]
    fn a_proxy_description_gets_exactly_the_digest_key() {
        let list = Allowlist::from_entries(["a.example.com", "b.example.com:8443"]);
        let mut description = json!({"network": "proxy", "network_proxy": {"hosts": 2}});
        let mut expected = description.clone();
        expected["hosts_digest"] = json!(list.digest());
        add_hosts_digest(&mut description, &list);
        assert_eq!(description, expected);
    }

    #[test]
    fn two_different_host_sets_of_the_same_size_give_different_descriptions() {
        let mut a = json!({"network": "proxy"});
        let mut b = a.clone();
        add_hosts_digest(&mut a, &Allowlist::from_entries(["a.example.com"]));
        add_hosts_digest(&mut b, &Allowlist::from_entries(["b.example.com"]));
        assert_ne!(a, b);
    }

    #[test]
    fn a_description_with_hosts_is_a_proxy_description_with_the_digest_of_the_allowlist() {
        let list = Allowlist::from_entries(["a.example.com", "b.example.com"]);
        let mut description = json!({"network_proxy": {"hosts": 2}});
        network_fields(&mut description, &list);
        assert_eq!(description["network"], "proxy");
        assert_eq!(description["hosts_digest"], json!(list.digest()));
    }

    #[test]
    fn no_hosts_or_no_proxy_part_is_no_network_and_no_digest() {
        let list = Allowlist::from_entries(["a.example.com"]);
        for mut description in [
            json!({"network_proxy": {"hosts": 0}}),
            json!({"network_proxy": {}}),
            json!({"backend": "x"}),
        ] {
            network_fields(&mut description, &list);
            assert_eq!(description["network"], json!(false), "{description}");
            assert!(description.get("hosts_digest").is_none(), "{description}");
        }
    }

    #[test]
    fn the_same_size_allowlists_give_different_digests_in_the_description() {
        let mut a = json!({"network_proxy": {"hosts": 1}});
        let mut b = a.clone();
        network_fields(&mut a, &Allowlist::from_entries(["a.example.com"]));
        network_fields(&mut b, &Allowlist::from_entries(["b.example.com"]));
        assert_ne!(a["hosts_digest"], b["hosts_digest"]);
        assert_ne!(a, b);
    }

    #[test]
    fn any_other_network_value_leaves_the_description_identical() {
        let list = Allowlist::from_entries(["a.example.com"]);
        for network in [json!(false), json!(true), json!("none"), json!(null)] {
            let mut description = json!({"network": network, "network_proxy": {"hosts": 1}});
            let before = description.clone();
            add_hosts_digest(&mut description, &list);
            assert_eq!(description, before, "{network}");
        }
        let mut without = json!({"backend": "x"});
        add_hosts_digest(&mut without, &list);
        assert_eq!(without, json!({"backend": "x"}));
    }

    /// The stored cause rides next to the fixed error, only when there is one, and an available
    /// network never carries it.
    #[test]
    fn the_network_report_carries_the_cause_next_to_the_fixed_error() {
        // Any code does: the report only carries the error it is given.
        let error = || WorkerError::new("sandbox_unavailable", "Fixed text");
        let failed = network_proxy_report(Err(error()), Some("filters changed".into()));
        assert_eq!(failed["available"], json!(false));
        assert_eq!(failed["error"]["message"], json!("Fixed text"));
        assert_eq!(failed["cause"], json!("filters changed"));
        let no_cause = network_proxy_report(Err(error()), None);
        assert!(no_cause.get("cause").is_none(), "{no_cause}");
        let ready = network_proxy_report(Ok(()), Some("stale".into()));
        assert_eq!(ready, json!({"available": true}));
    }
}
