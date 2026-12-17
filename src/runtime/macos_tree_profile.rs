//! Seatbelt profile, start gate and environment of the macOS process-tree backend.
//!
//! Pure data and argument building; nothing here starts a process outside the tests. All
//! varying values are `-D` parameters, never Scheme source or a shell string.
use super::{Result, WorkerError};
use std::path::{Path, PathBuf};

pub(super) const BACKEND: &str = "seatbelt-tree";
pub(super) const PROFILE_VERSION: u32 = 4;
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
/// CA bundle inside the sandbox (the `/private/etc/ssl` read grant covers it).
pub(super) const CA_BUNDLE: &str = "/private/etc/ssl/cert.pem";
/// Number of opt-in toolchain directory parameter slots (`TOOLCHAIN_DIR_0` ...); the host
/// configuration allows at most this many entries.
pub(super) const TOOLCHAIN_DIR_SLOTS: usize = super::toolchain_dirs::MAX_TOOLCHAIN_DIRS;

// The sysctl list is the single-process one for now; names Cargo, rustc, cc and ld need are
// added from Seatbelt deny logs. Never `kern.proc*` or `kern.procargs*`: Seatbelt filters
// sysctls by name, not by target PID.
//
// `(deny process-info*)` before the same-sandbox allow is load-bearing: under `(deny default)`
// alone `proc_pidinfo` and the numeric `kern.procargs2` / `kern.proc.pid` sysctls of another
// process of the same user still succeed (macOS 26.6, found by the boundary test of
// `tests/macos_process_tree.rs`); with the explicit deny first, only members of the same
// sandbox answer.
//
// `/Library/Apple/System/Library/PrivateFrameworks` is read and mapped because several entries
// below `/System/Library` (MobileDevice, AirTrafficHost and DeviceLink on a current Mac) are
// symlinks into it: SIP-protected frameworks that Apple installs out of band. Seatbelt checks
// the resolved path, so the `/System/Library` grant does not cover them. `xcrun` (behind
// `/usr/bin/cc` and `/usr/bin/git`) runs `xcodebuild -find` when its cache in the private
// TMPDIR is cold; the `xcodebuild` of Xcode 16.4 (macos-14) loads the `IDEiOSSupportCore`
// plug-in at start, which links MobileDevice, and without the grant it failed with
// "Initialization failed" and exit status 72. Only that folder is granted: not the rest of
// `/Library/Apple/System/Library` (CoreServices, LaunchDaemons, Receipts, Preferences) and not
// `/Library/Developer/PrivateFrameworks`.
pub(super) const TREE_PROFILE_TEMPLATE: &str = r#"(version 1)
(deny default)
(deny mach-task-special-port-get)
(deny mach-task-special-port-set)
(allow process-fork)
(allow process-exec)
(allow signal (target same-sandbox))
(deny process-info*)
(allow process-info* (target same-sandbox))
(deny iokit-get-properties)
(allow sysctl-read
  (sysctl-name "hw.ncpu" "hw.logicalcpu" "hw.physicalcpu" "hw.pagesize"
               "hw.pagesize_compat"
               "kern.osrelease" "kern.ostype" "kern.osversion" "kern.version"
               "sysctl.proc_translated"))
(allow file-read* file-map-executable
  (subpath "/System/Library")
  (subpath "/Library/Apple/System/Library/PrivateFrameworks")
  (subpath "/usr/lib") (subpath "/usr/share") (subpath "/bin") (subpath "/usr/bin")
  (subpath "/usr/libexec") (subpath "/Library/Developer/CommandLineTools")
  (subpath (param "TOOLCHAIN")) (subpath (param "DEVELOPER_ROOT"))
  (subpath "/private/var/select") (subpath "/private/etc/ssl")
  (subpath (param "WORKSPACE")) (subpath (param "PRIVATE_TMP")))
(allow file-read* (literal "/Library/Preferences/com.apple.dt.Xcode.plist"))
(allow file-read-metadata (literal "/") (literal "/var") (literal "/tmp")
  (literal "/etc") (literal "/dev/null") (literal "/private") (literal "/private/var")
  (literal "/private/tmp") (literal "/private/etc")
  (path-ancestors (param "PRIVATE_TMP"))
  (path-ancestors (param "TOOLCHAIN"))
  (path-ancestors (param "DEVELOPER_ROOT")))
(if (not (string=? (param "WORKSPACE") "/"))
    (allow file-read-metadata (path-ancestors (param "WORKSPACE"))))
(allow file-read-data (literal "/")
  (literal "/dev/null") (literal "/dev/zero")
  (literal "/dev/random") (literal "/dev/urandom"))
(allow file-write-data (literal "/dev/null"))
(allow file-write* (subpath (param "PRIVATE_TMP")))
; Opt-in toolchain directories (`macos_toolchain_dirs`): one parameter per slot, empty when
; unused. Read and map-executable only (exec itself is the global `allow process-exec`);
; never a write.
(define (grant-toolchain-dir slot)
  (if (not (string=? (param slot) ""))
      (begin
        (allow file-read* file-map-executable (subpath (param slot)))
        (allow file-read-metadata (path-ancestors (param slot))))))
(grant-toolchain-dir "TOOLCHAIN_DIR_0")
(grant-toolchain-dir "TOOLCHAIN_DIR_1")
(grant-toolchain-dir "TOOLCHAIN_DIR_2")
(grant-toolchain-dir "TOOLCHAIN_DIR_3")
(grant-toolchain-dir "TOOLCHAIN_DIR_4")
(grant-toolchain-dir "TOOLCHAIN_DIR_5")
(grant-toolchain-dir "TOOLCHAIN_DIR_6")
(grant-toolchain-dir "TOOLCHAIN_DIR_7")
(grant-toolchain-dir "TOOLCHAIN_DIR_8")
(grant-toolchain-dir "TOOLCHAIN_DIR_9")
(grant-toolchain-dir "TOOLCHAIN_DIR_10")
(grant-toolchain-dir "TOOLCHAIN_DIR_11")
(grant-toolchain-dir "TOOLCHAIN_DIR_12")
(grant-toolchain-dir "TOOLCHAIN_DIR_13")
(grant-toolchain-dir "TOOLCHAIN_DIR_14")
(grant-toolchain-dir "TOOLCHAIN_DIR_15")
(if (string=? (param "WRITABLE") "true")
    (allow file-write* (subpath (param "WORKSPACE"))))
(deny file-write-unlink (literal (param "WORKSPACE")))
(deny file-write* (subpath (string-append (param "WORKSPACE") "/.werkworker")))
(allow file-write-data (literal (param "CANARY")))
(if (not (string=? (param "PROXY_PORT") "0"))
    (allow network-outbound (remote tcp (string-append "localhost:" (param "PROXY_PORT")))))
"#;

/// The profile that runs: the template with its `.werkworker` line replaced by the generated
/// protection block (design 4.1). Built once; the descriptor hashes this text.
pub(super) fn tree_profile() -> &'static str {
    static PROFILE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PROFILE.get_or_init(|| super::macos::protect::generate(TREE_PROFILE_TEMPLATE))
}

/// Fixed gate text: waits for `go` on fd 3, then runs the payload. Hashed into the descriptor.
pub(super) const GATE: &str = r#"IFS= read -r g <&3 && [ "$g" = go ] && exec 3<&- && exec -- "$@""#;

pub(super) fn gate_argv(argv: &[String]) -> Vec<String> {
    let mut out = vec![
        "/bin/sh".to_owned(),
        "-c".to_owned(),
        GATE.to_owned(),
        "ww-gate".to_owned(),
    ];
    out.extend_from_slice(argv);
    out
}

pub(super) struct ProfileParams {
    pub(super) workspace: PathBuf,
    pub(super) private_tmp: PathBuf,
    pub(super) toolchain: PathBuf,
    pub(super) developer_root: PathBuf,
    pub(super) canary: PathBuf,
    /// Canonical opt-in directories, at most [`TOOLCHAIN_DIR_SLOTS`].
    pub(super) toolchain_dirs: Vec<PathBuf>,
    pub(super) writable: bool,
    /// 0 means no network rule.
    pub(super) proxy_port: u16,
    /// What this launch protects, from the launch scan (see `macos_protect::launch_params`).
    pub(super) plan: super::launch_scan::LaunchPlan,
}

fn text(path: &Path, what: &str) -> Result<String> {
    let value = path.to_str().ok_or_else(|| {
        WorkerError::new(
            "path_denied",
            format!("Seatbelt requires a UTF-8 {what} path"),
        )
    })?;
    if value.contains('\0') {
        return Err(WorkerError::new(
            "path_denied",
            format!("The {what} path contains a NUL byte"),
        ));
    }
    Ok(value.to_owned())
}

/// A parameter path must be absolute, free of `..`, `.` and empty components, without a
/// trailing `/`, and not the root: Seatbelt compares the text, so only a canonical-looking path
/// means what the profile says.
fn parameter_path(path: &Path, what: &str) -> Result<String> {
    let value = text(path, what)?;
    let canonical = value.len() > 1
        && value.starts_with('/')
        && !value.ends_with('/')
        && value[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..");
    if !canonical {
        return Err(WorkerError::new(
            "path_denied",
            format!("The {what} path must be absolute and canonical, and not \"/\""),
        ));
    }
    // Second line of defence: a volume alias (`/System/Volumes/Data/...`, `/.nofollow/...`)
    // names the same files as a path the profile also compares as text, so no parameter may
    // use one.
    if super::toolchain_dirs::is_volume_alias(path) {
        return Err(WorkerError::new(
            "path_denied",
            format!("The {what} path {value} is a volume alias path; refused"),
        ));
    }
    Ok(value)
}

impl ProfileParams {
    /// `sandbox-exec -p PROFILE -D K=V ... -- /bin/sh -c GATE ww-gate <payload>`.
    pub(super) fn sandbox_exec_argv(&self, payload: &[String]) -> Result<Vec<String>> {
        if payload.is_empty() || payload.iter().any(|arg| arg.contains('\0')) {
            return Err(WorkerError::new("invalid_argv", "Invalid program/argv"));
        }
        let mut out = vec![
            SANDBOX_EXEC.to_owned(),
            "-p".to_owned(),
            tree_profile().to_owned(),
        ];
        if self.toolchain_dirs.len() > TOOLCHAIN_DIR_SLOTS {
            return Err(WorkerError::new(
                "path_denied",
                format!("At most {TOOLCHAIN_DIR_SLOTS} toolchain directories can be granted"),
            ));
        }
        let mut params: Vec<(String, String)> = [
            ("WORKSPACE", parameter_path(&self.workspace, "workspace")?),
            (
                "PRIVATE_TMP",
                parameter_path(&self.private_tmp, "private temporary")?,
            ),
            ("TOOLCHAIN", parameter_path(&self.toolchain, "toolchain")?),
            (
                "DEVELOPER_ROOT",
                parameter_path(&self.developer_root, "developer root")?,
            ),
            ("CANARY", parameter_path(&self.canary, "canary")?),
            ("WRITABLE", self.writable.to_string()),
            ("PROXY_PORT", self.proxy_port.to_string()),
        ]
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect();
        // Every slot is always defined (empty = unused), so the profile text never changes.
        for slot in 0..TOOLCHAIN_DIR_SLOTS {
            let value = match self.toolchain_dirs.get(slot) {
                Some(dir) => parameter_path(dir, "toolchain directory")?,
                None => String::new(),
            };
            params.push((format!("TOOLCHAIN_DIR_{slot}"), value));
        }
        // The protection slots of the plan of this launch; a launch without findings and
        // secrets leaves them empty.
        params.extend(super::macos::protect::launch_params(
            &self.plan,
            &self.workspace,
        )?);
        for (key, value) in params {
            out.push("-D".to_owned());
            out.push(format!("{key}={value}"));
        }
        out.push("--".to_owned());
        out.extend(gate_argv(payload));
        Ok(out)
    }
}

/// The payload environment as the tree descriptor shows it, built by [`environment`] itself
/// with placeholders for the run's private temp, toolchain, developer directory, SDK, proxy
/// token and port, so the descriptor cannot drift from the code (design 13.5 M7). `network` is
/// `None` for an offline run, else whether cargo goes online.
pub(super) fn environment_entries(network: Option<bool>) -> Vec<String> {
    let placeholder = |name: &str| PathBuf::from(format!("<{name}>"));
    let mut entries = environment(
        &placeholder("private-temp"),
        &placeholder("toolchain"),
        &placeholder("developer-dir"),
        &placeholder("sdk-root"),
        network.map(|cargo| ("<proxy-token>", 0, cargo)),
    )
    .unwrap_or_default();
    for entry in &mut entries {
        *entry = entry.replace("127.0.0.1:0", "127.0.0.1:<proxy-port>");
    }
    entries.extend(super::payload_env::descriptor_entries());
    entries
}

/// `.../X.app/Contents/Developer` -> `.../X.app/Contents`; any other directory is its own root
/// (for example `/Library/Developer/CommandLineTools`).
pub(super) fn developer_root(developer_dir: &Path) -> PathBuf {
    let in_bundle = developer_dir.file_name().is_some_and(|n| n == "Developer")
        && developer_dir
            .parent()
            .is_some_and(|contents| contents.file_name().is_some_and(|n| n == "Contents"))
        && developer_dir
            .parent()
            .and_then(Path::parent)
            .and_then(|app| app.extension())
            .is_some_and(|ext| ext == "app");
    if in_bundle {
        developer_dir
            .parent()
            .unwrap_or(developer_dir)
            .to_path_buf()
    } else {
        developer_dir.to_path_buf()
    }
}

/// `RLIMIT_NPROC` for a job. The count is taken in the final child, so it already includes the
/// payload root; the budget counts the root too (like Linux `pids.max`), hence `count - 1 +
/// budget`: the kernel refuses the (budget + 1)-th member at creation.
pub(super) fn nproc_limit(current_user_processes: u64, budget: u64) -> u64 {
    current_user_processes
        .saturating_sub(1)
        .saturating_add(budget)
        .max(1)
}

/// Environment of the payload. `network` is `(proxy token, proxy port, cargo online)`.
/// Errors for a path that is not UTF-8 (or contains NUL).
pub(super) fn environment(
    private_tmp: &Path,
    toolchain: &Path,
    developer_dir: &Path,
    sdk_root: &Path,
    network: Option<(&str, u16, bool)>,
) -> Result<Vec<String>> {
    let tmp = text(private_tmp, "private temporary")?;
    let toolchain = text(toolchain, "toolchain")?;
    let developer_dir = text(developer_dir, "developer directory")?;
    let sdk_root = text(sdk_root, "SDK")?;
    let mut env = vec![
        format!("PATH={}/bin:/usr/bin:/bin", toolchain),
        format!("HOME={tmp}"),
        format!("TMPDIR={tmp}"),
        format!("CARGO_HOME={tmp}/cargo-home"),
        "LANG=C.UTF-8".to_owned(),
        format!("DEVELOPER_DIR={}", developer_dir),
        format!("SDKROOT={}", sdk_root),
    ];
    match network {
        None => env.push("CARGO_NET_OFFLINE=true".to_owned()),
        Some((token, port, cargo_online)) => {
            let proxy = format!("http://run:{token}@127.0.0.1:{port}");
            for name in [
                "HTTPS_PROXY",
                "HTTP_PROXY",
                "https_proxy",
                "http_proxy",
                "PIP_PROXY",
            ] {
                env.push(format!("{name}={proxy}"));
            }
            env.push("NO_PROXY=".to_owned());
            env.push("no_proxy=".to_owned());
            env.push(format!("SSL_CERT_FILE={CA_BUNDLE}"));
            env.push(format!("GIT_SSL_CAINFO={CA_BUNDLE}"));
            env.push("GIT_TERMINAL_PROMPT=0".to_owned());
            env.push("GIT_CEILING_DIRECTORIES=/".to_owned());
            env.push("PIP_DISABLE_PIP_VERSION_CHECK=1".to_owned());
            if cargo_online {
                env.push(format!("CARGO_HTTP_PROXY={proxy}"));
                env.push(format!("CARGO_HTTP_CAINFO={CA_BUNDLE}"));
            } else {
                env.push("CARGO_NET_OFFLINE=true".to_owned());
            }
        }
    }
    Ok(env)
}

#[cfg(test)]
pub(super) mod test_support {
    use std::process::Command;

    /// A pipe whose both ends are close-on-exec, so parallel tests never leak them into each
    /// other's children.
    pub(in crate::runtime) fn cloexec_pipe() -> (libc::c_int, libc::c_int) {
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        for fd in fds {
            assert_eq!(
                unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
                0
            );
        }
        (fds[0], fds[1])
    }

    /// Makes `read_fd` the child's fd 3 (the gate descriptor); only that copy survives exec.
    pub(in crate::runtime) fn gate_on_fd3(command: &mut Command, read_fd: libc::c_int) {
        use std::os::unix::process::CommandExt;
        unsafe {
            command.pre_exec(move || {
                if read_fd == 3 {
                    // dup2 onto itself would keep close-on-exec.
                    if libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                } else if libc::dup2(read_fd, 3) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn tree_profile_reads_the_out_of_band_apple_private_frameworks_and_nothing_wider() {
        let profile = tree_profile();
        let start = profile
            .find("(allow file-read* file-map-executable")
            .unwrap();
        let block = &profile[start..start + profile[start..].find("\n(allow").unwrap()];
        assert!(
            block.contains(r#"(subpath "/Library/Apple/System/Library/PrivateFrameworks")"#),
            "{block}"
        );
        assert!(!profile.contains(r#"(subpath "/Library/Apple")"#));
        assert!(!profile.contains(r#"(subpath "/Library/Apple/System/Library")"#));
    }

    #[test]
    fn tree_profile_denies_werkworker_writes_after_the_workspace_grant() {
        let profile = tree_profile();
        let allow = profile
            .find("(allow file-write* (subpath (param \"WORKSPACE\")))")
            .unwrap();
        let deny = profile
            .find("; Protected-path block")
            .expect("tree profile must hold the protection block");
        assert!(
            !profile.contains("(subpath (string-append (param \"WORKSPACE\") \"/.werkworker\"))"),
            "the template line must be replaced"
        );
        assert!(
            deny > allow,
            "the deny must follow the allow (last match wins)"
        );
    }

    use super::test_support::{cloexec_pipe, gate_on_fd3};
    use super::*;
    use std::process::{Command, Stdio};

    fn params(dir: &Path, proxy_port: u16) -> ProfileParams {
        let private = dir.join("private");
        std::fs::create_dir_all(&private).unwrap();
        let workspace = dir.join("ws");
        std::fs::create_dir_all(&workspace).unwrap();
        ProfileParams {
            workspace: workspace.canonicalize().unwrap(),
            private_tmp: private.canonicalize().unwrap(),
            toolchain: PathBuf::from("/Library/Developer/CommandLineTools/usr"),
            developer_root: PathBuf::from("/Library/Developer/CommandLineTools"),
            canary: dir.canonicalize().unwrap().join("canary"),
            toolchain_dirs: Vec::new(),
            writable: true,
            proxy_port,
            plan: Default::default(),
        }
    }

    #[test]
    fn profile_compiles_offline_and_with_a_port() {
        for port in [0_u16, 47_820] {
            let dir = tempfile::tempdir().unwrap();
            let argv = params(dir.path(), port)
                .sandbox_exec_argv(&["/usr/bin/true".into()])
                .unwrap();
            assert_eq!(argv[0], SANDBOX_EXEC);
            assert!(argv.contains(&format!("PROXY_PORT={port}")));
            // Run the gate with go on fd 3 so the payload (true) executes.
            let child = Command::new(&argv[0])
                .args(&argv[1..])
                .stdin(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn_with_gate();
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "port {port}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    /// Spawns with a pipe on fd 3 that carries `line`, then closes the write end.
    fn spawn_gated(command: &mut Command, line: Option<&[u8]>) -> std::process::Child {
        let (read_fd, write_fd) = cloexec_pipe();
        gate_on_fd3(command, read_fd);
        let child = command.spawn().unwrap();
        unsafe {
            if let Some(line) = line {
                libc::write(write_fd, line.as_ptr().cast(), line.len());
            }
            libc::close(write_fd);
            libc::close(read_fd);
        }
        child
    }

    trait GateSpawn {
        fn spawn_with_gate(&mut self) -> std::process::Child;
    }

    impl GateSpawn for Command {
        fn spawn_with_gate(&mut self) -> std::process::Child {
            spawn_gated(self, Some(b"go\n"))
        }
    }

    /// Runs `tool` as the payload of the profile whose granted directories are `granted`;
    /// workspace and private directory live in `base/run`. Returns (success, stdout, stderr).
    fn run_tool(granted: &[PathBuf], base: &Path, tool: &Path) -> (bool, String, String) {
        let mut p = params(&base.join("run"), 0);
        p.toolchain_dirs = granted.to_vec();
        let argv = p
            .sandbox_exec_argv(&[tool.to_str().unwrap().to_owned()])
            .unwrap();
        let output = Command::new(&argv[0])
            .args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn_with_gate()
            .wait_with_output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    fn make_tool(dir: &Path, name: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dir).unwrap();
        let tool = dir.join(name);
        std::fs::write(&tool, format!("#!/bin/sh\necho tool-{name}\n")).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        tool
    }

    #[test]
    fn a_granted_toolchain_directory_allows_exec_and_a_plain_one_does_not() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let granted = make_tool(&base.join("granted/bin"), "tool");
        let other = make_tool(&base.join("other/bin"), "tool");
        let root = base.join("granted");
        // The grant covers the tree below the directory: exec and read.
        let (ok, stdout, stderr) = run_tool(std::slice::from_ref(&root), &base, &granted);
        assert!(ok, "granted tool failed: {stderr}");
        assert_eq!(stdout, "tool-tool\n");
        // The same tool in a directory that is not granted is refused, with and without any
        // other grant.
        for list in [vec![], vec![root.clone()]] {
            let (ok, stdout, _) = run_tool(&list, &base, &other);
            assert!(!ok, "a tool outside every grant ran: {stdout:?}");
            assert!(stdout.is_empty());
        }
    }

    #[test]
    fn a_granted_directory_is_read_only_and_every_slot_works() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let mut granted = Vec::new();
        let mut tools = Vec::new();
        for slot in 0..TOOLCHAIN_DIR_SLOTS {
            let dir = base.join(format!("g{slot}"));
            tools.push(make_tool(&dir, "tool"));
            granted.push(dir);
        }
        // The last slot is as usable as the first.
        for slot in [0, TOOLCHAIN_DIR_SLOTS - 1] {
            let (ok, stdout, stderr) = run_tool(&granted, &base, &tools[slot]);
            assert!(ok, "slot {slot}: {stderr}");
            assert_eq!(stdout, "tool-tool\n");
        }
        // Read + exec only: the payload cannot write into a granted directory.
        let mut p = params(&base.join("run"), 0);
        p.toolchain_dirs = granted.clone();
        let target = granted[0].join("new-file");
        let argv = p
            .sandbox_exec_argv(&[
                "/usr/bin/touch".to_owned(),
                target.to_str().unwrap().to_owned(),
            ])
            .unwrap();
        let status = Command::new(&argv[0])
            .args(&argv[1..])
            .stderr(Stdio::null())
            .spawn_with_gate()
            .wait()
            .unwrap();
        assert!(!status.success());
        assert!(!target.exists());
    }

    #[test]
    fn toolchain_directories_are_parameters_bounded_and_canonical() {
        let dir = tempfile::tempdir().unwrap();
        let mut p = params(dir.path(), 0);
        p.toolchain_dirs = vec![PathBuf::from("/opt/a"), PathBuf::from("/opt/b")];
        let argv = p.sandbox_exec_argv(&["x".into()]).unwrap();
        // The profile text is the same constant for every list; the values are only -D.
        assert_eq!(argv[2], tree_profile());
        for (slot, value) in [(0, "/opt/a"), (1, "/opt/b"), (2, ""), (15, "")] {
            assert!(
                argv.contains(&format!("TOOLCHAIN_DIR_{slot}={value}")),
                "{slot}"
            );
        }
        assert!(!tree_profile().contains("/opt/a"));
        for bad in [
            "/",
            "rel",
            "/a/../b",
            "/a/",
            "/a\0b",
            "/System/Volumes/Data/Users/x/.ssh",
            "/.nofollow/Users",
            "/.resolve/x",
            "/.vol/1/2",
        ] {
            let mut p = params(dir.path(), 0);
            p.toolchain_dirs = vec![PathBuf::from(bad)];
            assert!(p.sandbox_exec_argv(&["x".into()]).is_err(), "{bad:?}");
        }
        let mut p = params(dir.path(), 0);
        p.toolchain_dirs = (0..=TOOLCHAIN_DIR_SLOTS)
            .map(|i| PathBuf::from(format!("/opt/d{i}")))
            .collect();
        assert!(p.sandbox_exec_argv(&["x".into()]).is_err());
    }

    #[test]
    fn gate_blocks_without_go_and_runs_with_go() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker");
        let payload = vec![
            "/usr/bin/touch".to_owned(),
            marker.to_str().unwrap().to_owned(),
        ];
        let argv = gate_argv(&payload);
        assert_eq!(&argv[..4], ["/bin/sh", "-c", GATE, "ww-gate"]);

        // Closed pipe without go: the read fails, sh exits, the marker is never written.
        let status = spawn_gated(Command::new(&argv[0]).args(&argv[1..]), None)
            .wait()
            .unwrap();
        assert!(!status.success());
        assert!(!marker.exists());

        // A line other than go also blocks.
        let status = spawn_gated(Command::new(&argv[0]).args(&argv[1..]), Some(b"nope\n"))
            .wait()
            .unwrap();
        assert!(!status.success());
        assert!(!marker.exists());

        // With go the payload runs.
        let mut child = Command::new(&argv[0]).args(&argv[1..]).spawn_with_gate();
        assert!(child.wait().unwrap().success());
        assert!(marker.exists());
    }

    #[test]
    fn gate_treats_a_leading_dash_c_as_a_program_not_an_option() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker");
        let script = format!("touch '{}'", marker.display());
        let argv = gate_argv(&["-c".to_owned(), script]);
        let output = Command::new(&argv[0])
            .args(&argv[1..])
            .stderr(Stdio::null())
            .spawn_with_gate()
            .wait()
            .unwrap();
        assert!(!output.success());
        assert!(!marker.exists());

        let argv = gate_argv(&["/bin/echo".to_owned(), "ok".to_owned()]);
        let output = Command::new(&argv[0])
            .args(&argv[1..])
            .stdout(Stdio::piped())
            .spawn_with_gate()
            .wait_with_output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"ok\n");
    }

    #[test]
    fn parameter_paths_must_be_absolute_and_canonical() {
        let dir = tempfile::tempdir().unwrap();
        let bad = |path: &str| {
            let fields: [fn(&mut ProfileParams, PathBuf); 5] = [
                |p, v| p.workspace = v,
                |p, v| p.private_tmp = v,
                |p, v| p.toolchain = v,
                |p, v| p.developer_root = v,
                |p, v| p.canary = v,
            ];
            for set in fields {
                let mut params = params(dir.path(), 0);
                set(&mut params, PathBuf::from(path));
                assert!(
                    params.sandbox_exec_argv(&["x".into()]).is_err(),
                    "{path:?} was accepted"
                );
            }
        };
        for path in [
            "/",
            "",
            "relative/dir",
            "/a/../b",
            "/a/./b",
            "/a/b/",
            "/a//b",
            "/a/..",
            "..",
            "/.",
        ] {
            bad(path);
        }
        assert!(
            params(dir.path(), 0)
                .sandbox_exec_argv(&["x".into()])
                .is_ok()
        );
    }

    #[test]
    fn environment_rejects_non_utf8_paths() {
        use std::os::unix::ffi::OsStringExt;
        let bad = PathBuf::from(std::ffi::OsString::from_vec(vec![b'/', 0xff]));
        let good = Path::new("/p");
        assert!(environment(&bad, good, good, good, None).is_err());
        assert!(environment(good, &bad, good, good, None).is_err());
        assert!(environment(good, good, &bad, good, None).is_err());
        assert!(environment(good, good, good, &bad, None).is_err());
        assert!(environment(good, good, good, good, None).is_ok());
    }

    #[test]
    fn rejects_nul_and_non_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let ok = params(dir.path(), 0);
        assert!(ok.sandbox_exec_argv(&["a\0b".into()]).is_err());
        assert!(ok.sandbox_exec_argv(&[]).is_err());
        let mut bad = params(dir.path(), 0);
        bad.workspace = PathBuf::from("/tmp/a\0b");
        assert!(bad.sandbox_exec_argv(&["x".into()]).is_err());
        use std::os::unix::ffi::OsStringExt;
        let mut bad = params(dir.path(), 0);
        bad.canary = PathBuf::from(std::ffi::OsString::from_vec(vec![b'/', 0xff]));
        assert!(bad.sandbox_exec_argv(&["x".into()]).is_err());
    }

    /// Pinned digest of the generated tree profile. A change here changes the approval hash
    /// of every user: bump `PROFILE_VERSION` with it.
    const GOLDEN_TREE_PROFILE_SHA256: &str =
        "f52b769b10cf956e388379b1b04ebfe76cd3bcec9b249247a6e4adebd7914419";

    #[test]
    fn golden_generated_tree_profile() {
        let text = tree_profile();
        assert_eq!(
            crate::runtime::hash(text.as_bytes()),
            GOLDEN_TREE_PROFILE_SHA256,
            "generated tree profile changed; full text:\n{text}"
        );
        // Only the `.werkworker` line differs from the template.
        let line =
            "(deny file-write* (subpath (string-append (param \"WORKSPACE\") \"/.werkworker\")))\n";
        let (before, after) = TREE_PROFILE_TEMPLATE.split_once(line).unwrap();
        assert_eq!(
            text,
            format!("{before}{}{after}", super::super::macos::protect::block())
        );
    }

    #[test]
    fn descriptor_environment_names_the_payload_entries() {
        let entries = environment_entries(None);
        for wanted in [
            "GIT_CONFIG_COUNT=4",
            "GIT_CONFIG_VALUE_3=<workspace>",
            "GIT_OPTIONAL_LOCKS=0",
            "HUSKY=0",
        ] {
            assert!(entries.iter().any(|e| e == wanted), "{wanted}");
        }
    }

    #[test]
    fn descriptor_environment_lists_everything_the_payload_gets() {
        // Offline: the cargo switch is part of the list.
        let offline = environment_entries(None);
        assert!(
            offline.contains(&"CARGO_NET_OFFLINE=true".to_owned()),
            "{offline:?}"
        );
        assert!(offline.contains(&"CARGO_HOME=<private-temp>/cargo-home".to_owned()));
        // With the proxy every variable `environment` sets is named, secrets as placeholders.
        for cargo in [false, true] {
            let listed = environment_entries(Some(cargo));
            let real = environment(
                Path::new("<private-temp>"),
                Path::new("<toolchain>"),
                Path::new("<developer-dir>"),
                Path::new("<sdk-root>"),
                Some(("<proxy-token>", 0, cargo)),
            )
            .unwrap();
            for line in &real {
                let shown = line.replace("127.0.0.1:0", "127.0.0.1:<proxy-port>");
                assert!(listed.contains(&shown), "{shown} is missing: {listed:?}");
            }
            for name in ["HTTPS_PROXY", "SSL_CERT_FILE", "GIT_CEILING_DIRECTORIES"] {
                assert!(
                    listed.iter().any(|l| l.starts_with(&format!("{name}="))),
                    "{name}"
                );
            }
            assert_eq!(
                listed.iter().any(|l| l.starts_with("CARGO_HTTP_PROXY=")),
                cargo
            );
            assert!(
                !listed.iter().any(|l| l.contains("secret")),
                "no real token: {listed:?}"
            );
        }
    }

    #[test]
    fn argv_carries_every_protection_slot_empty() {
        let dir = tempfile::tempdir().unwrap();
        let p = params(dir.path(), 0);
        let argv = p.sandbox_exec_argv(&["x".into()]).unwrap();
        let escaped = super::super::macos::protect::escape(p.workspace.to_str().unwrap()).unwrap();
        assert!(
            argv.contains(&format!("WORKSPACE_RE={escaped}")),
            "{argv:?}"
        );
        for (prefix, count) in [
            ("SECRETS_RE_", 16),
            ("PROTECTED_RE_", 4),
            ("ANCESTORS_RE_", 8),
        ] {
            for slot in 0..count {
                assert!(argv.contains(&format!("{prefix}{slot}=")), "{prefix}{slot}");
            }
        }
    }

    #[test]
    fn profile_text_has_no_forbidden_grants() {
        for forbidden in [
            "mach-lookup",
            "ipc-posix-shm",
            "iokit-open",
            "kern.proc",
            "network-bind",
            "network-inbound",
        ] {
            assert!(!tree_profile().contains(forbidden), "{forbidden}");
        }
        assert_eq!(PROFILE_VERSION, 4);
        assert_eq!(BACKEND, "seatbelt-tree");
    }

    #[test]
    fn developer_root_cases() {
        let root = |p: &str| developer_root(Path::new(p));
        assert_eq!(
            root("/Applications/Xcode.app/Contents/Developer"),
            PathBuf::from("/Applications/Xcode.app/Contents")
        );
        assert_eq!(
            root("/Applications/Xcode_16.app/Contents/Developer"),
            PathBuf::from("/Applications/Xcode_16.app/Contents")
        );
        assert_eq!(
            root("/Library/Developer/CommandLineTools"),
            PathBuf::from("/Library/Developer/CommandLineTools")
        );
        assert_eq!(root("/opt/Developer"), PathBuf::from("/opt/Developer"));
        assert_eq!(
            root("/x/Contents/Developer"),
            PathBuf::from("/x/Contents/Developer")
        );
    }

    #[test]
    fn nproc_limit_adds_and_saturates() {
        assert_eq!(nproc_limit(300, 128), 427);
        assert_eq!(nproc_limit(u64::MAX, 5), u64::MAX);
        assert_eq!(nproc_limit(0, 0), 1);
    }

    fn env(network: Option<(&str, u16, bool)>) -> Vec<String> {
        environment(
            Path::new("/p/priv"),
            Path::new("/t/usr"),
            Path::new("/Applications/Xcode.app/Contents/Developer"),
            Path::new("/sdk"),
            network,
        )
        .unwrap()
    }

    #[test]
    fn offline_environment() {
        assert_eq!(
            env(None),
            vec![
                "PATH=/t/usr/bin:/usr/bin:/bin",
                "HOME=/p/priv",
                "TMPDIR=/p/priv",
                "CARGO_HOME=/p/priv/cargo-home",
                "LANG=C.UTF-8",
                "DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer",
                "SDKROOT=/sdk",
                "CARGO_NET_OFFLINE=true",
            ]
        );
    }

    #[test]
    fn network_environment_matches_linux_variable_set() {
        let url = "http://run:tok@127.0.0.1:4000";
        let plain = env(Some(("tok", 4000, false)));
        for name in [
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "https_proxy",
            "http_proxy",
            "PIP_PROXY",
        ] {
            assert!(plain.contains(&format!("{name}={url}")), "{name}");
        }
        for line in [
            "NO_PROXY=",
            "no_proxy=",
            "SSL_CERT_FILE=/private/etc/ssl/cert.pem",
            "GIT_SSL_CAINFO=/private/etc/ssl/cert.pem",
            "GIT_TERMINAL_PROMPT=0",
            "GIT_CEILING_DIRECTORIES=/",
            "PIP_DISABLE_PIP_VERSION_CHECK=1",
            "CARGO_NET_OFFLINE=true",
        ] {
            assert!(plain.contains(&line.to_owned()), "{line}");
        }
        assert!(!plain.iter().any(|l| l.starts_with("CARGO_HTTP_")));

        let online = env(Some(("tok", 4000, true)));
        assert!(online.contains(&format!("CARGO_HTTP_PROXY={url}")));
        assert!(online.contains(&"CARGO_HTTP_CAINFO=/private/etc/ssl/cert.pem".to_owned()));
        assert!(!online.iter().any(|l| l.starts_with("CARGO_NET_OFFLINE")));
    }

    #[test]
    fn token_appears_only_in_network_environment_and_never_in_argv() {
        assert!(!env(None).iter().any(|l| l.contains("secrettoken")));
        let net = env(Some(("secrettoken", 1, false)));
        assert!(net.iter().any(|l| l.contains("secrettoken")));
        let dir = tempfile::tempdir().unwrap();
        let argv = params(dir.path(), 1)
            .sandbox_exec_argv(&["/usr/bin/true".into()])
            .unwrap();
        assert!(!argv.iter().any(|a| a.contains("secrettoken")));
    }
}
