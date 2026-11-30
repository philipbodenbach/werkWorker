//! Feasibility spike N0a (docs/network-and-checkout-plan.md): do common TLS clients
//! complete HTTPS under a write-restricted token, with and without an AppContainer
//! that holds the `internetClient` capability? No admin rights, no system changes:
//! everything lives in a temporary staging directory and a TEMPORARY AppContainer
//! profile that is deleted again at the end (also on panic via a drop guard).
//!
//! Run: `cargo run --example spike_tls_restricted_token` (real network access to
//! index.crates.io, static.crates.io, github.com, pypi.org; a few KB each).
//! Writes docs/evidence/network-spike-2026-11-22.json (error strings only).
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

// The spike drives Windows APIs; other systems get a stub `main` so `--all-targets` builds.
#[cfg(windows)]
mod spike {
    use serde_json::{Value, json};
    use std::{
        ffi::{OsStr, c_void},
        fs,
        mem::{size_of, zeroed},
        os::windows::ffi::OsStrExt,
        path::{Path, PathBuf},
        process::Command,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::*,
        Security::{Authorization::*, Isolation::*, *},
        Storage::FileSystem::*,
        System::{JobObjects::*, Threading::*},
    };

    fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
        s.as_ref().encode_wide().chain([0]).collect()
    }
    fn sid_from(text: &str) -> *mut c_void {
        let mut sid = null_mut();
        assert_ne!(
            unsafe { ConvertStringSidToSidW(wide(text).as_ptr(), &mut sid) },
            0
        );
        sid
    }
    fn sid_text(sid: *mut c_void) -> String {
        let mut p: *mut u16 = null_mut();
        assert_ne!(unsafe { ConvertSidToStringSidW(sid, &mut p) }, 0);
        let mut n = 0;
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) });
        unsafe { LocalFree(p.cast()) };
        s
    }

    /// Temporary AppContainer profile, deleted on drop.
    struct Profile {
        name: Vec<u16>,
        sid: *mut c_void,
    }
    impl Drop for Profile {
        fn drop(&mut self) {
            let hr = unsafe { DeleteAppContainerProfile(self.name.as_ptr()) };
            eprintln!("DeleteAppContainerProfile hr=0x{:08X}", hr as u32);
        }
    }

    fn logon_sid(base: HANDLE) -> *mut c_void {
        let mut len = 0;
        unsafe { GetTokenInformation(base, TokenGroups, null_mut(), 0, &mut len) };
        let buf = Box::leak(vec![0u64; (len as usize).div_ceil(8)].into_boxed_slice());
        assert_ne!(
            unsafe {
                GetTokenInformation(base, TokenGroups, buf.as_mut_ptr().cast(), len, &mut len)
            },
            0
        );
        let groups = buf.as_ptr().cast::<TOKEN_GROUPS>();
        let count = unsafe { (*groups).GroupCount } as usize;
        let first = unsafe { (*groups).Groups.as_ptr() };
        (0..count)
            .map(|i| unsafe { &*first.add(i) })
            .find(|g| g.Attributes & 0xC000_0000 == 0xC000_0000)
            .expect("logon SID")
            .Sid
    }

    fn restricted_token(base: HANDLE, writer: *mut c_void, package: &str) -> HANDLE {
        // DISABLE_MAX_PRIVILEGE | LUA_TOKEN | WRITE_RESTRICTED
        let sids = [writer, sid_from("S-1-1-0"), logon_sid(base)].map(|s| SID_AND_ATTRIBUTES {
            Sid: s,
            Attributes: 0,
        });
        let mut token = null_mut();
        let ok = unsafe {
            CreateRestrictedToken(
                base,
                0x1 | 0x4 | 0x8,
                0,
                null(),
                0,
                null(),
                3,
                sids.as_ptr(),
                &mut token,
            )
        };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
        // Anonymous pipes (git's remote helpers) are created with the token's default
        // DACL; a restricted token needs a grant for a restricting SID there as well.
        let sddl = wide(format!(
            "D:(A;;GA;;;WD)(A;;GA;;;SY)(A;;GA;;;{})(A;;GA;;;{package})",
            sid_text(writer)
        ));
        let mut sd = null_mut();
        assert_ne!(
            unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    1,
                    &mut sd,
                    null_mut(),
                )
            },
            0
        );
        let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
        assert_ne!(
            unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) },
            0
        );
        let info = TOKEN_DEFAULT_DACL { DefaultDacl: dacl };
        assert_ne!(
            unsafe {
                SetTokenInformation(
                    token,
                    TokenDefaultDacl,
                    (&info as *const TOKEN_DEFAULT_DACL).cast(),
                    size_of::<TOKEN_DEFAULT_DACL>() as u32,
                )
            },
            0,
            "{}",
            std::io::Error::last_os_error()
        );
        token
    }

    fn quote(arg: &str) -> String {
        if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
            return arg.to_string();
        }
        format!("\"{}\"", arg.replace('"', "\\\""))
    }

    struct Outcome {
        exit: Option<u32>,
        start_error: Option<String>,
        stdout: String,
        stderr: String,
        timed_out: bool,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Arm {
        User,
        Restricted,
        RestrictedAppContainer,
    }

    fn open_file(path: &Path, write: bool) -> HANDLE {
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 1,
        };
        let h = unsafe {
            CreateFileW(
                wide(path).as_ptr(),
                if write { GENERIC_WRITE } else { GENERIC_READ },
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                &sa,
                if write { CREATE_ALWAYS } else { OPEN_EXISTING },
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        assert_ne!(
            h,
            INVALID_HANDLE_VALUE,
            "{}",
            std::io::Error::last_os_error()
        );
        h
    }

    fn run(
        arm: Arm,
        base: HANDLE,
        restricted: HANDLE,
        package: *mut c_void,
        argv: &[String],
        env: &[(String, String)],
        scratch: &Path,
        tag: &str,
    ) -> Outcome {
        let out_path = scratch.join(format!("{tag}.out"));
        let err_path = scratch.join(format!("{tag}.err"));
        let (hin, hout, herr) = (
            open_file(Path::new("NUL"), false),
            open_file(&out_path, true),
            open_file(&err_path, true),
        );
        let mut block: Vec<u16> = Vec::new();
        let mut pairs = env.to_vec();
        pairs.sort_by_key(|(k, _)| k.to_uppercase());
        for (k, v) in &pairs {
            block.extend(format!("{k}={v}").encode_utf16());
            block.push(0);
        }
        block.push(0);
        let mut cmd = wide(argv.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" "));
        let exe = wide(&argv[0]);
        let cwd = wide(scratch);
        let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = hin;
        startup.StartupInfo.hStdOutput = hout;
        startup.StartupInfo.hStdError = herr;
        let caps = SECURITY_CAPABILITIES {
            AppContainerSid: package,
            Capabilities: &SID_AND_ATTRIBUTES {
                Sid: sid_from("S-1-15-3-1"), // internetClient
                Attributes: 4,               // SE_GROUP_ENABLED
            } as *const _ as *mut _,
            CapabilityCount: 1,
            Reserved: 0,
        };
        let mut list_buf = vec![0u64; 16];
        let mut flags = CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS | CREATE_SUSPENDED;
        if arm == Arm::RestrictedAppContainer {
            let mut size = 0;
            unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
            list_buf = vec![0u64; size.div_ceil(8)];
            let list = list_buf.as_mut_ptr().cast();
            assert_ne!(
                unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) },
                0
            );
            assert_ne!(
                unsafe {
                    UpdateProcThreadAttribute(
                        list,
                        0,
                        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                        (&caps as *const SECURITY_CAPABILITIES).cast(),
                        size_of::<SECURITY_CAPABILITIES>(),
                        null_mut(),
                        null_mut(),
                    )
                },
                0,
                "{}",
                std::io::Error::last_os_error()
            );
            startup.lpAttributeList = list;
            flags |= EXTENDED_STARTUPINFO_PRESENT;
        }
        let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
        let ok = unsafe {
            if arm == Arm::User {
                CreateProcessW(
                    exe.as_ptr(),
                    cmd.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    flags,
                    block.as_ptr().cast(),
                    cwd.as_ptr(),
                    &startup.StartupInfo,
                    &mut info,
                )
            } else {
                CreateProcessAsUserW(
                    restricted,
                    exe.as_ptr(),
                    cmd.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    flags,
                    block.as_ptr().cast(),
                    cwd.as_ptr(),
                    &startup.StartupInfo,
                    &mut info,
                )
            }
        };
        let _ = base;
        let mut outcome = Outcome {
            exit: None,
            start_error: None,
            stdout: String::new(),
            stderr: String::new(),
            timed_out: false,
        };
        if ok == 0 {
            let e = std::io::Error::last_os_error();
            outcome.start_error = Some(format!(
                "CreateProcess failed: {} (os error {})",
                e,
                e.raw_os_error().unwrap_or(0)
            ));
        } else {
            let job = unsafe { CreateJobObjectW(null(), null()) };
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                AssignProcessToJobObject(job, info.hProcess);
                ResumeThread(info.hThread);
            }
            let w = unsafe { WaitForSingleObject(info.hProcess, 120_000) };
            if w != WAIT_OBJECT_0 {
                outcome.timed_out = true;
                unsafe { TerminateProcess(info.hProcess, 1) };
            }
            let mut code = 0;
            unsafe { GetExitCodeProcess(info.hProcess, &mut code) };
            outcome.exit = Some(code);
            unsafe {
                CloseHandle(job);
                CloseHandle(info.hProcess);
                CloseHandle(info.hThread);
            }
        }
        unsafe {
            CloseHandle(hin);
            CloseHandle(hout);
            CloseHandle(herr);
        }
        outcome.stdout =
            String::from_utf8_lossy(&fs::read(&out_path).unwrap_or_default()).into_owned();
        outcome.stderr =
            String::from_utf8_lossy(&fs::read(&err_path).unwrap_or_default()).into_owned();
        outcome
    }

    fn copy_tree(from: &Path, to: &Path, skip: &[&str]) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap().flatten() {
            let name = entry.file_name();
            if skip.iter().any(|s| name.eq_ignore_ascii_case(s)) {
                continue;
            }
            let target = to.join(&name);
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target, skip);
            } else {
                let _ = fs::copy(entry.path(), target);
            }
        }
    }

    fn scrub(text: &str, stage: &Path) -> String {
        let mut t = text.replace(stage.to_string_lossy().as_ref(), "<stage>");
        if let Ok(p) = std::env::var("USERPROFILE") {
            t = t.replace(&p, "%USERPROFILE%");
        }
        if let Ok(u) = std::env::var("USERNAME") {
            t = t.replace(&u, "<user>");
        }
        t.chars().take(1500).collect()
    }

    pub fn main() {
        let sysroot = String::from_utf8(
            Command::new("rustc")
                .args(["--print", "sysroot"])
                .output()
                .unwrap()
                .stdout,
        )
        .unwrap();
        let sysroot = PathBuf::from(sysroot.trim());
        let git_root = PathBuf::from(r"C:\Program Files\Git");
        let git_exe = git_root.join(r"ucrt64\bin\git.exe");
        let git_ca = git_root.join(r"ucrt64\etc\ssl\certs\ca-bundle.crt");
        let python_root = PathBuf::from(std::env::var("SPIKE_PYTHON_ROOT").unwrap_or_else(|_| {
            let out = Command::new("where").arg("python").output().unwrap();
            let first = String::from_utf8_lossy(&out.stdout)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            Path::new(&first)
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default()
        }));

        // Stage a private copy of the tools (user-profile paths are unreadable for the
        // restricted and AppContainer arms) under a fresh temp dir with explicit grants.
        let stage = std::env::temp_dir().join(format!("spike_tls_{}", std::process::id()));
        fs::create_dir_all(&stage).unwrap();
        let profile_name = format!("spike-tls-n0a-{}", std::process::id());
        let name_w = wide(&profile_name);
        let mut sid = null_mut();
        let hr = unsafe {
            CreateAppContainerProfile(
                name_w.as_ptr(),
                name_w.as_ptr(),
                name_w.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        assert_eq!(hr, 0, "CreateAppContainerProfile hr=0x{:08X}", hr as u32);
        let profile = Profile { name: name_w, sid };
        let package_sid = sid_text(profile.sid);
        eprintln!("temporary AppContainer profile created: {profile_name}");

        let writer_text = "S-1-5-21-3141592653-2718281828-1618033988-4242";
        let grant = |sid: &str| {
            let st = Command::new("icacls")
                .arg(&stage)
                .args(["/grant", &format!("*{sid}:(OI)(CI)M"), "/Q"])
                .output()
                .unwrap();
            assert!(
                st.status.success(),
                "icacls {}",
                String::from_utf8_lossy(&st.stdout)
            );
        };
        grant("S-1-1-0");
        grant(&package_sid);

        let tools = stage.join("tools");
        let cargo = tools.join("cargo.exe");
        fs::create_dir_all(&tools).unwrap();
        // cargo runs `rustc -vV` even for `fetch`, so stage the real rustc as well.
        for entry in fs::read_dir(sysroot.join("bin")).unwrap().flatten() {
            let n = entry.file_name().to_string_lossy().to_lowercase();
            if n == "cargo.exe"
                || n == "rustc.exe"
                || (n.starts_with("rustc_driver") && n.ends_with(".dll"))
                || (n.starts_with("std-") && n.ends_with(".dll"))
            {
                fs::copy(entry.path(), tools.join(entry.file_name())).unwrap();
            }
        }
        // Option a (decision 3): a cargo built with a non-Schannel libcurl backend.
        let custom = std::env::var("SPIKE_CUSTOM_CARGO").ok();
        if let Some(c) = &custom {
            fs::copy(c, tools.join("cargo-custom.exe")).unwrap();
        }
        let py = stage.join("py");
        fs::create_dir_all(&py).unwrap();
        for f in [
            "python.exe",
            "python3.dll",
            "python310.dll",
            "vcruntime140.dll",
            "vcruntime140_1.dll",
        ] {
            let _ = fs::copy(python_root.join(f), py.join(f));
        }
        copy_tree(&python_root.join("DLLs"), &py.join("DLLs"), &[]);
        copy_tree(
            &python_root.join("Lib"),
            &py.join("Lib"),
            &[
                "site-packages",
                "test",
                "idlelib",
                "tkinter",
                "turtledemo",
                "lib2to3",
            ],
        );
        let proj = stage.join("proj");
        fs::create_dir_all(proj.join("src")).unwrap();
        fs::write(proj.join("src/lib.rs"), "").unwrap();
        fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"spike\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[dependencies]\ncfg-if = \"1\"\n",
    )
    .unwrap();
        fs::create_dir_all(stage.join("home")).unwrap();

        let mut base = null_mut();
        assert_ne!(
            unsafe {
                OpenProcessToken(
                    GetCurrentProcess(),
                    TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT,
                    &mut base,
                )
            },
            0
        );
        let restricted = restricted_token(base, sid_from(writer_text), &package_sid);

        let s = |p: &Path| p.to_string_lossy().into_owned();
        let curl = r"C:\Windows\System32\curl.exe".to_string();
        // (client label, argv, extra env, use per-run CARGO_HOME)
        let mut clients: Vec<(&str, Vec<String>, Vec<(&str, String)>)> = vec![];
        let cargo_argv = vec![
            s(&cargo),
            "fetch".into(),
            "--manifest-path".into(),
            s(&proj.join("Cargo.toml")),
        ];
        clients.push((
            "cargo fetch (schannel, default)",
            cargo_argv.clone(),
            vec![],
        ));
        clients.push((
            "cargo fetch (CARGO_HTTP_CHECK_REVOKE=false)",
            cargo_argv,
            vec![("CARGO_HTTP_CHECK_REVOKE", "false".into())],
        ));
        if custom.is_some() {
            let argv = vec![
                s(&tools.join("cargo-custom.exe")),
                "fetch".into(),
                "--manifest-path".into(),
                s(&proj.join("Cargo.toml")),
            ];
            clients.push((
                "custom cargo fetch (non-Schannel libcurl)",
                argv.clone(),
                vec![],
            ));
            let ca = s(&git_ca);
            clients.push((
                "custom cargo fetch (+CARGO_HTTP_CAINFO)",
                argv,
                vec![("CARGO_HTTP_CAINFO", ca)],
            ));
        }
        let curl_url = "https://index.crates.io/config.json";
        let a = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        clients.push((
            "curl.exe System32 (schannel)",
            [
                vec![curl.clone()],
                a(&[
                    "-sS",
                    "--max-time",
                    "30",
                    "-o",
                    "NUL",
                    "-w",
                    "%{http_code}",
                    curl_url,
                ]),
            ]
            .concat(),
            vec![],
        ));
        clients.push((
            "curl.exe System32 --ssl-no-revoke",
            [
                vec![curl.clone()],
                a(&[
                    "-sS",
                    "--max-time",
                    "30",
                    "--ssl-no-revoke",
                    "-o",
                    "NUL",
                    "-w",
                    "%{http_code}",
                    curl_url,
                ]),
            ]
            .concat(),
            vec![],
        ));
        clients.push((
            "curl.exe System32 static.crates.io",
            [
                vec![curl.clone()],
                a(&[
                    "-sS",
                    "--max-time",
                    "30",
                    "-o",
                    "NUL",
                    "-w",
                    "%{http_code}",
                    "https://static.crates.io/crates/cfg-if/cfg-if-1.0.0.crate",
                ]),
            ]
            .concat(),
            vec![],
        ));
        let git_url = "https://github.com/rust-lang/cfg-if";
        clients.push((
            "git ls-remote (sslBackend=schannel)",
            [
                vec![s(&git_exe)],
                a(&[
                    "-c",
                    "http.sslBackend=schannel",
                    "ls-remote",
                    "--heads",
                    git_url,
                ]),
            ]
            .concat(),
            vec![],
        ));
        clients.push((
            "git ls-remote (sslBackend=openssl + GIT_SSL_CAINFO)",
            [
                vec![s(&git_exe)],
                a(&[
                    "-c",
                    "http.sslBackend=openssl",
                    "ls-remote",
                    "--heads",
                    git_url,
                ]),
            ]
            .concat(),
            vec![("GIT_SSL_CAINFO", s(&git_ca))],
        ));
        clients.push(("python urllib (pypi.org)", vec![s(&py.join("python.exe")), "-I".into(), "-c".into(), "import urllib.request;print(urllib.request.urlopen('https://pypi.org/simple/pip/').status)".into()], vec![]));

        let mut results = vec![];
        let arms = [
            (Arm::User, "user token"),
            (Arm::Restricted, "restricted token"),
            (
                Arm::RestrictedAppContainer,
                "restricted token + AppContainer(internetClient)",
            ),
        ];
        let mut n = 0;
        for (label, argv, extra) in &clients {
            if std::env::var("SPIKE_ONLY").is_ok_and(|f| !label.contains(&f)) {
                continue;
            }
            for (arm, arm_name) in arms {
                n += 1;
                let run_dir = stage.join(format!("run{n}"));
                fs::create_dir_all(run_dir.join("home")).unwrap();
                let mut env: Vec<(String, String)> = std::env::vars()
                    .filter(|(k, _)| {
                        !k.to_uppercase().starts_with("CARGO")
                            && !k.to_uppercase().starts_with("RUST")
                            && !k.eq_ignore_ascii_case("TMPDIR")
                    })
                    .collect();
                let mut set = |k: &str, v: String| {
                    env.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
                    env.push((k.into(), v));
                };
                set("TEMP", s(&run_dir));
                set("TMP", s(&run_dir));
                set("HOME", s(&run_dir.join("home")));
                set("USERPROFILE", s(&run_dir.join("home")));
                set("APPDATA", s(&run_dir.join("home")));
                set("LOCALAPPDATA", s(&run_dir.join("home")));
                set("CARGO_HOME", s(&run_dir.join("cargo_home")));
                set("CARGO_TERM_COLOR", "never".into());
                set("CARGO_NET_RETRY", "0".into());
                set("GIT_TERMINAL_PROMPT", "0".into());
                // Git walks parent directories looking for a repository; the AppContainer
                // cannot stat the ancestors of the staging dir (Temp), so stop at the stage.
                set("GIT_CEILING_DIRECTORIES", s(&stage));
                set(
                    "PATH",
                    format!(r"{};C:\Windows\System32;C:\Windows", s(&tools)),
                );
                if let Ok(v) = std::env::var("SPIKE_EXTRA_ENV")
                    && let Some((k, v)) = v.split_once('=')
                {
                    set(k, v.to_string());
                }
                for (k, v) in extra {
                    set(k, v.clone());
                }
                let o = run(
                    arm,
                    base,
                    restricted,
                    profile.sid,
                    argv,
                    &env,
                    &run_dir,
                    "r",
                );
                let stdout = scrub(o.stdout.trim(), &stage);
                let stderr = scrub(o.stderr.trim(), &stage);
                let ok = o.exit == Some(0) && !o.timed_out && o.start_error.is_none();
                eprintln!(
                    "[{}] {} -> {}",
                    arm_name,
                    label,
                    if ok {
                        "ok".to_string()
                    } else {
                        format!(
                            "FAILED exit={:?} {}",
                            o.exit.map(|e| format!("0x{e:08X}")),
                            o.start_error.clone().unwrap_or_default()
                        )
                    }
                );
                if std::env::var("SPIKE_ONLY").is_ok() {
                    eprintln!(
                        "{stdout}
{stderr}"
                    );
                }
                results.push(json!({
                    "client": label, "arm": arm_name, "ok": ok,
                    "exit_code_hex": o.exit.map(|e| format!("0x{e:08X}")),
                    "timed_out": o.timed_out, "start_error": o.start_error,
                    "stdout": stdout, "stderr": stderr,
                }));
            }
        }
        let doc: Value = json!({
            "spike": "N0a", "date": "2026-11-22",
            "token": "CreateRestrictedToken DISABLE_MAX_PRIVILEGE|LUA_TOKEN|WRITE_RESTRICTED; restricting SIDs = synthetic writer, Everyone, logon SID",
            "appcontainer": "temporary profile with capability internetClient (S-1-15-3-1), direct internet, no proxy",
            "results": results,
        });
        let out = Path::new(env!("CARGO_MANIFEST_DIR")).join(
            if std::env::var("SPIKE_ONLY").is_ok_and(|v| v == "custom") {
                "docs/evidence/network-spike-2026-11-22-cargo-option-a.json"
            } else if std::env::var("SPIKE_ONLY").is_ok() {
                "target/network-spike-partial.json"
            } else {
                "docs/evidence/network-spike-2026-11-22.json"
            },
        );
        fs::create_dir_all(out.parent().unwrap()).unwrap();
        fs::write(&out, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
        unsafe { CloseHandle(restricted) };
        drop(profile);
        let _ = fs::remove_dir_all(&stage);
        eprintln!("staging removed: {}", !stage.exists());
    }
}

#[cfg(windows)]
fn main() {
    spike::main();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("spike_tls_restricted_token only runs on Windows");
}
