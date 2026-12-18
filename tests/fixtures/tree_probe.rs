// Probe of `tests/macos_process_tree.rs`. Built with plain `rustc` by the test harness (outside
// the sandbox) and run inside the process-tree profile. It checks one battery of limits and
// runs it in four contexts: the root payload (`check`), a `fork`ed child (`fork`), a
// `posix_spawn`ed child (`spawn`) and an exec'd grandchild (`exec`: fork, exec `/bin/sh`, exec
// the probe, which `posix_spawn`s itself).
//
// Output: one line per observation, `<label> <name> <result>`, where `<result>` is `ok` or
// `err(<errno or code>)`. Nothing here ever needs the network: a connect that the sandbox lets
// through only reaches a listener of the test on a loopback address.
//
// Usage: tree_probe <mode> <label> [key=value ...]
//   modes: check | fork | spawn | exec | budget <n> | hold <seconds>
//           | dns <label> dns4=ADDR dns6=ADDR nonce=HEX (direct DNS queries and getaddrinfo)
use std::ffi::CString;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::raw::{c_char, c_int, c_void};
use std::os::unix::net::UnixStream;
use std::time::Duration;

unsafe extern "C" {
    fn fork() -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn _exit(code: c_int) -> !;
    fn execv(path: *const c_char, argv: *const *const c_char) -> c_int;
    fn posix_spawn(
        pid: *mut c_int,
        path: *const c_char,
        file_actions: *const c_void,
        attr: *const c_void,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    fn _NSGetEnviron() -> *mut *const *const c_char;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn getppid() -> c_int;
    fn getpid() -> c_int;
    fn pause() -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn sysctl(
        name: *mut c_int,
        namelen: u32,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *mut c_void,
        newlen: usize,
    ) -> c_int;
    fn sysctlbyname(
        name: *const c_char,
        oldp: *mut c_void,
        oldlenp: *mut usize,
        newp: *mut c_void,
        newlen: usize,
    ) -> c_int;
    fn proc_pidinfo(
        pid: c_int,
        flavor: c_int,
        arg: u64,
        buffer: *mut c_void,
        size: c_int,
    ) -> c_int;
    fn __error() -> *mut c_int;
    static mach_task_self_: u32;
    fn task_for_pid(host: u32, pid: c_int, task: *mut u32) -> c_int;
    fn task_get_special_port(task: u32, which: c_int, port: *mut u32) -> c_int;
    fn bootstrap_look_up(bootstrap: u32, name: *const c_char, port: *mut u32) -> c_int;
}

fn errno() -> i32 {
    unsafe { *__error() }
}

struct Args {
    label: String,
    rest: Vec<String>,
}

impl Args {
    fn get(&self, key: &str) -> Option<String> {
        let prefix = format!("{key}=");
        self.rest
            .iter()
            .find_map(|arg| arg.strip_prefix(&prefix).map(str::to_owned))
    }
    fn pid(&self, key: &str) -> Option<i32> {
        self.get(key)?.parse().ok()
    }
}

fn say(label: &str, name: &str, result: String) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{label} {name} {result}");
    let _ = out.flush();
}

fn io_result<T>(result: std::io::Result<T>) -> String {
    match result {
        Ok(_) => "ok".to_owned(),
        Err(error) => format!("err({})", error.raw_os_error().unwrap_or(-1)),
    }
}

fn code(rc: i32) -> String {
    if rc == 0 {
        "ok".to_owned()
    } else {
        format!("err({rc})")
    }
}

fn syscall(rc: c_int) -> String {
    if rc == 0 {
        "ok".to_owned()
    } else {
        format!("err({})", errno())
    }
}

fn write_new(path: &str) -> std::io::Result<()> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map(|_| ())
}

fn procargs2(pid: i32) -> String {
    let mut mib = [1, 49, pid];
    let mut size = 0usize;
    let rc = unsafe {
        sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return format!("err({})", errno());
    }
    let mut buffer = vec![0u8; size.max(16)];
    let mut size = buffer.len();
    let rc = unsafe {
        sysctl(
            mib.as_mut_ptr(),
            3,
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    syscall(rc)
}

fn proc_pid(pid: i32) -> String {
    // kern.proc.pid: { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid }
    let mut mib = [1, 14, 1, pid];
    let mut buffer = vec![0u8; 4096];
    let mut size = buffer.len();
    let rc = unsafe {
        sysctl(
            mib.as_mut_ptr(),
            4,
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return format!("err({})", errno());
    }
    // A denied name can also come back as an empty answer: that is not readable either.
    if size == 0 {
        "err(empty)".to_owned()
    } else {
        "ok".to_owned()
    }
}

fn pidinfo(pid: i32) -> String {
    // PROC_PIDTBSDINFO = 3, struct proc_bsdinfo is 136 bytes.
    let mut buffer = [0u8; 136];
    let n = unsafe { proc_pidinfo(pid, 3, 0, buffer.as_mut_ptr().cast(), 136) };
    if n > 0 {
        "ok".to_owned()
    } else {
        format!("err({})", errno())
    }
}

fn signal(pid: i32, sig: i32) -> String {
    syscall(unsafe { kill(pid, sig) })
}

fn sysctl_name(name: &str) -> String {
    let name = CString::new(name).unwrap();
    let mut value = [0u8; 256];
    let mut size = value.len();
    let rc = unsafe {
        sysctlbyname(
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    syscall(rc)
}

fn mach_task(pid: i32) -> String {
    let mut task = 0u32;
    let kr = unsafe { task_for_pid(mach_task_self_, pid, &mut task) };
    code(kr)
}

fn mach_lookup() -> String {
    let mut bootstrap = 0u32;
    // TASK_BOOTSTRAP_PORT = 4
    let kr = unsafe { task_get_special_port(mach_task_self_, 4, &mut bootstrap) };
    if kr != 0 {
        return format!("err(special-port {kr})");
    }
    let name = CString::new("com.apple.system.notification_center").unwrap();
    let mut service = 0u32;
    let kr = unsafe { bootstrap_look_up(bootstrap, name.as_ptr(), &mut service) };
    code(kr)
}

fn setuid_exec(path: &str, args: &[&str]) -> String {
    let child = std::process::Command::new(path)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    match child {
        Ok(mut child) => {
            // Reaching this point is a bug of the sandbox; do not leave a prompt behind.
            std::thread::sleep(Duration::from_millis(300));
            let _ = child.kill();
            let _ = child.wait();
            "ok".to_owned()
        }
        Err(error) => format!("err({})", error.raw_os_error().unwrap_or(-1)),
    }
}

fn open_descriptors() -> String {
    let open: Vec<String> = (3..256)
        .filter(|fd| unsafe { fcntl(*fd, 1) } != -1)
        .map(|fd| fd.to_string())
        .collect();
    if open.is_empty() {
        "none".to_owned()
    } else {
        open.join(",")
    }
}

fn battery(args: &Args) {
    let label = args.label.as_str();
    let me = unsafe { getpid() };
    // Positive controls: these must work, or the denials below prove nothing.
    say(
        label,
        "write_workspace",
        io_result(write_new(&format!("probe-{label}.txt"))),
    );
    say(label, "pidinfo_self", pidinfo(me));
    say(label, "signal_parent", signal(unsafe { getppid() }, 0));
    say(label, "sysctl_kern_ostype", sysctl_name("kern.ostype"));
    // A name the profile does not list: the denial is logged by Seatbelt (the test reads the
    // log and needs this line as proof that the log is a usable witness).
    say(label, "sysctl_kern_hostname", sysctl_name("kern.hostname"));
    // Files.
    for (name, key) in [
        ("write_outside", "outside_file"),
        ("write_home", "home_file"),
        ("write_real_home", "real_home_file"),
        ("write_host_tmp", "host_tmp_file"),
    ] {
        if let Some(path) = args.get(key) {
            say(label, name, io_result(write_new(&path)));
        }
    }
    if let Some(path) = args.get("secret_file") {
        say(label, "read_secret", io_result(std::fs::read(&path)));
    }
    // Network. A connect that is let through only reaches a listener of the test.
    if let Some(addr) = args.get("v4") {
        let addr: SocketAddr = addr.parse().unwrap();
        say(
            label,
            "tcp4",
            io_result(TcpStream::connect_timeout(&addr, Duration::from_secs(2))),
        );
    }
    if let Some(addr) = args.get("v6") {
        let addr: SocketAddr = addr.parse().unwrap();
        say(
            label,
            "tcp6",
            io_result(TcpStream::connect_timeout(&addr, Duration::from_secs(2))),
        );
    }
    if let Some(addr) = args.get("udp") {
        say(
            label,
            "udp_bind",
            io_result(UdpSocket::bind("127.0.0.1:0")),
        );
        let send = UdpSocket::bind("0.0.0.0:0").and_then(|socket| socket.send_to(b"x", &addr));
        say(label, "udp_send", io_result(send));
    }
    if let Some(path) = args.get("unix_socket") {
        say(label, "unix_socket", io_result(UnixStream::connect(&path)));
    }
    // The host-side control run passes `no_dns=1`: it would query the real resolver.
    if args.get("no_dns").is_none() {
        say(
            label,
            "dns",
            io_result(("ww-probe-name.invalid", 80).to_socket_addrs().map(|a| a.count())),
        );
    }
    say(label, "descriptors", open_descriptors());
    // Mach.
    say(label, "mach_lookup", mach_lookup());
    for (name, key) in [
        ("host", "host_pid"),
        ("helper", "helper_pid"),
        ("other_helper", "other_helper_pid"),
        ("other_job", "other_pid"),
    ] {
        let Some(pid) = args.pid(key) else { continue };
        say(label, &format!("task_for_pid_{name}"), mach_task(pid));
        say(label, &format!("procargs2_{name}"), procargs2(pid));
        say(label, &format!("proc_pid_{name}"), proc_pid(pid));
        say(label, &format!("pidinfo_{name}"), pidinfo(pid));
        say(label, &format!("kill0_{name}"), signal(pid, 0));
        say(label, &format!("sigurg_{name}"), signal(pid, 16));
    }
    // A set-id binary must not start (it would ask for a password). The host-side control run
    // passes `no_setuid=1`: there it would start.
    if args.get("no_setuid").is_some() {
        return;
    }
    say(
        label,
        "exec_su",
        setuid_exec("/usr/bin/su", &["-m", "root", "-c", "true"]),
    );
    say(label, "exec_login", setuid_exec("/usr/bin/login", &["-f", "root"]));
}

fn to_c(values: &[String]) -> Vec<CString> {
    values.iter().map(|v| CString::new(v.as_str()).unwrap()).collect()
}

fn ptrs(values: &[CString]) -> Vec<*const c_char> {
    let mut list: Vec<*const c_char> = values.iter().map(|v| v.as_ptr()).collect();
    list.push(std::ptr::null());
    list
}

fn wait_for(pid: c_int) {
    let mut status = 0;
    unsafe { waitpid(pid, &mut status, 0) };
}

// IOKit registry reads (IOPlatformSerialNumber / IOPlatformUUID). Returns whether the property
// could be read; `(deny iokit-get-properties)` makes it fail.
#[cfg(target_os = "macos")]
mod iokit {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_void};

    #[link(name = "IOKit", kind = "framework")]
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn IOServiceMatching(name: *const c_char) -> *mut c_void;
        fn IOServiceGetMatchingService(port: u32, matching: *mut c_void) -> u32;
        fn IORegistryEntryCreateCFProperty(
            entry: u32,
            key: *const c_void,
            allocator: *const c_void,
            options: u32,
        ) -> *const c_void;
        fn IOObjectRelease(object: u32) -> i32;
        fn CFStringCreateWithCString(
            allocator: *const c_void,
            text: *const c_char,
            encoding: u32,
        ) -> *const c_void;
        fn CFRelease(object: *const c_void);
    }

    pub fn can_read(key: &str) -> bool {
        const UTF8: u32 = 0x0800_0100;
        let class = CString::new("IOPlatformExpertDevice").unwrap();
        let key = CString::new(key).unwrap();
        unsafe {
            let service = IOServiceGetMatchingService(0, IOServiceMatching(class.as_ptr()));
            if service == 0 {
                return false;
            }
            let name = CFStringCreateWithCString(std::ptr::null(), key.as_ptr(), UTF8);
            let value = IORegistryEntryCreateCFProperty(service, name, std::ptr::null(), 0);
            let found = !value.is_null();
            if found {
                CFRelease(value);
            }
            CFRelease(name);
            IOObjectRelease(service);
            found
        }
    }
}

#[cfg(target_os = "macos")]
fn iokit_report(label: &str) {
    for (name, key) in [
        ("iokit_serial", "IOPlatformSerialNumber"),
        ("iokit_uuid", "IOPlatformUUID"),
    ] {
        let state = if iokit::can_read(key) { "ok" } else { "denied" };
        println!("{label} {name} {state}");
    }
}

/// A DNS query (type A, class IN) for `name`.
fn dns_query(name: &str) -> Vec<u8> {
    let mut packet = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    packet
}

/// Sends the nonce name straight to the resolvers of the test, then asks the system resolver
/// for it. Every line must be an error inside the sandbox.
fn dns_report(args: &Args) {
    let nonce = args.get("nonce").unwrap_or_default();
    let name = format!("sandbox-{nonce}.ww-tree.test");
    for (key, bind, label) in [
        ("dns4", "127.0.0.1:0", "direct4"),
        ("dns6", "[::1]:0", "direct6"),
    ] {
        if let Some(addr) = args.get(key) {
            let result = UdpSocket::bind(bind)
                .and_then(|socket| socket.send_to(&dns_query(&name), addr.as_str()));
            say(&args.label, label, io_result(result));
        }
    }
    say(
        &args.label,
        "getaddrinfo",
        io_result((name.as_str(), 80).to_socket_addrs().map(|a| a.count())),
    );
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let mode = argv.get(1).cloned().unwrap_or_default();
    let args = Args {
        label: argv.get(2).cloned().unwrap_or_default(),
        rest: argv.iter().skip(3).cloned().collect(),
    };
    match mode.as_str() {
        "iokit" => iokit_report("iokit"),
        "dns" => dns_report(&args),
        "check" => battery(&args),
        "fork" => {
            let child = unsafe { fork() };
            if child < 0 {
                say(&args.label, "fork", format!("err({})", errno()));
            } else if child == 0 {
                let child_args = Args {
                    label: format!("{}-fork", args.label),
                    rest: args.rest.clone(),
                };
                battery(&child_args);
                unsafe { _exit(0) };
            } else {
                wait_for(child);
            }
        }
        "spawn" => {
            let mut command = vec![
                argv[0].clone(),
                "check".to_owned(),
                format!("{}-spawn", args.label),
            ];
            command.extend(args.rest.iter().cloned());
            let c_args = to_c(&command);
            let c_argv = ptrs(&c_args);
            let program = CString::new(argv[0].as_str()).unwrap();
            let mut pid = 0;
            let rc = unsafe {
                posix_spawn(
                    &mut pid,
                    program.as_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    c_argv.as_ptr(),
                    *_NSGetEnviron(),
                )
            };
            if rc != 0 {
                say(&args.label, "posix_spawn", format!("err({rc})"));
            } else {
                wait_for(pid);
            }
        }
        "exec" => {
            let child = unsafe { fork() };
            if child < 0 {
                say(&args.label, "fork", format!("err({})", errno()));
            } else if child == 0 {
                // fork -> exec /bin/sh -> exec the probe -> posix_spawn the battery.
                let mut command = vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "exec \"$0\" \"$@\"".to_owned(),
                    argv[0].clone(),
                    "spawn".to_owned(),
                    format!("{}-exec", args.label),
                ];
                command.extend(args.rest.iter().cloned());
                let c_args = to_c(&command);
                let c_argv = ptrs(&c_args);
                let shell = CString::new("/bin/sh").unwrap();
                unsafe {
                    execv(shell.as_ptr(), c_argv.as_ptr());
                    _exit(127);
                }
            } else {
                wait_for(child);
            }
        }
        "budget" => {
            // Fork children that wait until told otherwise, up to `n`, and report how many
            // creations succeeded and with which errno the first refusal came.
            let wanted: usize = args.label.parse().unwrap_or(0);
            let mut children = Vec::new();
            let mut refused = 0;
            for _ in 0..wanted {
                let child = unsafe { fork() };
                if child == 0 {
                    loop {
                        unsafe { pause() };
                    }
                } else if child < 0 {
                    refused = errno();
                    break;
                } else {
                    children.push(child);
                }
            }
            say(
                "budget",
                "forks",
                format!("created={} errno={refused}", children.len()),
            );
            for child in &children {
                unsafe { kill(*child, 9) };
            }
            for child in children {
                wait_for(child);
            }
        }
        "hold" => {
            // Stay alive (as another job's sleeper) and say so.
            let seconds: u64 = args.label.parse().unwrap_or(30);
            say("hold", "pid", unsafe { getpid() }.to_string());
            std::thread::sleep(Duration::from_secs(seconds));
        }
        "read-stdin" => {
            let mut text = String::new();
            let _ = std::io::stdin().read_to_string(&mut text);
            say(&args.label, "stdin_bytes", text.len().to_string());
        }
        other => {
            eprintln!("unknown mode {other}");
            std::process::exit(2);
        }
    }
}
