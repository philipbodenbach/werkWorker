//! Host side of the macOS tree helper: `posix_spawn` with a fixed descriptor contract.
//!
//! The helper (`ww-macos-tree-supervisor`) receives exactly these descriptors and nothing else:
//! 0 job description, 3 control (read), 4 report (write), 5 workspace root directory, 6 cwd
//! directory, 7 gate (read), 8/9/10 payload stdin/stdout/stderr, 11 `owner.lock`. Descriptors 1
//! and 2 are `/dev/null`. See the design document, sections 3 and 9.
#[cfg(any(test, feature = "test-support"))]
use super::macos_tree_supervisor::JobDescription;
use std::{
    ffi::{CString, OsString},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::ffi::OsStrExt,
    },
    path::Path,
};

pub(super) const FD_JOB: i32 = 0;
pub(super) const FD_CONTROL: i32 = 3;
pub(super) const FD_REPORT: i32 = 4;
pub(super) const FD_ROOT: i32 = 5;
pub(super) const FD_CWD: i32 = 6;
pub(super) const FD_GATE: i32 = 7;
pub(super) const FD_STDIN: i32 = 8;
pub(super) const FD_STDOUT: i32 = 9;
pub(super) const FD_STDERR: i32 = 10;
pub(super) const FD_LOCK: i32 = 11;

/// Source descriptors live above every target so no file action overwrites a later source.
const SOURCE_BASE: libc::c_int = 20;

/// The host's ends of a started helper.
pub(super) struct SpawnedHelper {
    pub(super) pid: libc::pid_t,
    /// Write end of the job description pipe, closed by [`SpawnedHelper::send_job`].
    pub(super) job: Option<File>,
    /// Closing it (or writing any byte) cancels the job.
    pub(super) control: Option<File>,
    /// JSON lines from the helper; EOF without a `done` event means the helper was lost.
    pub(super) report: File,
    /// Writing `go\n` opens the gate; closing it empty keeps the payload from starting.
    pub(super) gate: Option<File>,
    pub(super) stdin: Option<File>,
    pub(super) stdout: File,
    pub(super) stderr: File,
}

impl SpawnedHelper {
    /// Write the job description (never logged: it carries the proxy token) and close the pipe.
    #[cfg(any(test, feature = "test-support"))]
    pub(super) fn send_job(&mut self, job: &JobDescription) -> io::Result<()> {
        use std::io::Write as _;
        let bytes = serde_json::to_vec(job).map_err(io::Error::other)?;
        let mut pipe = self
            .job
            .take()
            .ok_or_else(|| io::Error::other("job description already sent"))?;
        pipe.write_all(&bytes)
    }
}

fn last_error() -> io::Error {
    io::Error::last_os_error()
}

fn check(status: libc::c_int) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status))
    }
}

/// A duplicate of `fd` at or above `SOURCE_BASE`, close-on-exec.
fn high_copy(fd: libc::c_int) -> io::Result<File> {
    let copy = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, SOURCE_BASE) };
    if copy < 0 {
        return Err(last_error());
    }
    Ok(unsafe { File::from_raw_fd(copy) })
}

/// `(read, write)` of a new pipe, both close-on-exec and above `SOURCE_BASE`.
///
/// macOS has no `pipe2(O_CLOEXEC)`: the raw descriptors from `pipe` are inheritable until the
/// `F_DUPFD_CLOEXEC` copies exist and the originals are closed. A `fork` of another thread of
/// the host in that short window (a foreign `Command::spawn`) could hand a raw end to its
/// child. The codebase has no process-wide spawn lock to serialise against and none is
/// invented for foreign spawns; the consequence is bounded (an extra holder of one pipe end
/// that carries no secret) and documented in the design (section 9).
fn pipe() -> io::Result<(File, File)> {
    let mut fds = [-1; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(last_error());
    }
    let originals = unsafe { [File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])] };
    let read = high_copy(originals[0].as_raw_fd())?;
    let write = high_copy(originals[1].as_raw_fd())?;
    Ok((read, write))
}

struct Attributes(libc::posix_spawnattr_t);
impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe { libc::posix_spawnattr_destroy(&mut self.0) };
    }
}

struct Actions(libc::posix_spawn_file_actions_t);
impl Drop for Actions {
    fn drop(&mut self) {
        unsafe { libc::posix_spawn_file_actions_destroy(&mut self.0) };
    }
}

/// Test-only deviations from the contract; production code uses [`spawn_helper`], which
/// passes none of them.
#[derive(Default)]
pub(super) struct Extras<'a> {
    /// Also give the started program the write end of the control pipe at this descriptor, so
    /// a test host process (not the test) owns it and its death closes the pipe. The caller's
    /// copy is not kept.
    pub(super) control_write_at: Option<i32>,
    /// Descriptor 2 is this file instead of `/dev/null`.
    pub(super) stderr: Option<&'a File>,
}

/// Start `program` with the helper descriptor contract. `args` follow `argv[0]` (the program
/// path); the environment is empty. `root`, `cwd` and `lock` are duplicated, not consumed.
pub(super) fn spawn_helper(
    program: &Path,
    args: &[OsString],
    root: &File,
    cwd: &File,
    lock: &File,
) -> io::Result<SpawnedHelper> {
    spawn_helper_with(program, args, root, cwd, lock, &Extras::default())
}

pub(super) fn spawn_helper_with(
    program: &Path,
    args: &[OsString],
    root: &File,
    cwd: &File,
    lock: &File,
    extras: &Extras<'_>,
) -> io::Result<SpawnedHelper> {
    let (job_read, job_write) = pipe()?;
    let (control_read, control_write) = pipe()?;
    let (report_read, report_write) = pipe()?;
    let (gate_read, gate_write) = pipe()?;
    let (stdin_read, stdin_write) = pipe()?;
    let (stdout_read, stdout_write) = pipe()?;
    let (stderr_read, stderr_write) = pipe()?;
    let root = high_copy(root.as_raw_fd())?;
    let cwd = high_copy(cwd.as_raw_fd())?;
    let lock = high_copy(lock.as_raw_fd())?;
    let stderr_file = extras
        .stderr
        .map(|file| high_copy(file.as_raw_fd()))
        .transpose()?;

    let path = CString::new(program.as_os_str().as_bytes())
        .map_err(|_| io::Error::other("NUL in helper path"))?;
    let mut argv = vec![path.clone()];
    for arg in args {
        argv.push(
            CString::new(arg.as_bytes()).map_err(|_| io::Error::other("NUL in helper argument"))?,
        );
    }
    let mut argv_ptrs: Vec<*mut libc::c_char> =
        argv.iter().map(|arg| arg.as_ptr().cast_mut()).collect();
    argv_ptrs.push(std::ptr::null_mut());
    let envp: [*mut libc::c_char; 1] = [std::ptr::null_mut()];

    let mut attr = Attributes(unsafe { std::mem::zeroed() });
    check(unsafe { libc::posix_spawnattr_init(&mut attr.0) })?;
    let mut default_signals: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut empty_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigfillset(&mut default_signals);
        libc::sigemptyset(&mut empty_mask);
    }
    check(unsafe { libc::posix_spawnattr_setsigdefault(&mut attr.0, &default_signals) })?;
    check(unsafe { libc::posix_spawnattr_setsigmask(&mut attr.0, &empty_mask) })?;
    check(unsafe {
        libc::posix_spawnattr_setflags(
            &mut attr.0,
            (libc::POSIX_SPAWN_CLOEXEC_DEFAULT
                | libc::POSIX_SPAWN_SETSIGDEF
                | libc::POSIX_SPAWN_SETSIGMASK) as libc::c_short,
        )
    })?;

    let mut actions = Actions(unsafe { std::mem::zeroed() });
    check(unsafe { libc::posix_spawn_file_actions_init(&mut actions.0) })?;
    let null = c"/dev/null";
    let null_targets: &[i32] = if stderr_file.is_some() { &[1] } else { &[1, 2] };
    if let Some(file) = &stderr_file {
        check(unsafe {
            libc::posix_spawn_file_actions_adddup2(&mut actions.0, file.as_raw_fd(), 2)
        })?;
    }
    if let Some(target) = extras.control_write_at {
        check(unsafe {
            libc::posix_spawn_file_actions_adddup2(
                &mut actions.0,
                control_write.as_raw_fd(),
                target,
            )
        })?;
    }
    for &target in null_targets {
        check(unsafe {
            libc::posix_spawn_file_actions_addopen(
                &mut actions.0,
                target,
                null.as_ptr(),
                libc::O_RDWR,
                0,
            )
        })?;
    }
    for (source, target) in [
        (&job_read, FD_JOB),
        (&control_read, FD_CONTROL),
        (&report_write, FD_REPORT),
        (&root, FD_ROOT),
        (&cwd, FD_CWD),
        (&gate_read, FD_GATE),
        (&stdin_read, FD_STDIN),
        (&stdout_write, FD_STDOUT),
        (&stderr_write, FD_STDERR),
        (&lock, FD_LOCK),
    ] {
        check(unsafe {
            libc::posix_spawn_file_actions_adddup2(&mut actions.0, source.as_raw_fd(), target)
        })?;
    }

    let mut pid: libc::pid_t = 0;
    check(unsafe {
        libc::posix_spawn(
            &mut pid,
            path.as_ptr(),
            &actions.0,
            &attr.0,
            argv_ptrs.as_ptr(),
            envp.as_ptr(),
        )
    })?;
    // The helper owns its ends now; keeping ours would hide EOF from both sides.
    drop((
        job_read,
        control_read,
        report_write,
        root,
        cwd,
        gate_read,
        stdin_read,
        stdout_write,
        stderr_write,
        lock,
    ));
    Ok(SpawnedHelper {
        pid,
        job: Some(job_write),
        control: extras.control_write_at.is_none().then_some(control_write),
        report: report_read,
        gate: Some(gate_write),
        stdin: Some(stdin_write),
        stdout: stdout_read,
        stderr: stderr_read,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        os::unix::fs::PermissionsExt,
        sync::{
            OnceLock,
            atomic::{AtomicBool, Ordering},
        },
    };

    /// Lists every open descriptor below 1024 on fd 4, then copies five bytes of fd 0 there.
    /// A compiled program, not a script: no interpreter shim can open descriptors of its own.
    const PROBE: &str = r#"
unsafe extern "C" {
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn read(fd: i32, buffer: *mut u8, count: usize) -> isize;
    fn write(fd: i32, buffer: *const u8, count: usize) -> isize;
}
fn main() {
    let mut open = Vec::new();
    for fd in 0..1024 {
        if unsafe { fcntl(fd, 1) } >= 0 {
            open.push(fd);
        }
    }
    let mut text = String::new();
    for fd in open {
        text.push_str(&format!("{fd} "));
    }
    text.push('\n');
    let mut bytes = [0_u8; 5];
    let count = unsafe { read(0, bytes.as_mut_ptr(), 5) };
    if count > 0 {
        text.push_str(&String::from_utf8_lossy(&bytes[..count as usize]));
    }
    unsafe { write(4, text.as_ptr(), text.len()) };
}
"#;

    fn probe_bytes() -> &'static [u8] {
        static BYTES: OnceLock<Vec<u8>> = OnceLock::new();
        BYTES.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("ww-probe-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&dir).unwrap();
            let source = dir.join("probe.rs");
            std::fs::write(&source, PROBE).unwrap();
            let output = std::process::Command::new(
                std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()),
            )
            .args(["--edition=2024", "-C", "debuginfo=0", "-o"])
            .arg(dir.join("probe"))
            .arg(&source)
            .output()
            .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let bytes = std::fs::read(dir.join("probe")).unwrap();
            std::fs::remove_dir_all(&dir).unwrap();
            bytes
        })
    }

    /// Run the probe through `spawn_helper`; returns its descriptor list and the echoed bytes.
    fn run_probe(dir: &Path, program: &Path) -> (Vec<i32>, String) {
        let root = File::open(dir).unwrap();
        let cwd = File::open(dir).unwrap();
        let lock = File::create(dir.join("owner.lock")).unwrap();
        let mut helper = spawn_helper(program, &[], &root, &cwd, &lock).unwrap();
        helper.job.take().unwrap().write_all(b"hello").unwrap();
        let mut report = String::new();
        helper.report.read_to_string(&mut report).unwrap();
        let mut status = 0;
        unsafe { libc::waitpid(helper.pid, &mut status, 0) };
        let first = report.lines().next().unwrap();
        let open = first
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        (open, report[first.len() + 1..].to_owned())
    }

    fn probe_dir() -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("ww-spawn-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let program = dir.join("probe");
        std::fs::write(&program, probe_bytes()).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
        (dir, program)
    }

    use std::path::PathBuf;

    fn assert_contract(open: &[i32]) {
        // Every contract descriptor is present and nothing above 11 leaked from the host.
        for fd in 0..=11 {
            assert!(open.contains(&fd), "fd {fd} missing: {open:?}");
        }
        let leaked: Vec<_> = open.iter().filter(|fd| **fd > 11).collect();
        assert!(leaked.is_empty(), "leaked descriptors {leaked:?}");
    }

    #[test]
    fn child_sees_exactly_the_contract_descriptors() {
        let (dir, program) = probe_dir();
        let (open, echoed) = run_probe(&dir, &program);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_contract(&open);
        assert_eq!(echoed, "hello");
    }

    /// `POSIX_SPAWN_CLOEXEC_DEFAULT` closes everything the file actions do not name, even a
    /// descriptor another thread has just created without `FD_CLOEXEC`.
    #[test]
    fn contract_holds_while_other_threads_create_inheritable_descriptors() {
        let (dir, program) = probe_dir();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let churn: Vec<_> = (0..2)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        let mut fds = [-1; 2];
                        // Deliberately without CLOEXEC, closed again right away.
                        if unsafe { libc::pipe(fds.as_mut_ptr()) } == 0 {
                            unsafe {
                                libc::close(fds[0]);
                                libc::close(fds[1]);
                            }
                        }
                        std::thread::sleep(std::time::Duration::from_micros(50));
                    }
                })
            })
            .collect();
        for _ in 0..50 {
            let (open, _) = run_probe(&dir, &program);
            assert_contract(&open);
        }
        stop.store(true, Ordering::Relaxed);
        for thread in churn {
            thread.join().unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_stderr_file_replaces_dev_null_and_a_host_control_copy_lands_at_its_number() {
        let (dir, program) = probe_dir();
        let root = File::open(&dir).unwrap();
        let cwd = File::open(&dir).unwrap();
        let lock = File::create(dir.join("owner.lock")).unwrap();
        let errors = File::create(dir.join("stderr")).unwrap();
        let mut helper = spawn_helper_with(
            &program,
            &[],
            &root,
            &cwd,
            &lock,
            &Extras {
                control_write_at: Some(12),
                stderr: Some(&errors),
            },
        )
        .unwrap();
        assert!(helper.control.is_none());
        helper.job.take().unwrap().write_all(b"hello").unwrap();
        let mut report = String::new();
        helper.report.read_to_string(&mut report).unwrap();
        let mut status = 0;
        unsafe { libc::waitpid(helper.pid, &mut status, 0) };
        std::fs::remove_dir_all(&dir).unwrap();
        let open: Vec<i32> = report
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .map(|n| n.parse().unwrap())
            .collect();
        assert!(open.contains(&12) && open.contains(&2), "{open:?}");
        assert!(!open.iter().any(|fd| *fd > 12), "{open:?}");
    }

    #[test]
    fn missing_program_is_an_error_and_leaves_no_child() {
        let dir = std::env::temp_dir();
        let file = File::open(&dir).unwrap();
        let result = spawn_helper(
            Path::new("/nonexistent/ww-helper"),
            &[],
            &file,
            &file,
            &file,
        );
        assert!(result.is_err());
    }
}
