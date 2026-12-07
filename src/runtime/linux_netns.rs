//! Host helper that opens the proxy listener inside a job's network namespace.
//!
//! A network run has no route out of its namespace; the only way for the payload to reach the
//! internet is the per-run proxy. The proxy must run in the host (outside the sandbox), but the
//! payload can only reach a listener that lives in its own namespace. `listen_in` bridges this:
//! a forked host child joins the namespace of the sandbox (user namespace first, because the
//! network namespace is owned by it), binds the loopback listener there, hands the listening
//! socket back over a Unix socket with `SCM_RIGHTS` and exits. The socket stays in the job's
//! namespace, but is owned and served by the host.
//!
//! The child never execs, so `O_CLOEXEC` protects nothing in it. Between `fork` and `_exit` it
//! therefore makes raw, async-signal-safe system calls only (the host is multi-threaded), and
//! the first thing it does is to close every descriptor it does not need.
use super::*;
use std::fs::File;
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::MetadataExt;

/// Port of the proxy listener inside the job's network namespace.
pub(super) const PROXY_PORT: u16 = 47820;

const NS_GET_USERNS: libc::c_ulong = 0xb701;
const NS_GET_OWNER_UID: libc::c_ulong = 0xb704;
const SIOCGSKNS: libc::c_ulong = 0x894c;

fn unavailable(detail: impl std::fmt::Display) -> WorkerError {
    WorkerError::new(
        "network_unavailable",
        format!("The job network namespace listener could not be opened: {detail}"),
    )
}

/// The user namespace that owns the job's network namespace must belong to this user; a
/// setuid bubblewrap leaves it owned by root, and joining it would be neither possible nor safe.
fn owner_ok(owner_uid: u32, euid: u32) -> bool {
    owner_uid == euid
}

/// Everything the forked child needs, prepared before `fork`: the child must not allocate.
struct ChildPlan {
    /// The descriptors the child keeps, sorted ascending.
    keep: [libc::c_int; 3],
    sock_end: libc::c_int,
    owner: libc::c_int,
    net: libc::c_int,
    /// Soft `RLIMIT_NOFILE`, read before the fork, for the close fallback.
    nofile: libc::c_int,
    addr: libc::sockaddr_in,
    msg: libc::msghdr,
    /// Where the child writes the new socket's number inside the prepared control message.
    fd_slot: *mut libc::c_int,
}

/// Steps of the child; its exit code is the number of the step that failed. Code 1 never
/// fires: `close_others` cannot report failure (its fallback loop ignores EBADF by design).
const STEPS: [&str; 9] = [
    "done",
    "closing inherited descriptors",
    "joining the job's user namespace",
    "joining the job's network namespace",
    "creating the socket",
    "binding the loopback address",
    "listening",
    "passing the socket to the host",
    "binding the loopback address before the interface is up",
];

/// Exit code of the helper when `bind` fails with `EADDRNOTAVAIL`: bubblewrap has not brought
/// the loopback interface up yet, so the caller may try again shortly.
const EXIT_LOOPBACK_DOWN: libc::c_int = 8;
/// Internal error code of that case; `listen_in` turns a persistent one into `network_unavailable`.
const LOOPBACK_DOWN: &str = "loopback_down";

/// Close `first..=last` with `close_range`; false when the kernel lacks or refuses it.
///
/// # Safety
/// Raw system call; any descriptor in the range is closed.
unsafe fn close_span(first: libc::c_uint, last: libc::c_uint) -> bool {
    if first > last {
        return true;
    }
    // SAFETY: close_range has no memory arguments.
    unsafe { libc::syscall(libc::SYS_close_range, first, last, 0 as libc::c_uint) == 0 }
}

/// Close every descriptor except `plan.keep` (sorted ascending, distinct, non-negative).
///
/// # Safety
/// Child after fork: raw system calls only.
unsafe fn close_others(plan: &ChildPlan) {
    let mut next: libc::c_uint = 0;
    let mut ranged = true;
    let mut index = 0;
    while index < plan.keep.len() {
        let keep = plan.keep[index] as libc::c_uint;
        if keep > next {
            // SAFETY: see close_span.
            ranged &= unsafe { close_span(next, keep - 1) };
        }
        next = keep + 1;
        index += 1;
    }
    // SAFETY: see close_span.
    ranged &= unsafe { close_span(next, libc::c_uint::MAX) };
    if !ranged {
        // SAFETY: same contract as this function.
        unsafe { close_loop(plan) };
    }
}

/// Fallback of `close_others` (close_range missing, ENOSYS/EINVAL): close every descriptor
/// below the soft limit read before the fork. Closing a gap twice is harmless (EBADF).
///
/// # Safety
/// Child after fork: raw system calls only.
unsafe fn close_loop(plan: &ChildPlan) {
    let mut fd: libc::c_int = 0;
    while fd < plan.nofile {
        let mut kept = false;
        let mut index = 0;
        while index < plan.keep.len() {
            kept |= plan.keep[index] == fd;
            index += 1;
        }
        if !kept {
            // SAFETY: closing a number that may not be open only yields EBADF.
            unsafe { libc::close(fd) };
        }
        fd += 1;
    }
}

/// The forked child. Never returns, never unwinds, never allocates.
///
/// # Safety
/// Call only in the child right after `fork`; uses raw system calls only.
unsafe fn child_main(plan: &mut ChildPlan) -> ! {
    // SAFETY (whole body): every call is a raw system call on descriptors and buffers prepared
    // before the fork; `_exit` ends the process without running any Rust or libc cleanup.
    unsafe {
        close_others(plan);
        if libc::setns(plan.owner, libc::CLONE_NEWUSER) != 0 {
            libc::_exit(2);
        }
        if libc::setns(plan.net, libc::CLONE_NEWNET) != 0 {
            libc::_exit(3);
        }
        let sock = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        if sock < 0 {
            libc::_exit(4);
        }
        let addr = std::ptr::addr_of!(plan.addr).cast::<libc::sockaddr>();
        if libc::bind(
            sock,
            addr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) != 0
        {
            // errno is read with raw libc, which is async-signal-safe here.
            if *libc::__errno_location() == libc::EADDRNOTAVAIL {
                libc::_exit(EXIT_LOOPBACK_DOWN);
            }
            libc::_exit(5);
        }
        if libc::listen(sock, 64) != 0 {
            libc::_exit(6);
        }
        *plan.fd_slot = sock;
        if libc::sendmsg(plan.sock_end, &plan.msg, libc::MSG_NOSIGNAL) != 1 {
            libc::_exit(7);
        }
        libc::_exit(0)
    }
}

#[cfg(test)]
thread_local! {
    /// Pid of the helper this thread forked last, for the reaping tests.
    static LAST_HELPER: std::cell::Cell<libc::pid_t> = const { std::cell::Cell::new(0) };
}

/// Kills and reaps the helper child on every path that did not reap it already.
struct Helper(libc::pid_t);

impl Helper {
    fn reap(&mut self) -> Option<libc::c_int> {
        if self.0 <= 0 {
            return None;
        }
        let mut status: libc::c_int = 0;
        loop {
            // SAFETY: waitpid on our own child with a valid status pointer.
            let result = unsafe { libc::waitpid(self.0, &mut status, 0) };
            if result == self.0 {
                self.0 = 0;
                return Some(status);
            }
            if result < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            self.0 = 0;
            return None;
        }
    }

    fn kill_and_reap(&mut self) {
        if self.0 > 0 {
            // SAFETY: signalling our own, not yet reaped child.
            unsafe { libc::kill(self.0, libc::SIGKILL) };
        }
        self.reap();
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

fn inode(file: &File) -> std::io::Result<u64> {
    file.metadata().map(|meta| meta.ino())
}

fn ioctl_fd(fd: RawFd, request: libc::c_ulong) -> std::io::Result<OwnedFd> {
    // SAFETY: the requests used here take no argument and return a new descriptor.
    let result = unsafe { libc::ioctl(fd, request as _) };
    if result < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the ioctl returned a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(result) })
}

fn wait_readable(fd: RawFd, timeout: Duration) -> std::io::Result<bool> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        // Round up: never poll with 0 ms while time is left.
        let millis = left.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as libc::c_int;
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let result = unsafe { libc::poll(&mut poll, 1, millis) };
        if result > 0 {
            return Ok(true);
        }
        if result == 0 {
            return Ok(false);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Receive one descriptor over the Unix socket; `None` when the peer closed without sending.
fn receive_fd(sock: RawFd) -> Result<Option<OwnedFd>> {
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut control = [0u64; 4];
    // SAFETY: a zeroed msghdr is a valid empty message header.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    loop {
        // SAFETY: `msg` points at live buffers of the stated sizes.
        let received = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if received >= 0 {
            break;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(unavailable(format!(
                "receiving the listener failed: {error}"
            )));
        }
    }
    let mut found: Option<OwnedFd> = None;
    // SAFETY: the kernel filled `msg`; the CMSG macros walk its control buffer.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let payload =
                    ((*cmsg).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                let data = libc::CMSG_DATA(cmsg).cast::<libc::c_int>();
                for index in 0..payload / std::mem::size_of::<libc::c_int>() {
                    // Every received descriptor is owned here, so extras are closed on drop.
                    let fd = OwnedFd::from_raw_fd(data.add(index).read_unaligned());
                    if found.is_none() {
                        found = Some(fd);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        // `found` closes whatever did arrive.
        return Err(unavailable("listener handoff truncated"));
    }
    Ok(found)
}

fn describe_exit(status: libc::c_int) -> String {
    if libc::WIFEXITED(status) {
        let code = libc::WEXITSTATUS(status);
        let step = STEPS
            .get(code as usize)
            .copied()
            .unwrap_or("an unknown step");
        format!("the helper failed while {step} (exit code {code})")
    } else if libc::WIFSIGNALED(status) {
        format!("the helper was killed by signal {}", libc::WTERMSIG(status))
    } else {
        "the helper ended abnormally".to_string()
    }
}

/// Error for a helper that ended with `status`; the loopback-down exit is retryable.
fn exit_error(status: libc::c_int) -> WorkerError {
    if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == EXIT_LOOPBACK_DOWN {
        return WorkerError::new(LOOPBACK_DOWN, describe_exit(status));
    }
    unavailable(describe_exit(status))
}

/// Open the listener in the job's network namespace. Bubblewrap reports the sandbox before it
/// has brought `lo` up, so a bind that fails with `EADDRNOTAVAIL` is retried with short sleeps
/// within `timeout`; every other failure ends the call at once.
pub(super) fn listen_in(child_pid: u32, port: u16, timeout: Duration) -> Result<TcpListener> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        match listen_once(child_pid, port, left.max(Duration::from_millis(100))) {
            Err(error) if error.code == LOOPBACK_DOWN => {
                if std::time::Instant::now() >= deadline {
                    return Err(unavailable(
                        "the loopback interface of the job did not come up in time",
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            other => return other,
        }
    }
}

fn listen_once(child_pid: u32, port: u16, timeout: Duration) -> Result<TcpListener> {
    let net = File::open(format!("/proc/{child_pid}/ns/net")).map_err(|error| {
        unavailable(format!("cannot open the job's network namespace: {error}"))
    })?;
    let net_inode = inode(&net)
        .map_err(|error| unavailable(format!("cannot stat the job's namespace: {error}")))?;
    let own = File::open("/proc/self/ns/net")
        .and_then(|file| inode(&file))
        .map_err(|error| {
            unavailable(format!("cannot read the host's network namespace: {error}"))
        })?;
    if net_inode == own {
        return Err(unavailable(
            "the job shares the host's own network namespace; it would not be isolated",
        ));
    }
    let owner = ioctl_fd(net.as_raw_fd(), NS_GET_USERNS)
        .map_err(|error| unavailable(format!("cannot find the namespace owner: {error}")))?;
    let mut owner_uid: u32 = 0;
    // SAFETY: NS_GET_OWNER_UID writes one uid_t through the pointer.
    let result = unsafe { libc::ioctl(owner.as_raw_fd(), NS_GET_OWNER_UID as _, &mut owner_uid) };
    if result < 0 {
        return Err(unavailable(format!(
            "cannot read the namespace owner: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    if !owner_ok(owner_uid, euid) {
        return Err(unavailable(format!(
            "the job's user namespace is owned by uid {owner_uid}, not by this user ({euid}); a setuid bubblewrap is not supported"
        )));
    }

    let mut pair = [0 as libc::c_int; 2];
    // SAFETY: `pair` has room for the two descriptors socketpair writes.
    let result = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            pair.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(unavailable(format!(
            "cannot create the socket pair: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: socketpair returned two fresh descriptors that nothing else owns.
    let (parent_end, child_end) =
        unsafe { (OwnedFd::from_raw_fd(pair[0]), OwnedFd::from_raw_fd(pair[1])) };

    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: valid rlimit pointer.
    let nofile = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
        limit.rlim_cur.min(1 << 20) as libc::c_int
    } else {
        1 << 16
    };

    // Everything the child needs is built here, before the fork.
    // SAFETY: a zeroed sockaddr_in is valid; the fields are set below.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    addr.sin_family = libc::AF_INET as libc::sa_family_t;
    addr.sin_port = port.to_be();
    addr.sin_addr.s_addr = u32::from_be_bytes([127, 0, 0, 1]).to_be();
    let mut byte = *b"L";
    let mut iov = libc::iovec {
        iov_base: byte.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut control = [0u64; 4];
    // SAFETY: a zeroed msghdr is a valid empty header; the buffers outlive the fork.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    // SAFETY: the control buffer is aligned and large enough for one SCM_RIGHTS header with an int.
    let fd_slot = unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
        msg.msg_controllen = libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) as _;
        libc::CMSG_DATA(cmsg).cast::<libc::c_int>()
    };
    let mut keep = [child_end.as_raw_fd(), owner.as_raw_fd(), net.as_raw_fd()];
    keep.sort_unstable();
    let mut plan = ChildPlan {
        keep,
        sock_end: child_end.as_raw_fd(),
        owner: owner.as_raw_fd(),
        net: net.as_raw_fd(),
        nofile,
        addr,
        msg,
        fd_slot,
    };

    // SAFETY: the child only calls child_main, which makes raw system calls and never returns.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(unavailable(format!(
            "cannot fork the helper: {}",
            std::io::Error::last_os_error()
        )));
    }
    if pid == 0 {
        // SAFETY: we are the child right after fork; see child_main.
        unsafe { child_main(&mut plan) }
    }
    #[cfg(test)]
    LAST_HELPER.with(|last| last.set(pid));
    let mut helper = Helper(pid);
    drop(child_end);

    let readable = match wait_readable(parent_end.as_raw_fd(), timeout) {
        Ok(readable) => readable,
        Err(error) => {
            helper.kill_and_reap();
            return Err(unavailable(format!(
                "waiting for the helper failed: {error}"
            )));
        }
    };
    if !readable {
        helper.kill_and_reap();
        return Err(unavailable(format!(
            "the helper did not answer within {} ms",
            timeout.as_millis()
        )));
    }
    let received = match receive_fd(parent_end.as_raw_fd()) {
        Ok(received) => received,
        Err(error) => {
            helper.kill_and_reap();
            return Err(error);
        }
    };
    let Some(fd) = received else {
        // The helper closed without a descriptor: its exit code names the failed step.
        let status = helper.reap();
        return Err(status.map_or_else(|| unavailable("the helper vanished"), exit_error));
    };
    match helper.reap() {
        Some(status) if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 => {}
        Some(status) => return Err(exit_error(status)),
        None => return Err(unavailable("the helper vanished")),
    }

    verify(&fd, port, net_inode)?;
    Ok(TcpListener::from(fd))
}

fn socket_option(fd: RawFd, option: libc::c_int) -> std::io::Result<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: getsockopt writes at most `length` bytes into `value`.
    let result = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(value)
}

/// The received descriptor must be a listening IPv4 socket on the loopback port that lives in
/// the job's network namespace, whatever the helper claims.
fn verify(fd: &OwnedFd, port: u16, net_inode: u64) -> Result<()> {
    let raw = fd.as_raw_fd();
    let check = |what: &str, result: std::io::Result<bool>| -> Result<()> {
        match result {
            Ok(true) => Ok(()),
            Ok(false) => Err(unavailable(format!(
                "the received descriptor failed the {what} check"
            ))),
            Err(error) => Err(unavailable(format!("the {what} check failed: {error}"))),
        }
    };
    check(
        "domain",
        socket_option(raw, libc::SO_DOMAIN).map(|v| v == libc::AF_INET),
    )?;
    check(
        "listening",
        socket_option(raw, libc::SO_ACCEPTCONN).map(|v| v == 1),
    )?;
    // SAFETY: a zeroed sockaddr_in is a valid out buffer.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    // SAFETY: getsockname writes at most `length` bytes into `addr`.
    let result = unsafe {
        libc::getsockname(
            raw,
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut length,
        )
    };
    let name = if result == 0 {
        Ok(addr.sin_family == libc::AF_INET as libc::sa_family_t
            && u32::from_be(addr.sin_addr.s_addr) == u32::from_be_bytes([127, 0, 0, 1])
            && u16::from_be(addr.sin_port) == port)
    } else {
        Err(std::io::Error::last_os_error())
    };
    check("address", name)?;
    let namespace = ioctl_fd(raw, SIOCGSKNS)
        .and_then(|ns| inode(&File::from(ns)))
        .map(|found| found == net_inode);
    check("namespace", namespace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    fn tree_required() -> bool {
        std::env::var_os("REQUIRE_LINUX_TREE").is_some_and(|value| value == "1")
    }

    fn pipe_pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` has room for the two descriptors pipe2 writes.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: pipe2 returned two fresh descriptors that nothing else owns.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    /// A bubblewrap sandbox parked at a closed gate, with its own network namespace.
    struct Parked {
        child: Child,
        pid: u32,
        gate: Option<File>,
        _info_dir: tempfile::TempDir,
    }

    impl Parked {
        fn start(script: &str) -> Self {
            let info_dir = tempfile::tempdir().unwrap();
            let info = File::create(info_dir.path().join("info")).unwrap();
            let info_raw = info.as_raw_fd();
            let (read, write) = pipe_pair();
            let read_raw = read.as_raw_fd();
            let launcher = std::env::var_os("WERK_WORKER_BWRAP")
                .map(PathBuf::from)
                .unwrap_or_else(|| Sandbox::default().bubblewrap);
            let mut command = Command::new(launcher);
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
                    "--info-fd",
                ])
                .arg(info_raw.to_string())
                .arg("--ro-bind-data")
                .arg(read_raw.to_string())
                .arg("/opt/ww-gate")
                .args(["--", "/bin/sh", "/opt/ww-gate", "/usr/bin/python3", "-c"])
                .arg(script)
                .stdin(Stdio::null())
                .stdout(Stdio::piped());
            // SAFETY: only fcntl between fork and exec; it keeps the two inherited descriptors open.
            unsafe {
                command.pre_exec(move || {
                    if libc::fcntl(info_raw, libc::F_SETFD, 0) < 0
                        || libc::fcntl(read_raw, libc::F_SETFD, 0) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let child = command.spawn().expect("spawn bubblewrap");
            // The guard exists before any assertion can panic.
            let mut parked = Self {
                child,
                pid: 0,
                gate: None,
                _info_dir: info_dir,
            };
            drop(read);
            drop(info);
            let path = parked._info_dir.path().join("info");
            let deadline = Instant::now() + Duration::from_secs(10);
            let pid = loop {
                let text = std::fs::read_to_string(&path).unwrap_or_default();
                if let Some(rest) = text.split("\"child-pid\":").nth(1) {
                    let digits: String = rest
                        .trim_start()
                        .chars()
                        .take_while(char::is_ascii_digit)
                        .collect();
                    if let Ok(pid) = digits.parse() {
                        break pid;
                    }
                }
                assert!(
                    Instant::now() < deadline,
                    "bubblewrap reported no child pid"
                );
                std::thread::sleep(Duration::from_millis(20));
            };
            parked.pid = pid;
            parked.gate = Some(File::from(write));
            parked
        }

        fn open_gate(&mut self) {
            let mut gate = self.gate.take().expect("gate already opened");
            gate.write_all(b"exec \"$@\"\n").unwrap();
        }

        fn finish(mut self) -> String {
            let mut out = String::new();
            self.child
                .stdout
                .take()
                .unwrap()
                .read_to_string(&mut out)
                .unwrap();
            self.child.wait().unwrap();
            out
        }
    }

    impl Drop for Parked {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// True when the helper of this thread's last `listen_in` is fully gone: a zombie would
    /// still have a /proc entry, and so would a live process.
    fn last_helper_gone() -> bool {
        let pid = LAST_HELPER.with(std::cell::Cell::get);
        pid > 0 && !std::path::Path::new(&format!("/proc/{pid}")).exists()
    }

    #[test]
    fn foreign_owner_is_refused() {
        assert!(owner_ok(1000, 1000));
        assert!(!owner_ok(0, 1000));
        assert!(!owner_ok(1001, 1000));
        assert!(!owner_ok(1000, 0));
    }

    #[test]
    fn own_namespace_is_refused() {
        if !tree_required() {
            eprintln!("SKIP own_namespace_is_refused: REQUIRE_LINUX_TREE is not 1");
            return;
        }
        let error = listen_in(std::process::id(), PROXY_PORT, Duration::from_secs(5))
            .expect_err("the host's own namespace must be refused");
        assert_eq!(error.code, "network_unavailable");
        assert!(error.message.contains("own"), "{}", error.message);
        assert_eq!(LAST_HELPER.with(std::cell::Cell::get), 0, "refusal forked");
    }

    #[test]
    fn listener_is_reachable_only_from_the_sandbox() {
        if !tree_required() {
            eprintln!(
                "SKIP listener_is_reachable_only_from_the_sandbox: REQUIRE_LINUX_TREE is not 1"
            );
            return;
        }
        let mut sandbox = Parked::start(
            "import socket\ns = socket.create_connection(('127.0.0.1', 47820), 5)\nprint(s.recv(64).decode(), flush=True)\n",
        );
        let listener = listen_in(sandbox.pid, PROXY_PORT, Duration::from_secs(5))
            .expect("listener in the job namespace");
        assert_eq!(
            listener.local_addr().unwrap(),
            SocketAddr::from(([127, 0, 0, 1], PROXY_PORT))
        );
        // The host namespace may hold something of its own on this port (WSL forwarding);
        // a connection from the host must not reach the helper's listener either way.
        listener.set_nonblocking(true).unwrap();
        let host_side = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], PROXY_PORT)),
            Duration::from_millis(500),
        );
        std::thread::sleep(Duration::from_millis(300));
        match listener.accept() {
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            other => panic!("host-side connection reached the job listener: {other:?}"),
        }
        drop(host_side);
        sandbox.open_gate();
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "the payload never connected");
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream.write_all(b"hello-from-host").unwrap();
        drop(stream);
        assert_eq!(sandbox.finish().trim(), "hello-from-host");
        assert!(last_helper_gone());
    }

    #[test]
    fn helper_leaves_no_zombie() {
        if !tree_required() {
            eprintln!("SKIP helper_leaves_no_zombie: REQUIRE_LINUX_TREE is not 1");
            return;
        }
        let sandbox = Parked::start("import time\ntime.sleep(30)\n");
        let first = listen_in(sandbox.pid, PROXY_PORT, Duration::from_secs(5));
        assert!(first.is_ok(), "{:?}", first.err());
        assert!(last_helper_gone(), "helper left behind after success");
        drop(first);
        // A zero timeout takes the kill path or wins the race; both must reap the child.
        let _ = listen_in(sandbox.pid, PROXY_PORT, Duration::ZERO);
        assert!(last_helper_gone(), "helper left behind after timeout");
        // A refusal before the fork keeps the last pid, which is still gone.
        let refused = listen_in(std::process::id(), PROXY_PORT, Duration::from_secs(1));
        assert!(refused.is_err());
        assert!(last_helper_gone(), "helper left behind after refusal");
    }

    /// Raw-syscall-only child check for spec finding 7: the stand-in for the host's gate write
    /// end is closed, the kept descriptors (an adjacent pair among them) survive.
    fn closing_case(fallback: bool) -> libc::c_int {
        let mut pipe = [0 as libc::c_int; 2];
        // SAFETY (all fd calls below): plain descriptor operations on descriptors owned here.
        // Every stand-in is close-on-exec, so a spawn of a concurrent test cannot inherit it.
        let keep_a = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, 0) };
        assert!(keep_a >= 0, "dup failed");
        assert_eq!(
            unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        // An adjacent pair, found by trying higher starting points until two numbers in a row are free.
        let (mut keep_b, mut keep_c) = (-1, -1);
        for base in (200..2000).step_by(10) {
            keep_b = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, base) };
            assert!(keep_b >= 0, "dup failed");
            keep_c = unsafe { libc::fcntl(0, libc::F_DUPFD_CLOEXEC, keep_b + 1) };
            assert!(keep_c >= 0, "dup failed");
            if keep_c == keep_b + 1 {
                break;
            }
            unsafe {
                libc::close(keep_b);
                libc::close(keep_c);
            }
        }
        assert_eq!(keep_c, keep_b + 1, "no adjacent free descriptors");
        let mut keep = [keep_a, keep_b, keep_c];
        keep.sort_unstable();
        // SAFETY: zeroed sockaddr_in and msghdr are valid; the child never uses them here.
        let (addr, msg) = unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        let plan = ChildPlan {
            keep,
            sock_end: keep_a,
            owner: keep_b,
            net: keep_c,
            nofile: keep_c + 8,
            addr,
            msg,
            fd_slot: std::ptr::null_mut(),
        };
        // SAFETY: the child below makes raw system calls only and ends with _exit.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // SAFETY: child after fork; only close/fcntl/_exit.
            unsafe {
                if fallback {
                    close_loop(&plan);
                } else {
                    close_others(&plan);
                }
                let mut code = 0;
                if libc::fcntl(pipe[0], libc::F_GETFD) != -1 {
                    code = 10;
                }
                if libc::fcntl(pipe[1], libc::F_GETFD) != -1 {
                    code = 11;
                }
                let mut index = 0;
                while index < 3 {
                    if libc::fcntl(plan.keep[index], libc::F_GETFD) < 0 {
                        code = 20 + index as libc::c_int;
                    }
                    index += 1;
                }
                libc::_exit(code)
            }
        }
        let mut status = 0;
        // SAFETY: waitpid on our own child.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        // SAFETY: closing descriptors this function opened.
        unsafe {
            for fd in [pipe[0], pipe[1], keep_a, keep_b, keep_c] {
                libc::close(fd);
            }
        }
        assert!(libc::WIFEXITED(status), "child did not exit normally");
        libc::WEXITSTATUS(status)
    }

    #[test]
    fn child_closes_everything_but_its_descriptors() {
        assert_eq!(closing_case(false), 0, "close_range path");
    }

    #[test]
    fn child_close_fallback_loop_works_too() {
        assert_eq!(closing_case(true), 0, "raw close loop");
    }
}
