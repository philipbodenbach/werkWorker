//! Seccomp filter shared by both Linux bubblewrap profiles.
//!
//! One hand-written classic BPF program, passed to bubblewrap with `--seccomp` from a sealed
//! memfd (bubblewrap 0.6.1 accepts `--add-seccomp` in its help text but rejects it when
//! parsing, and `--seccomp` takes exactly one program). Listed calls fail with `EPERM`,
//! `clone3` fails with `ENOSYS` (so libc falls back to `clone`, whose flags the program
//! checks), everything else is allowed. A different `AUDIT_ARCH` kills the process. Only
//! x86_64 and aarch64 (both little-endian) are supported.
use std::collections::HashMap;
use std::os::fd::{FromRawFd, OwnedFd};

#[cfg(target_arch = "x86_64")]
pub(super) const ARCH: &str = "x86_64";
#[cfg(target_arch = "aarch64")]
pub(super) const ARCH: &str = "aarch64";
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) const ARCH: &str = "unsupported";

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const AUDIT_ARCH: u32 = 0;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JMP_JEQ_K: u16 = 0x15;
const BPF_JMP_JSET_K: u16 = 0x45;
const BPF_RET_K: u16 = 0x06;

const RET_ALLOW: u32 = 0x7fff_0000;
const RET_ERRNO: u32 = 0x0005_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;

/// `seccomp_data` offsets (little-endian): `nr`, `arch`, low half of `args[i]`.
const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const fn arg(index: u32) -> u32 {
    16 + 8 * index
}

const X32_BIT: u32 = 0x4000_0000;
const CLONE_NEWTIME: u32 = 0x80;
const CLONE_NEW_MASK: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET) as u32
    | CLONE_NEWTIME;
const PER_LINUX32: u32 = 0x0008;

/// Calls that always fail with `EPERM`.
const DENIED: &[libc::c_long] = &[
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
];

/// A jump target. `ALLOW`, `DENY` and `KILL` are the terminal returns every program ends with.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Label(u32);

const ALLOW: Label = Label(0);
const DENY: Label = Label(1);
const KILL: Label = Label(2);
const NOSYS: Label = Label(3);

/// Where a conditional jump goes: the next instruction or a label placed later.
#[derive(Clone, Copy)]
enum To {
    Next,
    At(Label),
}

/// A tiny classic-BPF builder: instructions with forward jumps to labels.
struct Builder {
    code: Vec<(u16, To, To, u32)>,
    labels: HashMap<Label, usize>,
    fresh: u32,
}

impl Builder {
    fn new() -> Self {
        Self {
            code: Vec::new(),
            labels: HashMap::new(),
            fresh: 4,
        }
    }
    fn label(&mut self) -> Label {
        self.fresh += 1;
        Label(self.fresh)
    }
    fn place(&mut self, label: Label) {
        assert!(self.labels.insert(label, self.code.len()).is_none());
    }
    fn load(&mut self, offset: u32) {
        self.code.push((BPF_LD_W_ABS, To::Next, To::Next, offset));
    }
    fn jeq(&mut self, value: u32, yes: To, no: To) {
        self.code.push((BPF_JMP_JEQ_K, yes, no, value));
    }
    fn jset(&mut self, mask: u32, yes: To, no: To) {
        self.code.push((BPF_JMP_JSET_K, yes, no, mask));
    }
    fn ret(&mut self, value: u32) {
        self.code.push((BPF_RET_K, To::Next, To::Next, value));
    }
    fn finish(mut self) -> Vec<libc::sock_filter> {
        for (label, value) in [
            (ALLOW, RET_ALLOW),
            (DENY, RET_ERRNO | libc::EPERM as u32),
            (KILL, RET_KILL_PROCESS),
            (NOSYS, RET_ERRNO | libc::ENOSYS as u32),
        ] {
            self.place(label);
            self.ret(value);
        }
        assert!(self.code.len() < 256, "seccomp program too long");
        let resolve = |from: usize, to: To| -> u8 {
            match to {
                To::Next => 0,
                To::At(label) => {
                    let target = self.labels[&label];
                    assert!(target > from, "backward jump");
                    u8::try_from(target - from - 1).expect("jump offset fits in u8")
                }
            }
        };
        self.code
            .iter()
            .enumerate()
            .map(|(index, &(code, yes, no, k))| {
                let (jt, jf) = if code == BPF_JMP_JEQ_K || code == BPF_JMP_JSET_K {
                    (resolve(index, yes), resolve(index, no))
                } else {
                    (0, 0)
                };
                libc::sock_filter { code, jt, jf, k }
            })
            .collect()
    }
}

/// Header of the program: kill on a foreign architecture, then load `nr`.
fn header(b: &mut Builder) {
    b.load(OFFSET_ARCH);
    b.jeq(AUDIT_ARCH, To::Next, To::At(KILL));
    b.load(OFFSET_NR);
}

/// Start a rule for one system call: when `nr` differs, jump to the returned label (placed
/// after the rule's block). The block loads arguments and must end in a return on every
/// path, so the accumulator no longer needs to hold `nr` inside it.
fn rule(b: &mut Builder, nr: libc::c_long) -> Label {
    let skip = b.label();
    b.jeq(nr as u32, To::Next, To::At(skip));
    skip
}

fn build() -> Vec<libc::sock_filter> {
    let mut b = Builder::new();
    header(&mut b);
    #[cfg(target_arch = "x86_64")]
    b.jset(X32_BIT, To::At(DENY), To::Next);
    for &nr in DENIED {
        b.jeq(nr as u32, To::At(DENY), To::Next);
    }
    // clone3 reports ENOSYS so that libc falls back to clone.
    b.jeq(libc::SYS_clone3 as u32, To::At(NOSYS), To::Next);
    // clone with any CLONE_NEW* flag.
    let skip = rule(&mut b, libc::SYS_clone);
    b.load(arg(0));
    b.jset(CLONE_NEW_MASK, To::At(DENY), To::At(ALLOW));
    b.place(skip);
    // ioctl TIOCSTI / TIOCLINUX.
    let skip = rule(&mut b, libc::SYS_ioctl);
    b.load(arg(1));
    b.jeq(libc::TIOCSTI as u32, To::At(DENY), To::Next);
    b.jeq(libc::TIOCLINUX as u32, To::At(DENY), To::At(ALLOW));
    b.place(skip);
    // personality other than the default.
    let skip = rule(&mut b, libc::SYS_personality);
    b.load(arg(0));
    b.jeq(0, To::At(ALLOW), To::Next);
    b.jeq(PER_LINUX32, To::At(ALLOW), To::Next);
    b.jeq(0xffff_ffff, To::At(ALLOW), To::At(DENY));
    b.place(skip);
    // socket and socketpair: AF_UNIX, AF_INET, AF_INET6, AF_NETLINK with NETLINK_ROUTE.
    let sock = b.label();
    b.jeq(libc::SYS_socket as u32, To::At(sock), To::Next);
    b.jeq(libc::SYS_socketpair as u32, To::At(sock), To::At(ALLOW));
    b.place(sock);
    b.load(arg(0));
    for family in [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6] {
        b.jeq(family as u32, To::At(ALLOW), To::Next);
    }
    b.jeq(libc::AF_NETLINK as u32, To::Next, To::At(DENY));
    b.load(arg(2));
    b.jeq(0, To::At(ALLOW), To::At(DENY));
    b.finish()
}

/// The filter program, or `None` on an architecture without one.
pub(super) fn program() -> Option<Vec<libc::sock_filter>> {
    (ARCH != "unsupported").then(build)
}

fn bytes(program: &[libc::sock_filter]) -> Vec<u8> {
    let mut out = Vec::with_capacity(program.len() * 8);
    for i in program {
        out.extend_from_slice(&i.code.to_le_bytes());
        out.push(i.jt);
        out.push(i.jf);
        out.extend_from_slice(&i.k.to_le_bytes());
    }
    out
}

/// Lowercase hex SHA-256 over the raw bytes of the program.
pub(super) fn digest(p: &[libc::sock_filter]) -> String {
    use sha2::{Digest, Sha256};
    format!("{:x}", Sha256::digest(bytes(p)))
}

/// The approval descriptor entry: the filter's hash and architecture, or `false` on an
/// architecture without a filter.
pub(super) fn descriptor() -> serde_json::Value {
    match program() {
        Some(p) => serde_json::json!({"sha256": digest(&p), "arch": ARCH}),
        None => serde_json::json!(false),
    }
}

/// A sealed, close-on-exec memfd holding `program`, rewound and raised out of the stdio range.
pub(super) fn sealed_memfd(program: &[libc::sock_filter]) -> std::io::Result<OwnedFd> {
    sealed_bytes_memfd(c"ww-seccomp", &bytes(program))
}

/// A sealed, close-on-exec memfd holding `data`, rewound and raised out of the stdio range.
pub(super) fn sealed_bytes_memfd(name: &std::ffi::CStr, data: &[u8]) -> std::io::Result<OwnedFd> {
    // SAFETY: plain syscalls on a descriptor this function owns; the result is wrapped at once.
    let fd = unsafe {
        let raw = libc::syscall(
            libc::SYS_memfd_create,
            name.as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        );
        if raw < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = OwnedFd::from_raw_fd(raw as libc::c_int);
        let mut done = 0;
        while done < data.len() {
            let n = libc::write(
                std::os::fd::AsRawFd::as_raw_fd(&fd),
                data[done..].as_ptr().cast(),
                data.len() - done,
            );
            if n < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "memfd write made no progress",
                ));
            }
            done += n as usize;
        }
        let seals =
            libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
        let raw_fd = std::os::fd::AsRawFd::as_raw_fd(&fd);
        if libc::fcntl(raw_fd, libc::F_ADD_SEALS, seals) != 0
            || libc::lseek(raw_fd, 0, libc::SEEK_SET) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        fd
    };
    super::linux_tree::raised(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fork, install the program in the child, run `f` (raw syscalls only: the test binary
    /// is multi-threaded) and return the child's exit code.
    fn under_filter(f: fn() -> i32) -> i32 {
        let program = program().expect("supported architecture");
        // SAFETY: the child only makes raw syscalls (and the pure function `f`) before _exit.
        unsafe {
            let pid = libc::fork();
            assert!(pid >= 0);
            if pid == 0 {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(101);
                }
                let prog = libc::sock_fprog {
                    len: program.len() as u16,
                    filter: program.as_ptr() as *mut libc::sock_filter,
                };
                if libc::syscall(libc::SYS_seccomp, 1, 0, &prog as *const libc::sock_fprog) != 0 {
                    libc::_exit(102);
                }
                libc::_exit(f());
            }
            let mut status = 0;
            assert_eq!(libc::waitpid(pid, &mut status, 0), pid);
            assert!(libc::WIFEXITED(status), "child ended abnormally: {status}");
            libc::WEXITSTATUS(status)
        }
    }

    fn errno() -> i32 {
        // SAFETY: reads the calling thread's errno.
        unsafe { *libc::__errno_location() }
    }

    /// 0 when the call failed with `want`, else `code`.
    fn refused(result: libc::c_long, want: i32, code: i32) -> i32 {
        if result == -1 && errno() == want {
            0
        } else {
            code
        }
    }

    /// 0 when the call succeeded (the descriptor is closed again), else `code`.
    fn works(result: libc::c_long, code: i32) -> i32 {
        if result < 0 {
            return code;
        }
        // SAFETY: closes the descriptor the call just returned.
        unsafe { libc::syscall(libc::SYS_close, result) };
        0
    }

    #[test]
    fn vsock_and_packet_sockets_are_refused() {
        assert_eq!(
            under_filter(|| unsafe {
                let a = libc::syscall(libc::SYS_socket, libc::AF_VSOCK, libc::SOCK_STREAM, 0);
                let a = refused(a, libc::EPERM, 1);
                let b = libc::syscall(libc::SYS_socket, libc::AF_PACKET, libc::SOCK_RAW, 0);
                a + refused(b, libc::EPERM, 2)
            }),
            0
        );
    }

    #[test]
    fn inet_unix_and_route_netlink_still_work() {
        assert_eq!(
            under_filter(|| unsafe {
                let mut code = 0;
                for (i, (family, kind, protocol)) in [
                    (libc::AF_INET, libc::SOCK_STREAM, 0),
                    (libc::AF_INET6, libc::SOCK_DGRAM, 0),
                    (libc::AF_UNIX, libc::SOCK_STREAM, 0),
                    (libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE),
                ]
                .into_iter()
                .enumerate()
                {
                    code += works(
                        libc::syscall(libc::SYS_socket, family, kind, protocol),
                        1 << i,
                    );
                }
                let audit = libc::syscall(
                    libc::SYS_socket,
                    libc::AF_NETLINK,
                    libc::SOCK_RAW,
                    libc::NETLINK_AUDIT,
                );
                let mut pair = [0 as libc::c_int; 2];
                let pair_ok = libc::syscall(
                    libc::SYS_socketpair,
                    libc::AF_UNIX,
                    libc::SOCK_STREAM,
                    0,
                    pair.as_mut_ptr(),
                );
                let vsock_pair = libc::syscall(
                    libc::SYS_socketpair,
                    libc::AF_VSOCK,
                    libc::SOCK_STREAM,
                    0,
                    pair.as_mut_ptr(),
                );
                code + refused(audit, libc::EPERM, 16)
                    + if pair_ok == 0 { 0 } else { 32 }
                    + refused(vsock_pair, libc::EPERM, 64)
            }),
            0
        );
    }

    #[test]
    fn namespaces_and_mounts_are_refused() {
        assert_eq!(
            under_filter(|| unsafe {
                let none = std::ptr::null::<libc::c_void>();
                refused(
                    libc::syscall(libc::SYS_unshare, libc::CLONE_NEWUSER),
                    libc::EPERM,
                    1,
                ) + refused(libc::syscall(libc::SYS_setns, -1, 0), libc::EPERM, 2)
                    + refused(
                        libc::syscall(libc::SYS_mount, none, none, none, 0, none),
                        libc::EPERM,
                        4,
                    )
                    + refused(
                        libc::syscall(
                            libc::SYS_clone,
                            libc::CLONE_NEWUSER | libc::SIGCHLD,
                            0,
                            0,
                            0,
                            0,
                        ),
                        libc::EPERM,
                        8,
                    )
                    + refused(libc::syscall(libc::SYS_bpf, 0, 0, 0), libc::EPERM, 16)
                    + refused(libc::syscall(libc::SYS_ptrace, 0, 0, 0, 0), libc::EPERM, 32)
            }),
            0
        );
    }

    #[test]
    fn clone3_reports_enosys() {
        assert_eq!(
            under_filter(|| unsafe {
                refused(
                    libc::syscall(libc::SYS_clone3, std::ptr::null::<libc::c_void>(), 0),
                    libc::ENOSYS,
                    1,
                )
            }),
            0
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x32_numbers_are_refused() {
        assert_eq!(
            under_filter(|| unsafe {
                refused(
                    libc::syscall(0x4000_0000 | libc::SYS_unshare, 0),
                    libc::EPERM,
                    1,
                )
            }),
            0
        );
    }

    #[test]
    fn tiocsti_is_refused() {
        assert_eq!(
            under_filter(|| unsafe {
                let byte = b'x';
                refused(
                    libc::syscall(libc::SYS_ioctl, 0, libc::TIOCSTI, &byte as *const u8),
                    libc::EPERM,
                    1,
                ) + refused(
                    libc::syscall(libc::SYS_ioctl, 0, libc::TIOCLINUX, &byte as *const u8),
                    libc::EPERM,
                    2,
                )
            }),
            0
        );
    }

    #[test]
    fn plain_fork_and_default_personality_still_work() {
        assert_eq!(
            under_filter(|| unsafe {
                let pid = libc::fork();
                if pid == 0 {
                    libc::_exit(0);
                }
                let mut status = 0;
                let forked = pid > 0 && libc::waitpid(pid, &mut status, 0) == pid && status == 0;
                let personality = libc::syscall(libc::SYS_personality, 0xffff_ffff_u32);
                let refused_personality = libc::syscall(libc::SYS_personality, 0x0004_0000_u32);
                (if forked { 0 } else { 1 })
                    + (if personality >= 0 { 0 } else { 2 })
                    + refused(refused_personality, libc::EPERM, 4)
            }),
            0
        );
    }

    #[test]
    fn digest_is_stable() {
        let (a, b) = (program().unwrap(), program().unwrap());
        assert!(a.len() < 256);
        assert_eq!(digest(&a), digest(&b));
        assert_eq!(digest(&a).len(), 64);
    }

    #[test]
    fn the_memfd_is_sealed_rewound_and_out_of_the_stdio_range() {
        use std::os::fd::AsRawFd;
        let program = program().unwrap();
        let fd = sealed_memfd(&program).unwrap();
        let raw = fd.as_raw_fd();
        assert!(raw >= 10);
        // SAFETY: plain syscalls on a descriptor this test owns.
        unsafe {
            assert_ne!(libc::fcntl(raw, libc::F_GETFD) & libc::FD_CLOEXEC, 0);
            let seals = libc::fcntl(raw, libc::F_GET_SEALS);
            let want =
                libc::F_SEAL_WRITE | libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
            assert_eq!(seals & want, want);
            let mut buf = vec![0u8; program.len() * 8];
            assert_eq!(
                libc::read(raw, buf.as_mut_ptr().cast(), buf.len()),
                buf.len() as isize
            );
            assert_eq!(buf, bytes(&program));
            assert_eq!(libc::write(raw, buf.as_ptr().cast(), 1), -1);
        }
    }
}
