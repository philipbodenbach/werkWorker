//! The namespace init of a bubblewrap run and the pipes that gate a single-profile launch
//! (design 15.1, 15.3 and 16.3).
//!
//! Bubblewrap runs with `--unshare-all`: the process it reports as `child-pid` is the init of
//! the new PID namespace. The outer bubblewrap leaves as soon as the payload (pid 2) exits;
//! the init follows, and the kernel ends every process still in the namespace when the init
//! exits. So "the init is gone" is the only fact that means "no process of the run is left".
//! This module watches that process: through a pidfd opened before the payload may start, or,
//! where the kernel has no pidfd, through its start-time stamp.
//!
//! The payload of a single-profile launch is held by the tree's script gate (design 16.3): it
//! is started as `/bin/sh /opt/ww-gate <argv...>`, and the script, which bubblewrap reads from
//! a pipe (`--ro-bind-data`), stays empty until the host has recorded the stamps of the run.
//! A gate that is closed without the script never starts the payload, whatever happens to the
//! host. (`--block-fd` does not fail closed: bubblewrap ignores the result of its read, so EOF
//! releases the sandbox like a byte.)
//!
//! The functions that wait are plain polls on a fact that can be read without any host
//! resource; they are tested with ordinary child processes on every Unix system.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
use crate::runtime::review_store::ProcStamp;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

/// How long the end of a run waits for the namespace init (the same bound as the tree
/// backend's teardown).
pub(super) const INIT_WAIT: Duration = Duration::from_secs(5);
/// How long the end of a run waits for its output to end once bubblewrap was reaped.
pub(super) const DRAIN_WAIT: Duration = Duration::from_secs(5);
/// Poll interval of a bounded wait.
const POLL_STEP: Duration = Duration::from_millis(10);
/// Poll interval of the background wait of an unconfirmed cleanup.
const BACKGROUND_STEP: Duration = Duration::from_millis(250);

/// A wait that ends once the processes of a run are gone. The post-run check of a run whose
/// cleanup could not be confirmed runs after it (design 15.3).
pub(super) type Waiter = Pin<Box<dyn Future<Output = ()> + Send>>;

/// Whether the very process of `stamp` still runs. A zombie has already ended: a PID
/// namespace init that is a zombie has taken every process of its namespace with it.
fn running(stamp: &ProcStamp) -> bool {
    #[cfg(target_os = "linux")]
    {
        match stat_fields(stamp.pid) {
            Some((state, _, start)) => start == stamp.unique_id && state != 'Z' && state != 'X',
            None => false,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        stamp.alive()
    }
}

/// State letter, parent pid and start time (clock ticks since boot) from `/proc/<pid>/stat`.
#[cfg(target_os = "linux")]
fn stat_fields(pid: i32) -> Option<(char, i32, u64)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name is in parentheses and may hold anything; the fields follow the last `)`.
    let rest = &text[text.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let parent = fields.next()?.parse().ok()?;
    let start = fields.nth(17)?.parse().ok()?;
    Some((state, parent, start))
}

/// A wait for every one of `stamps` to be gone, without an end. It holds nothing but the
/// stamps, so it can run in the background for the life of the process.
pub(super) fn stamps_gone(stamps: Vec<ProcStamp>) -> Waiter {
    Box::pin(async move {
        while stamps.iter().any(running) {
            tokio::time::sleep(BACKGROUND_STEP).await;
        }
    })
}

/// The namespace init of one run: the stamp that is recorded in the run file, and a pidfd
/// opened before the payload may start (where the kernel has pidfds).
pub(super) struct InitWatch {
    stamp: ProcStamp,
    #[cfg(target_os = "linux")]
    pidfd: Option<std::os::fd::OwnedFd>,
}

impl InitWatch {
    /// A watch that polls the stamp only (no pidfd), as `open` does without kernel support.
    #[cfg(test)]
    pub(super) fn polling(stamp: ProcStamp) -> Self {
        Self {
            stamp,
            #[cfg(target_os = "linux")]
            pidfd: None,
        }
    }

    /// Watches the process `pid` that bubblewrap reported. The pidfd is opened first and the
    /// stamp read afterwards, so the pid cannot have been reused for another process, and the
    /// process must be a child of bubblewrap (`parent`, design 16.3: the init of a plain
    /// `--unshare-all` run is). A kernel without pidfd support (ENOSYS), or one that refuses
    /// it, leaves the stamp poll; a process that is already gone is an error: the payload has
    /// not started, and the launch fails. That happens when bubblewrap's own setup fails (a
    /// refused uid map, a failed mount before the gate); the caller then reports bubblewrap's
    /// stderr (design 17.3).
    #[cfg(target_os = "linux")]
    pub(super) fn open(pid: u32, parent: u32) -> crate::core::Result<Self> {
        use crate::core::WorkerError;
        use std::os::fd::FromRawFd;
        let unusable = |why: &str| WorkerError::new("sandbox_review_store_unusable", why);
        let pid = i32::try_from(pid)
            .ok()
            .filter(|pid| *pid > 0)
            .ok_or_else(|| unusable("bubblewrap reported an invalid namespace init"))?;
        // SAFETY: plain system call; the result is wrapped in an owner at once.
        let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0_u32) };
        let pidfd = if raw >= 0 {
            // SAFETY: a fresh descriptor that nothing else owns.
            Some(unsafe { std::os::fd::OwnedFd::from_raw_fd(raw as std::os::fd::RawFd) })
        } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return Err(unusable("the namespace init of the run has already ended"));
        } else {
            None
        };
        let stamp = ProcStamp::of(pid).ok_or_else(|| {
            unusable("the start time of the namespace init cannot be read from /proc")
        })?;
        // The stamp belongs to the process the pidfd names; its parent is what bubblewrap
        // spawned. Any other process is not the init of this run.
        match stat_fields(pid) {
            Some((_, found, _)) if i64::from(found) == i64::from(parent) => {}
            _ => {
                return Err(unusable(
                    "the reported namespace init is not a child of bubblewrap",
                ));
            }
        }
        Ok(Self { stamp, pidfd })
    }

    /// Sends SIGKILL to the init through its pidfd, so that no other process can be hit by a
    /// reused pid: the death of a namespace init ends the namespace. Without a pidfd nothing is
    /// signalled (a pid is not safe to signal without one) and `false` is returned; bubblewrap's
    /// own death signal and the closed gate remain. Whether the request was delivered.
    pub(super) fn kill(&self) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.pidfd {
            use std::os::fd::AsRawFd;
            // SAFETY: a plain system call on a pidfd this value owns; no siginfo is passed.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0_u32,
                )
            };
            return result == 0;
        }
        false
    }

    /// The stamp to record in the run file.
    pub(super) fn stamp(&self) -> ProcStamp {
        self.stamp
    }

    /// Whether the init has exited.
    pub(super) fn gone(&self) -> bool {
        #[cfg(target_os = "linux")]
        if let Some(fd) = &self.pidfd {
            use std::os::fd::AsRawFd;
            let mut poll = libc::pollfd {
                fd: fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid `pollfd`; a zero timeout never blocks.
            let ready = unsafe { libc::poll(&mut poll, 1, 0) };
            if ready > 0 {
                return poll.revents & libc::POLLIN != 0;
            }
            if ready == 0 {
                return false;
            }
            // An error from poll: fall back to the stamp.
        }
        !running(&self.stamp)
    }

    /// Waits at most `bound` for the init to exit; whether it did.
    pub(super) async fn wait_gone(&self, bound: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + bound;
        loop {
            if self.gone() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(POLL_STEP).await;
        }
    }
}

impl Drop for InitWatch {
    /// Every end of a run, a dropped future and a panic included, ends the namespace init once
    /// it is known (design 17.2). The pidfd makes this safe: it names exactly this process, so
    /// a reused pid is never hit, and an init that has already exited is a harmless no-op.
    /// Without a pidfd nothing is signalled, as [`InitWatch::kill`] does.
    fn drop(&mut self) {
        self.kill();
    }
}

/// Most bytes of bubblewrap's stderr that a setup failure reports.
const SETUP_STDERR_LIMIT: usize = 4096;
/// Longest wait for that stderr (its writer has exited, so it normally ends at once).
const SETUP_STDERR_WAIT: Duration = Duration::from_secs(1);

/// Bubblewrap's stderr after it has exited, bounded in size and time. Whatever arrived is
/// returned, also when the wait ran out (another process may hold the pipe open).
pub(super) async fn read_setup_stderr(stderr: Option<tokio::process::ChildStderr>) -> Vec<u8> {
    use tokio::io::AsyncReadExt;
    let Some(stderr) = stderr else {
        return Vec::new();
    };
    let mut bytes = Vec::new();
    let mut limited = stderr.take(SETUP_STDERR_LIMIT as u64);
    let _ = tokio::time::timeout(SETUP_STDERR_WAIT, limited.read_to_end(&mut bytes)).await;
    bytes
}

/// How a failed start of a single-profile run is reported (design 17.3). When bubblewrap has
/// already exited and said something, the launch failed in bubblewrap's own setup: the gate
/// stayed shut, so its stderr holds only bubblewrap's text, and the error is
/// `sandbox_unavailable` with it. Otherwise (still running, or silent) the error is unchanged.
pub(super) fn setup_failure(
    error: crate::core::WorkerError,
    bubblewrap_exited: bool,
    stderr: &[u8],
) -> crate::core::WorkerError {
    let text = String::from_utf8_lossy(stderr);
    let text = text.trim();
    if !bubblewrap_exited || text.is_empty() {
        return error;
    }
    crate::core::WorkerError::new(
        "sandbox_unavailable",
        format!("bubblewrap could not set up the sandbox: {text}"),
    )
}

/// Whether the end of a single-profile run is confirmed (design 15.1): bubblewrap was reaped
/// and, when the run has an init, the init has exited within `bound`. Nothing is waited for
/// when bubblewrap was not reaped: that run is unconfirmed anyway.
pub(super) async fn single_confirmed(
    reaped: bool,
    init: Option<&InitWatch>,
    bound: Duration,
) -> bool {
    if !reaped {
        return false;
    }
    match init {
        Some(init) => init.wait_gone(bound).await,
        None => true,
    }
}

/// The two pipes of a single-profile launch (Linux): the report of bubblewrap (`--info-fd`)
/// and the start gate (design 16.3). The payload does not start before the host writes the
/// gate script, which it does only after the stamps of the run are recorded. The gate's write
/// end is closed with the value, so a dropped future, a panic or a dead host leave the script
/// empty.
#[cfg(target_os = "linux")]
pub(super) struct SinglePipes {
    info_read: Option<std::os::fd::OwnedFd>,
    info_write: Option<std::os::fd::OwnedFd>,
    gate_read: Option<std::os::fd::OwnedFd>,
    gate_write: Option<std::os::fd::OwnedFd>,
}

#[cfg(target_os = "linux")]
impl SinglePipes {
    pub(super) fn new() -> std::io::Result<Self> {
        let (info_read, info_write) = super::linux_tree::info_pipe()?;
        let (gate_read, gate_write) = super::linux_tree::gate_pipe()?;
        Ok(Self {
            info_read: Some(info_read),
            info_write: Some(info_write),
            gate_read: Some(gate_read),
            gate_write: Some(gate_write),
        })
    }

    /// Descriptor number of the report's write end, inherited by bubblewrap.
    pub(super) fn info_fd(&self) -> Option<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        self.info_write.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// Descriptor number of the gate's read end, inherited by bubblewrap.
    pub(super) fn gate_fd(&self) -> Option<std::os::fd::RawFd> {
        use std::os::fd::AsRawFd;
        self.gate_read.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// The host keeps only its own ends once the child has been spawned.
    pub(super) fn close_child_ends(&mut self) {
        self.info_write = None;
        self.gate_read = None;
    }

    /// The report read end, once.
    pub(super) fn take_info(&mut self) -> Option<std::os::fd::OwnedFd> {
        self.info_read.take()
    }

    /// Writes the gate script and closes the gate: the payload starts.
    pub(super) fn open_gate(&mut self) -> std::io::Result<()> {
        match self.gate_write.take() {
            Some(write) => super::linux_tree::write_gate(write),
            None => Err(std::io::Error::other("the start gate is gone")),
        }
    }

    /// Closes the gate without the script: the shell reads an empty script and exits, the
    /// payload never runs, and a parked init ends by itself. Every path that does not open the
    /// gate calls this before it waits for anything.
    pub(super) fn close_gate(&mut self) {
        self.gate_write = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Child, Command, Stdio};

    fn spawn(script: &str) -> Child {
        Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    }

    fn watch_of(child: &Child) -> InitWatch {
        InitWatch::polling(ProcStamp::of(child.id() as i32).expect("a running child has a stamp"))
    }

    #[tokio::test]
    async fn confirmed_waits_for_the_init_to_exit() {
        // The init lives 400 ms past the reaping of bubblewrap: the run is not confirmed
        // before it has ended, and it is confirmed afterwards.
        let mut init = spawn("sleep 0.4");
        let watch = watch_of(&init);
        let started = std::time::Instant::now();
        assert!(!watch.gone(), "the init is still running");
        let waiter = tokio::task::spawn_blocking(move || init.wait().unwrap());
        assert!(single_confirmed(true, Some(&watch), Duration::from_secs(10)).await);
        assert!(
            started.elapsed() >= Duration::from_millis(350),
            "confirmed returned after {:?}, before the init exited",
            started.elapsed()
        );
        assert!(watch.gone());
        waiter.await.unwrap();
    }

    #[tokio::test]
    async fn an_init_that_stays_leaves_the_run_unconfirmed_after_the_bound() {
        let mut init = spawn("sleep 30");
        let watch = watch_of(&init);
        let started = std::time::Instant::now();
        assert!(!single_confirmed(true, Some(&watch), Duration::from_millis(150)).await);
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert!(started.elapsed() < Duration::from_secs(10));
        // Nothing is waited for when bubblewrap itself was not reaped.
        let started = std::time::Instant::now();
        assert!(!single_confirmed(false, Some(&watch), Duration::from_secs(10)).await);
        assert!(started.elapsed() < Duration::from_secs(2));
        // A run without an init is confirmed by the reaping alone.
        assert!(single_confirmed(true, None, Duration::from_secs(10)).await);
        init.kill().unwrap();
        init.wait().unwrap();
        assert!(watch.wait_gone(Duration::from_secs(10)).await);
    }

    #[tokio::test]
    async fn the_background_wait_ends_once_every_stamp_is_gone() {
        let first = spawn("sleep 0.3");
        let second = spawn("sleep 30");
        let second_pid = second.id() as i32;
        let stamps = vec![
            ProcStamp::of(first.id() as i32).unwrap(),
            ProcStamp::of(second_pid).unwrap(),
        ];
        // Reap both as soon as they end, so a zombie never counts as running.
        let reapers: Vec<_> = [first, second]
            .into_iter()
            .map(|mut child| std::thread::spawn(move || child.wait().unwrap()))
            .collect();
        let mut waiter = stamps_gone(stamps);
        // One stamp is gone, the other is not: the wait goes on.
        let pending = tokio::time::timeout(Duration::from_millis(700), &mut waiter).await;
        assert!(pending.is_err(), "ended while a process of the run lives");
        // SAFETY: a signal to a child this test started.
        assert_eq!(unsafe { libc::kill(second_pid, libc::SIGKILL) }, 0);
        tokio::time::timeout(Duration::from_secs(10), waiter)
            .await
            .expect("the wait did not end after the last process was gone");
        for reaper in reapers {
            reaper.join().unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_pidfd_watch_sees_the_exit_and_a_vanished_process_is_refused() {
        let mut init = spawn("sleep 0.3");
        let pid = init.id();
        let watch = InitWatch::open(pid, std::process::id()).unwrap();
        assert_eq!(watch.stamp().pid, pid as i32);
        assert!(!watch.gone());
        // Reaped or not, an exited init is gone for the pidfd.
        assert!(watch.wait_gone(Duration::from_secs(10)).await);
        init.wait().unwrap();
        // The pid no longer exists: no watch can be opened for it.
        let error = InitWatch::open(pid, std::process::id())
            .err()
            .expect("a vanished init");
        assert_eq!(error.code, "sandbox_review_store_unusable");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_process_that_is_not_a_child_of_bubblewrap_is_refused() {
        let mut other = spawn("sleep 30");
        // Its parent is this test process, not the pid that is named as bubblewrap.
        let error = InitWatch::open(other.id(), std::process::id() + 1)
            .err()
            .expect("a process with another parent");
        assert_eq!(error.code, "sandbox_review_store_unusable");
        assert!(error.message.contains("not a child of bubblewrap"));
        let right = InitWatch::open(other.id(), std::process::id()).unwrap();
        // The pidfd kills exactly that process.
        assert!(!right.gone());
        assert!(right.kill());
        assert!(right.wait_gone(Duration::from_secs(10)).await);
        other.wait().unwrap();
    }

    #[test]
    fn a_setup_failure_of_an_exited_bubblewrap_is_sandbox_unavailable_with_its_text() {
        use crate::core::WorkerError;
        let store = || WorkerError::new("sandbox_review_store_unusable", "already ended");
        let said = b"bwrap: setting up uid map: Permission denied\n";
        let error = setup_failure(store(), true, said);
        assert_eq!(error.code, "sandbox_unavailable");
        assert!(
            error
                .message
                .contains("bwrap: setting up uid map: Permission denied"),
            "{}",
            error.message
        );
        // Still running, or silent: nothing is known, the error stays as it was.
        for (exited, text) in [(false, &said[..]), (true, &b""[..]), (true, &b" \n"[..])] {
            let error = setup_failure(store(), exited, text);
            assert_eq!(error.code, "sandbox_review_store_unusable");
            assert_eq!(error.message, "already ended");
        }
    }

    #[tokio::test]
    async fn the_setup_stderr_is_bounded_in_size() {
        let mut child = tokio::process::Command::new("/bin/sh")
            .args(["-c", "yes x | head -c 20000 >&2"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let text = read_setup_stderr(child.stderr.take()).await;
        assert_eq!(text.len(), SETUP_STDERR_LIMIT);
        child.wait().await.unwrap();
        assert!(read_setup_stderr(None).await.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn dropping_a_pidfd_watch_kills_the_init() {
        use std::os::unix::process::ExitStatusExt;
        let mut init = spawn("sleep 30");
        let watch = InitWatch::open(init.id(), std::process::id()).unwrap();
        assert!(init.try_wait().unwrap().is_none(), "the init is running");
        drop(watch);
        let status = tokio::task::spawn_blocking(move || init.wait().unwrap());
        let status = tokio::time::timeout(Duration::from_secs(10), status)
            .await
            .expect("the init was not killed when its watch was dropped")
            .unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL), "{status:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_watch_without_a_pidfd_signals_nothing() {
        let mut other = spawn("sleep 30");
        let watch = watch_of(&other);
        assert!(!watch.kill(), "no pidfd, no signal");
        assert!(other.try_wait().unwrap().is_none(), "the process was hit");
        other.kill().unwrap();
        other.wait().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_gate_is_empty_until_the_script_is_written() {
        use std::io::Read;
        // Closed without the script: the reader sees an empty script.
        let (read, write) = super::super::linux_tree::gate_pipe().unwrap();
        let mut pipes = SinglePipes {
            info_read: None,
            info_write: None,
            gate_read: Some(read),
            gate_write: Some(write),
        };
        let mut file = std::fs::File::from(pipes.gate_read.take().unwrap());
        pipes.close_gate();
        let mut text = Vec::new();
        file.read_to_end(&mut text).unwrap();
        assert!(text.is_empty());
        assert!(pipes.open_gate().is_err(), "a closed gate cannot be opened");
        // Dropping the value closes the gate empty as well.
        let (read, write) = super::super::linux_tree::gate_pipe().unwrap();
        let pipes = SinglePipes {
            info_read: None,
            info_write: None,
            gate_read: None,
            gate_write: Some(write),
        };
        let mut file = std::fs::File::from(read);
        drop(pipes);
        let mut text = Vec::new();
        file.read_to_end(&mut text).unwrap();
        assert!(text.is_empty());
        // Opened: exactly the script, then EOF.
        let (read, write) = super::super::linux_tree::gate_pipe().unwrap();
        let mut pipes = SinglePipes {
            info_read: None,
            info_write: None,
            gate_read: None,
            gate_write: Some(write),
        };
        let mut file = std::fs::File::from(read);
        pipes.open_gate().unwrap();
        let mut text = Vec::new();
        file.read_to_end(&mut text).unwrap();
        assert_eq!(text, super::super::linux_tree::GATE_SCRIPT);
    }
}
