# macOS process-tree profile: design

Status: **approved, implemented** (revision 3: revision 2 was approved after an independent
design review; this revision records where the implementation deviates from it, see section
18). User documentation is in [macOS process-tree profile](macos-process-tree.md). This
document implements section 3 of
[the native child process plan](native-child-process-plan.md) and is the counterpart of the
Linux [`bubblewrap-tree`](linux-process-tree.md) profile and the Windows tree profile.

## 1. Goal and scope

`process.run` and `process.start` must be able to run `cargo test` with the real rustc, the
real Apple linker and SDK, and the test binaries Cargo builds in the workspace, inside one
Seatbelt boundary that every descendant inherits, with an owner that ends all descendants.
The resource limits are weaker than on Linux and Windows and are described honestly in
section 6.4: the process budget is per user, memory is sampled.

- New opt-in backend id `seatbelt-tree`, with its own `PROFILE_VERSION` (2 now; 1 before the `.werkworker` write deny).
- The single-process backend `seatbelt-single-process` (profile, `PROFILE_VERSION = 9`, fork
  ban, supervisor, limits, tests) stays unchanged and remains the default. Its descriptor
  changed once (version 7 to 8, `(deny process-info*)`, `(deny iokit-get-properties)`, `file-read-metadata` on `/dev/null`, see `docs/security.md`), so existing
  single-process approvals are asked for again once (section 12 explains how setup
  avoids changing its limits).
- Supported: Apple Silicon, macOS 15 or newer (Darwin 24+), the floor of the single-process
  mode.
- Not in scope: browser sessions (refused with `sandbox_unavailable` while the tree profile
  is selected, as on Linux), a Cargo cache between runs, VM isolation.

## 2. Evidence gathered before this design

Throwaway experiments in the session scratchpad on 2026-12-11, local Mac: macOS 26.6.2
(25G83), SDK 26.5, Xcode at `/Applications/Xcode.app`, rustup `stable-aarch64-apple-darwin`
(rustc 1.98.0). Nothing was installed and no system setting was touched; every process an
experiment started was confirmed gone with `pgrep`. E8–E11 were reproduced by the reviewer.

| # | Question | Observation |
| --- | --- | --- |
| E1 | Does a deny-default profile with `(allow process-fork)` keep its limits in children and grandchildren? | `sh` → child → grandchild ran; all inherited the profile. |
| E2 | Can the profile restrict the network to one loopback port passed as a parameter? | `(remote tcp (string-append "localhost:" (param "PORT")))` compiles. TCP to that port on 127.0.0.1 succeeded; another loopback port, UDP to the allowed port, a public IPv4 address and a DNS name failed (the public address was refused by Seatbelt before any packet left). **Correction, E8:** `localhost:PORT` also matches `[::1]:PORT`. |
| E3 | Can a host-side pipe hold the payload at a gate? | `sh` inside the sandbox read a line from an inherited pipe and only then continued. |
| E4 | Can the host recognise every process of one job, including detached ones? | Yes, with `sandbox_check` against two per-job files (section 6.2). A double-forked `setsid` descendant (ppid 1, own process group) was found; a second job and all other processes of the user were not matched. |
| E5 | Can the payload re-sandbox itself to hide? | No: a nested `sandbox-exec` failed with `sandbox_apply: Operation not permitted`. |
| E6 | Does a real `cargo test --offline` with linker and SDK work without network and without `mach-lookup`? | Yes, after granting read access to `/private/etc/ssl` (Cargo loads `openssl.cnf` even offline), the Xcode bundle `Contents` (the `/usr/bin/cc` shim reads `Info.plist` and `SharedFrameworks`) and the single file `/Library/Preferences/com.apple.dt.Xcode.plist` (licence acceptance). Result: `3 passed; 0 failed`, including a grandchild, a workspace write and a denied outside write. |
| E7 | Is `sandbox_check` safe after `fork` in a multithreaded host? | Not established (the routine lives in the dyld shared cache). Drives D2. |
| E8 | Is `[::1]:PORT` covered by the `localhost:PORT` rule? | Yes: a sandboxed client connected to an unsandboxed `::1` listener on that port. |
| E9 | Can the payload defeat a fingerprint file inside a directory it may write? | Yes: removing or replacing a writable canary turned the check from member (0) to non-member (1). With the files in a directory the profile cannot write and only `file-write-data` on the literal canary, `rm`/`mv` failed with `EPERM` and the check stayed at member. |
| E10 | What does `sandbox_check(pid, NULL)` return for a PID that does not exist? | 1, the same as "sandboxed". Existence must be checked separately. |
| E11 | Can a sandboxed process exec a setuid binary? | No: `/bin/ps`, `/usr/bin/top`, `/usr/bin/at` failed with `EPERM` (macOS 26; to be confirmed on macOS 15 in CI). |

These are feasibility observations, not acceptance results. The tests in section 11 are the
evidence that counts.

## 3. Architecture

```text
ww host (multithreaded, Tokio)
 ├─ net_proxy on 127.0.0.1:P and [::1]:P      (network runs only, host-owned)
 ├─ job guard: lease Arc, fingerprint dir, helper pid, fallback teardown
 └─ posix_spawn ─► helper copy (ww-macos-tree-supervisor, single-threaded, own session)
                     ├─ control pipe from the host (EOF = host loss), kqueue NOTE_EXIT on the host pid
                     └─ fork ─► final child: signals reset, limits, Mach checks,
                                 fd cleanup, fchdir(pinned cwd), setpgid
                                 └─ execve /usr/bin/sandbox-exec -p <seatbelt-tree> -D …
                                     └─ /bin/sh -c <gate> ww-gate <argv…>   (sandboxed, the helper's direct child)
                                         └─ exec -- payload (cargo) ─► rustc, cc, ld, tests …
```

1. The host prepares: validates toolchain, developer root, limits and paths (section 8);
   creates the host-only fingerprint directory (section 6.2) and the private directory; copies
   the helper into the fingerprint directory, hashes the copy; in a network run starts the
   proxy.
2. The host spawns the helper copy with `POSIX_SPAWN_CLOEXEC_DEFAULT`, `POSIX_SPAWN_SETSIGDEF`
   and `POSIX_SPAWN_SETSIGMASK`, passing exactly: stdin (job description), the control and
   report pipes, and the pinned workspace root and cwd descriptors. Arguments
   carry no secrets; the job description (paths, identities, limits, environment including the
   proxy token) is written to stdin and the pipe is closed.
   The description (`JobDescription`, unknown fields refused) carries the host PID, the
   `sandbox-exec` argument list, the environment, the workspace root and cwd paths **and their
   device/inode identities**, the limits, the canary, fence, job and private directory paths and the
   identities of the job directory, canary and fence as the host created them; the helper refuses
   a job when any identity differs (setup stage 2).
3. The helper forks the final child. It resets all signal dispositions and the mask (the Rust
   helper ignores `SIGPIPE`), applies the limits, runs the existing Mach checks
   (`verify_host_port`, `verify_system_task_access`, `scrub_inherited_mach`), `fchdir`s to the
   pinned cwd, closes every descriptor except stdio, the gate pipe (fd 3) and a CLOEXEC setup
   report pipe, calls `setpgid(0, 0)` and execs `sandbox-exec`. Setup failures go through the
   report pipe as in `macos.rs` (`setup_write`).
4. The gate process (`/bin/sh`) is sandboxed and blocks on fd 3 (section 5).
5. The host verifies the gate process from outside and only then opens the gate.
6. The helper supervises until the job ends, tears down (section 6.3) and writes its report as
   JSON lines (`ready`, then exactly one `done`). The host keeps the workspace lease until it has that report, or has completed its
   own fallback teardown (section 6.3).

## 4. The `seatbelt-tree` Seatbelt profile

A separate constant next to the single-process `PROFILE` (itself tightened in version 8 by `(deny process-info*)` and `(deny iokit-get-properties)`, see `docs/security.md`). All varying values are
`-D` parameters, never Scheme source or a shell string.

| Rule | Reason |
| --- | --- |
| `(deny default)` | As in the single-process profile. |
| `(deny mach-task-special-port-get)`, `(deny mach-task-special-port-set)` | Unchanged. |
| `(allow process-fork)`, `(allow process-exec)` | The tree; inherited across fork, posix_spawn and exec (E1). Setuid binaries cannot be executed (E11); the membership scan relies on that and a test checks it on every CI run. |
| `(allow signal (target same-sandbox))` | Cargo and test harnesses signal their own children. `same-sandbox` is per sandbox instance; a test proves that another job, the helper and the host cannot be signalled. |
| `(deny process-info*)` then `(allow process-info* (target same-sandbox))` | `waitpid` and `proc_pidinfo` of own children only; tested against another job, the helper and the host. The explicit `deny` is needed: under `(deny default)` alone `proc_pidinfo` and the numeric `kern.procargs2` / `kern.proc.pid` sysctls of any other process of the user still succeed (found by the boundary test on macOS 26.6; a later rule wins in SBPL, so the allow after the deny keeps own members readable). |
| `sysctl-read` for an explicit name list | The single-process list plus the names Cargo, rustc, cc and ld need, found from Seatbelt deny logs. Seatbelt filters sysctls by **name, not target PID**, so `kern.proc.*`, `kern.procargs`, `kern.procargs2` and `kern.proc.pid` are **never** added, whatever a tool asks for. A test reads `kern.procargs2` and `kern.proc.pid` of the host and the helper from inside and must fail. |
| `file-read* file-map-executable` on the single-process system paths, plus the subpath `/Library/Apple/System/Library/PrivateFrameworks`, `(param "TOOLCHAIN")`, `(param "DEVELOPER_ROOT")`, `/private/var/select` (target of `/bin/sh`), `/private/etc/ssl`, the literal `/Library/Preferences/com.apple.dt.Xcode.plist`, the workspace and the private directory | E6. `DEVELOPER_ROOT` is the bundle `Contents` directory for Xcode, or `/Library/Developer/CommandLineTools`. The `/Library/Apple/System/Library/PrivateFrameworks` subpath is there because Seatbelt checks the resolved path and some frameworks below `/System/Library` (MobileDevice and others) are symlinks into it; the `xcodebuild` of Xcode 16.4 loads MobileDevice during an `xcrun` lookup, and without the grant the lookup failed with exit status 72 (only this folder is granted, not the rest of `/Library/Apple/System/Library` and never `/Library/Apple`). |
| `file-read-metadata` on `/`, `/var`, `/tmp`, `/etc`, the literal `/dev/null` and the ancestors of the parameters | Path resolution, as in the single-process profile. `/dev/null` is needed because `cat f > /dev/null` and `cp f /dev/null` stat it (tested). |
| `file-write*` on the private directory and (when writable) the workspace | Build output in the workspace (`target/`), `CARGO_HOME` and `TMPDIR` in the private directory. |
| `(deny file-write-unlink (literal (param "WORKSPACE")))` | Unchanged from the single-process profile. |
| `(allow file-write-data (literal (param "CANARY")))` | Fingerprint (section 6.2). The canary lives in a host-only directory; no other write in that directory is allowed, and `.ww-fence` there is not writable at all. |
| `file-write-data` on `/dev/null`; `file-read-data` on `/dev/null`, `/dev/zero`, `/dev/random`, `/dev/urandom`, the literal `/` | As in the single-process profile. |
| `(allow network-outbound (remote tcp (string-append "localhost:" (param "PROXY_PORT"))))` | Network runs only. It matches `127.0.0.1:P` **and** `[::1]:P` (E8), so the proxy must hold both (section 7). Absent from offline runs. No `network-bind`, `network-inbound`, UDP or host unix-socket connect. |
| `(deny iokit-get-properties)` | Under `(deny default)` alone the IOKit registry stayed readable (`IOPlatformSerialNumber`, `IOPlatformUUID`: hardware identifiers of the host). The explicit deny closes it; `cargo test` with the real rustc, linker and SDK still works (tested). |
| No `mach-lookup`, no `ipc-posix-shm`, no `iokit-open` | Host IPC stays closed; E6 shows a real build needs none of them. |

## 5. Fail-closed start gate

Counterpart of the Linux gate script. The gate is
`/bin/sh -c 'IFS= read -r g <&3 && [ "$g" = go ] && exec 3<&- && exec -- "$@"' ww-gate <argv…>`
(`exec --`, because an option-like first payload argument would otherwise be taken as an `exec` option):
fixed text, hashed into the descriptor, no payload data in it.

- The read end of a pipe is fd 3 in the gate; the write end stays in the host.
- Before writing `go`, the host checks the gate process from outside: it exists (`kill(pid, 0)`
  and `proc_pidinfo` succeed, because `sandbox_check` returns 1 for a missing PID, E10), it is
  the helper's **direct child** (`pbi_ppid` of the gate is the helper, that of the helper is the
  host; the final child execs `sandbox-exec`, which execs the shell, so the PID stays), it is its
  own process group (`pbi_pgid` read from the kernel, not taken from the report), it is owned by the
  user, `sandbox_check(pid, NULL) == 1`, the fingerprint matches, the host itself does **not**
  match, the proxy holds both loopback listeners (network runs), and the helper's read-back
  `RLIMIT_NPROC` is plausible (above 0, at least the budget, at most the hard limit). The checks are
  retried every 10 ms for up to 10 s, because the profile applies only after the helper reported
  `ready`. The other limits (CPU, file size, descriptors, core) are set before `exec` and are not
  re-verified by the host: macOS has no call that reads them from another process.
- Any failure, cancellation, admission timeout (10 s, which covers the retries) or loss of the host closes the pipe
  empty: `read` fails, `sh` exits, the payload never starts. The helper tears down and reports
  `sandbox_unavailable` (`network_unavailable` when the network setup failed).
- Unit tests prove each path never runs the payload (marker file absent), as on Linux.

## 6. Lifecycle

### 6.1 Process group

The final child calls `setpgid(0, 0)` before exec, so the gate, the payload and all
non-detaching descendants share one group whose id is the final child's PID. The helper keeps
the final child **unreaped** (`waitid(… WNOWAIT)`, as `macos.rs` does) until teardown is
finished, so neither the PID nor the group id can be reused under `killpg`. `killpg(SIGKILL)`
is the first teardown step; it does not reach descendants that left the group (`setsid`,
double fork), which is what 6.2 is for.

### 6.2 Job membership: the fingerprint

macOS offers no unprivileged cgroup or Job Object. The job is identified by its Seatbelt
profile instead.

- Location: `<user temp dir>/werk_tree/<job id>/`, where the user temp dir comes from
  `confstr(_CS_DARWIN_USER_TEMP_DIR)`, not from `$TMPDIR`, so every host (CLI or SDK) uses the
  same place. Directory modes 0700, owned by the user.
- The job directory is **host-only**: the profile grants no write there except
  `file-write-data` on the literal `canary`. It contains `canary` (empty), `.ww-fence` (empty,
  not writable), the helper copy, and `owner.lock` (see 6.5). The private directory
  (`TMPDIR`, `CARGO_HOME`) is a separate sibling `werk_tree/<job id>.private/`.
- A PID is a member iff: it exists; its real and effective UID are the user's;
  `sandbox_check(pid, NULL) == 1`; `sandbox_check(pid, "file-write-data", PATH|NO_REPORT,
  canary) == 0`; and `… .ww-fence) == 1`.
- The helper records dev/inode of the job directory, `canary` and `.ww-fence` at start and
  re-checks them before every scan; a change ends the job with `cleanup_failed` instead of
  trusting a possibly blind scan.
- The host refuses a workspace that contains the `werk_tree` directory, and a toolchain,
  developer root or helper inside a workspace or a private directory (section 8).

An unsandboxed process passes both writes and is excluded by the first check; another sandbox
that may write broadly is excluded by the fence; another job has a different canary path. The
payload can neither drop its profile (E5) nor remove or replace the canary (E9).

`sandbox_check` is a private SPI of `libsystem_sandbox`. It is resolved once; a self-test at
every gate verifies that the gate matches and the host does not. If the symbol is missing or
the self-test fails, the profile is unavailable (`sandbox_unavailable`), never silently
weaker.

### 6.3 Teardown

The helper runs it on every end: regular exit, start failure, timeout, cancellation (host
closes or writes the control pipe), host loss (control pipe EOF together with a changed parent
or a kqueue `NOTE_EXIT` of the host within 150 ms; there is no separate lifeline pipe).

1. `killpg(pgid, SIGKILL)`.
2. Loop every 20 ms, up to 5 s: list the user's PIDs (`proc_listpids(PROC_UID_ONLY)`); for each
   member send `SIGSTOP`, re-check membership and `p_uniqueid`, then `SIGKILL` (`SIGCONT` if it
   no longer matches); reap direct children.
3. Success when two consecutive scans find no member; otherwise `cleanup_failed`, as on Linux,
   and the workspace lease is kept.
4. Reap the final child, remove the private directory and the job directory (literal paths of
   this job only), write the report.

**Helper loss.** If the report pipe reaches EOF without a complete report (helper killed or
crashed), the host runs the same steps itself on a blocking thread (it is a normal thread, not
post-fork, so E7 does not apply), keeps the lease until two empty scans, and otherwise reports
`cleanup_failed`. A test kills the helper with `SIGKILL` during a run with a detached
descendant.

The host's steps are the fingerprint scan only (stop, re-check membership and `p_uniqueid`,
kill or continue). The host never calls `killpg`: it no longer owns the unreaped final child,
so the group id could have been recycled, and the scan reaches every member anyway. Before
every host scan and before the directories are removed the host re-checks the identity of the
job directory, canary and fence (`JobDir::verify_identity`); a replaced file leaves the job
unconfirmed (lease kept, nothing deleted). A job directory that is simply gone (the helper
removed it after its confirmed teardown) is not a mismatch. If the retry thread cannot be
started the work runs on the calling thread, and a job that cannot be confirmed within the
retry period keeps its lease for the life of the process (with a log line) instead of
releasing it.

**Dropped future.** The job guard owns the lease `Arc`, the helper PID and the fingerprint
directory. Its `Drop` closes the control pipe (the helper tears down) and moves a thread that
waits for the report, falls back to the host teardown on EOF, and only then releases the lease
and removes the directories, the pattern of `Supervised::drop` in `macos.rs`. `run_observed`
passes the lease to the macOS tree path as it already does for the Windows tree.

### 6.4 Limits

| Limit | Mechanism | Honest boundary |
| --- | --- | --- |
| Processes | In the final child (not the helper), immediately before `setrlimit`: count the user's processes with `proc_listpids(PROC_RUID_ONLY)` and set `RLIMIT_NPROC` cur = max = count - 1 + `limits.processes` (the count includes the payload root, which counts against the budget), clamped to the hard limit; read back with `getrlimit` (the kernel may clamp the soft limit further) and reported in `ready.nproc_limit` with the count in `ready.nproc_baseline` (the host refuses the gate when the headroom is below the budget, D27); inherited. Additionally the helper ends the job with `limit: process` when a scan finds more live members than `limits.processes` (D26) | Charged to the real user ID: it counts **all** processes of the user, not the job. Other processes of the user that start shrink the job's budget; ones that end enlarge it. Threads are not counted (Linux counts tasks). `kern.maxprocperuid` caps it further. A fork over the limit fails with `EAGAIN` at creation. **This deviates from the plan's per-job budget and needs your sign-off.** |
| Memory | The helper sums `phys_footprint` (`proc_pid_rusage`) of all members every 250 ms (every 50 ms above 75 % of the limit, D29) and ends the job when it exceeds `memory_bytes` (`limit: memory`) | Sampled, not kernel-enforced: a spike between samples is possible. `RLIMIT_AS` is not set in the tree profile, because Darwin reserves large address ranges and compilers fail (Linux made the same choice). |
| CPU, file size, open files, core | `RLIMIT_CPU` (`cpu_seconds`), `RLIMIT_FSIZE` 1 GiB, `RLIMIT_NOFILE` 1024, `RLIMIT_CORE` 0, per process | As on Linux. |
| Wall time | Helper timeout, then teardown | — |

Observations: `total_processes` is the peak member count from the helper's scans, which run
every 100 ms during the job; a very short job may report fewer than really existed (never
more).

`ww sandbox setup` writes coding limits when none are saved: 300 s, 8 GiB, 600 s CPU,
**128 processes**, 1 MiB output (D6). They apply only to the tree profile (section 12).

### 6.5 Workspace binding and orphaned jobs

- The tree uses the single-process binding unchanged: the host passes the pinned root and cwd
  descriptors and their identities; the final child `fchdir`s to the pinned cwd; the helper
  checks root and cwd identity every 10 ms and ends the job with `workspace_conflict` on a
  change; the profile keeps `(deny file-write-unlink (literal WORKSPACE))`. The descriptor's
  `workspace_binding` and `requires_trusted_external_workspace_renames: true` say so.
- `owner.lock`: the helper holds an exclusive `flock` on it for its whole life and writes its
  PID and `p_uniqueid` into it. A job directory whose lock can be taken has no live helper and
  is an orphan; one whose lock is held belongs to a live job of some host and is never touched.
  `ww sandbox status` lists orphans and any processes still matching their fingerprint;
  `ww sandbox remove` ends those processes and deletes those directories only after
  confirmation, by literal path.
- `workspace.id`: the host writes the workspace identity (canonical path, device and inode of
  the workspace root) into the job directory before the helper starts (D30). A later tree run
  refuses a workspace that an orphan with live members still names.

## 7. Network

Offline by default: no network rule in the profile, `CARGO_NET_OFFLINE=true`.

With approved hosts: the host starts the proxy through `net_proxy` with an ephemeral port
bound on **both** `127.0.0.1` and `[::1]` (the existing dual-stack bind,
`net_proxy/server.rs:378-384`), and fails closed with `network_unavailable` if either address
cannot be bound, so no other local process can take `[::1]:P` and receive a direct
connection. The port goes into the profile as `PROXY_PORT`; the gate opens only after both
listeners are up.

- Environment exactly as on Linux (`HTTPS_PROXY`, `HTTP_PROXY`, lower-case variants,
  `PIP_PROXY`, empty `NO_PROXY`, `GIT_*`, `PIP_DISABLE_PIP_VERSION_CHECK`), with
  `SSL_CERT_FILE`/`GIT_SSL_CAINFO`/`CARGO_HTTP_CAINFO` = `/private/etc/ssl/cert.pem` after the
  Linux-equivalent ownership checks (root-owned, not writable by group or others, inside
  `/private/etc/ssl` after resolving links). If the check fails, the run does not start and
  ends with `sandbox_network_ca_missing` (superseded: this section first said the run goes ahead
  offline with the note `net_unavailable`; design record [3.8](network-approvals-design.md) replaced
  that with one failure rule on every platform, and the note no longer exists).
- Cargo online only when `index.crates.io:443` and `static.crates.io:443` are both approved
  (`CARGO_HTTP_PROXY`, no `CARGO_NET_OFFLINE`), the existing `cargo_online` rule.
- Token path: host → helper stdin → `execve` environment. Never in an argv, a log, a receipt
  or the descriptor. **Output redaction (new, shared):** the runtime replaces the token in
  stdout, stderr and live output with `<redacted>` before anything reaches the tool result,
  the session store or the provider, for every run that has a proxy token (this also closes
  the same gap on Linux). An e2e check searches output, receipts and the session store for the
  token.
- Same-user processes can read process environments on macOS as on Linux; the loopback port is
  reachable by every local user, and the 256-bit token with constant-time comparison is the
  protection. Both are documented.
- Direct IPv4/IPv6 TCP, UDP and DNS fail (E2; `mDNSResponder` is unreachable without
  `mach-lookup`). The tests prove it from a probe built in the workspace, including
  `[::1]:PORT`, which must reach only the proxy (`407` without credentials).

## 8. Toolchain, linker, SDK and helper

- Host config entry `macos_process_tree` (section 12): `toolchain` (directory with
  `bin/cargo`, `bin/rustc`), `developer_dir` (as `xcode-select -p` prints it) and optional
  `supervisor` (helper path; default: next to the running executable).
- Validation on every launch: regular files, no links in the checked components, owned by the
  user or root, not writable by group or others (toolchain, developer root, helper).
  **Refused** when any of them lies inside the workspace, a private directory or the
  `werk_tree` directory, or when the workspace lies inside one of them (Linux has the same
  overlap rule, `linux_tree.rs:219-224`).
- Helper integrity: the host copies the helper into the job directory (0700, host-only),
  hashes the copy and spawns exactly that copy. There is no `fexecve` on macOS; this closes the
  window between hashing and spawning. The descriptor carries the hash of the configured
  helper, which the copy must equal.
- Toolchain digests (`cargo`, `rustc`) are checked when the approval is prepared and again
  before dispatch, as on Linux; a toolchain owned by the user can be changed in between. This
  is documented with the advice to keep it writable only by the user.
- The environment sets `DEVELOPER_DIR` and `SDKROOT` explicitly, so neither `xcode-select`
  state nor `xcrun` lookups outside the granted paths matter.
  `PATH=<toolchain>/bin:/usr/bin:/bin`; `HOME`, `TMPDIR`, `CARGO_HOME` in the private directory.
- `ww sandbox setup` resolves `xcode-select -p` and `xcrun --show-sdk-path` once (outside any
  sandbox) and proposes the rustup default toolchain (read from `settings.toml`, rustup is
  never run).

## 9. Descriptor and IPC boundary

- Only stdio and the gate pipe reach the sandbox (the existing `close_except` enumeration in
  the final child); the gate closes fd 3 before exec. A test checks that a grandchild sees
  exactly 0, 1 and 2.
- Residual window: macOS has no `pipe2(O_CLOEXEC)`, so the helper's pipes are created with
  `pipe` and then duplicated with `F_DUPFD_CLOEXEC`; a foreign `Command::spawn` in another host
  thread between those two calls could pass a raw pipe end on. There is no process-wide spawn
  lock in the codebase and none is added for foreign spawns; no pipe carries a secret.
- Mach: the final child runs the existing three checks; descendants inherit the cleared slots.
  A test checks from a grandchild that bootstrap lookups fail and the special ports are empty.

## 10. Approval descriptor

`seatbelt-tree` descriptor, version 2 (version 1 before the `.werkworker` write deny): `backend`, `version`, `launcher` and its SHA-256,
`profile_sha256` (of the profile template), `gate_sha256`, `supervisor` path and SHA-256,
`toolchain` (canonical) with `cargo`/`rustc` SHA-256, `developer_root`, `sdk_root`,
`workspace_binding` and `requires_trusted_external_workspace_renames` (as in the
single-process mode), `task_access_exception` (as in the single-process mode),
`membership: "seatbelt-fingerprint (host-only canary and fence)"`,
`process_budget: "RLIMIT_NPROC per real user: baseline + limit, headroom checked; sampled per-job member count"`,
`memory: "sampled phys_footprint, 250 ms (50 ms above 75 % of the limit)"`, `descendants: "helper: killpg, then fingerprint
scan until two empty scans; host fallback: fingerprint scan only"`, `host_exit_cleanup: true`, `helper_loss_cleanup: "host fallback scan"`,
`network: false` or `network_proxy {hosts, listener: "host-owned 127.0.0.1 and [::1], ephemeral
port", cargo}` with `network: "proxy"` and `hosts_digest` (a digest of the exact approved host set, so
a changed set asks again), `output_redaction: "proxy token"`, `resource_limits`.

It enters the approval hash through the existing `execution_description`. The new
`NativeSandboxConfig` field is `skip_serializing_if = "Option::is_none"`, so the serialized
`native_configuration` of every existing configuration, and the golden test at
`runtime.rs:2200-2208`, stay unchanged. The single-process, Linux and Windows descriptors are
unchanged; `docs/security.md` gets a section for the new profile and a note on output
redaction, not a descriptor change note.

## 11. Tests

All new suites are serial (one global lock) and fail instead of skipping when
`REQUIRE_MACOS_TREE=1`.

**Library unit tests** (`runtime::macos_tree::`): profile compiles with `sandbox-exec`; gate
(empty gate, written gate, host loss while parked: payload marker absent each time);
fingerprint (member found; host, missing PID and another job not found; detached `setsid`
child found; canary tampering attempts fail with `EPERM`; changed canary identity gives
`cleanup_failed`); limit planning; token never in argv; redaction of the token in split
output chunks.

**Integration** `tests/macos_process_tree.rs`:

| Acceptance or constraint | Tests |
| --- | --- |
| Process tree | `cargo test --offline` in a fresh crate with a grandchild, using the real toolchain, linker and SDK. |
| Permissions | Workspace write succeeds; writes outside, to `$HOME`, to the host temp dir fail; host files unchanged (hash before/after); read-only workspace mode. |
| Boundaries across fork/posix_spawn/exec | A probe built in the workspace checks file, network, descriptor and Mach limits in the root, a forked child, a `posix_spawn`ed child and an exec'd grandchild; `kern.procargs2` and `kern.proc.pid` of host and helper unreadable; setuid exec fails; signals and process info to another job, the helper and the host fail. |
| Network | Offline run fails every route; proxy `407` without and success with credentials; denied host `403`; direct IPv4, IPv6, UDP and DNS fail; `[::1]:PORT` reaches only the proxy; Cargo environment follows the crates hosts; two concurrent runs; cleanup on cancel; the token appears in no output. |
| Process budget | With the baseline held steady by the test, forking past `limits.processes` fails with `EAGAIN` at creation; the test tolerates a small, logged drift and fails if the creation-time rejection is never observed. |
| Lifecycle | Regular end, start failure (bad toolchain, missing helper), timeout, cancel, dropped future, killed host, killed helper (SIGKILL) with a detached descendant: no member and no helper left, directories gone, workspace assignable again. Workspace rename during a run gives `workspace_conflict`. |
| Orphans | `ww sandbox status` lists an orphaned job directory; `remove` never touches the directory of a live job running at the same time. |
| Descriptor | Names `seatbelt-tree`; the single-process descriptor and `native_configuration` equal stored golden values; saved tree limits do not change single-process runs. |
| Cleanup | `ww sandbox remove` leaves no file and no folder it created. |

The existing `tests/macos_process.rs` and `runtime::macos::` tests stay unchanged and must
pass.

**End to end** `scripts/macos-tree-e2e.py` after the Linux pattern: temporary workspace and
private `XDG_CONFIG_HOME`, scripted `process.run cargo test [--offline]`, receipt checks
(`backend == "seatbelt-tree"`, exit zero, `total_processes >= 3` from 100 ms scans of a
multi-second build, `cleanup_confirmed`), token search in output, receipt and session store;
with `--network` the pinned `itoa = "=1.0.11"` and `allowed_connections >= 1`, the `rust` hosts approved
in the user host list of the private configuration folder (superseded: an earlier revision used
`net.proxy` grants of a `--grants` file); in `finally`
revoke the hosts (`ww sandbox net revoke --global`, then `ww data purge --kind network-hosts --orphaned`),
remove its temporary folders and verify that no job process, no `werk_tree`
entry of its own and no listener is left.

**CI**: a step "Test the macOS process-tree profile" in the existing macOS job with
`REQUIRE_MACOS_TREE=1`: build `ww` and the helper, the integration suite, the library tests,
the e2e script once without and once with `--network`.

## 12. Host configuration and CLI

- `native_host_config::default_path()` also returns `~/.config/werkworker/native-sandbox.json`
  (or `$XDG_CONFIG_HOME/…`) on macOS, the root `config.json` already uses there. Same trust
  checks.
- `HostConfig` gains `macos_process_tree` and the two existing top-level acceptance keys
  `macos_path_based_workspace` and `macos_system_task_access`, with the same names and meaning
  as in `docs/cross-platform-sandbox.md`. There is exactly one copy: the top-level keys. The
  tree profile requires both to be `true`; setup states them explicitly and writes them only
  with `--yes`.
- **Limits on macOS:** `process_limits` from the host file apply on macOS only when the tree
  profile is selected. Single-process runs keep the limits they had (`--process-limits` or the
  built-in defaults), so their `RLIMIT_AS`, timeout and descriptor do not change after setup.
  A test proves it.
- `ww sandbox setup [--toolchain DIR] [--developer-dir DIR] [--yes] [--dry-run [--json]]`,
  `ww sandbox status [--json]`, `ww sandbox remove [--yes] [--dry-run] [--json]` and
  `ww sandbox doctor` behave as on Linux. Doctor runs `cargo --version` through the full tree
  launch.
- `ww sandbox list` and `ww data list` show the file as `host-config` with a macOS line.
- Output of the `ww sandbox` commands is plain text, as for Linux: the CLI has no colour helpers
  (colours exist only in the TUI), so no colour is added (D25).

## 13. What is stored

| Item | Where | Lifetime | List / dry run / delete |
| --- | --- | --- | --- |
| Host config entries | `~/.config/werkworker/native-sandbox.json` | Until `ww sandbox remove` | `ww sandbox status`, `ww data list`; `remove --dry-run`; `remove` |
| Job and private directories, helper copy | `<user temp dir>/werk_tree/<job id>` and `<job id>.private` | One job; removed by teardown | Orphans listed by `status`; removed by `remove` after confirmation (lock-protected) |
| Proxy listeners | 127.0.0.1 and [::1], ephemeral port | One run | Closed by teardown; tests assert no listener left |

Nothing else: no launch agents, no profiles, no system settings, no accounts.

## 14. Local Mac versus CI

| Aspect | Local | CI |
| --- | --- | --- |
| Runner | macOS 26.6.2 | The job named `native (macos-14, …)` runs on `macos-15` (`.github/workflows/ci.yml:28-30`); Darwin 24 meets the floor. The label stays (D9). |
| Developer directory | `/Applications/Xcode.app` | A versioned `/Applications/Xcode_*.app`; ownership and licence state differ. |
| SIP | Enabled | Relaxed on hosted runners. |
| Process count of the user | Hundreds of GUI processes | Few; the `RLIMIT_NPROC` baseline differs a lot. |
| Seatbelt | macOS 26 | macOS 15: sysctl names, setuid exec denial (E11) and `same-sandbox` behaviour are exercised by tests there. |
| Real internet | Only after your explicit approval | `--network` runs in CI. |

## 15. Decisions

| # | Decision | Reason | Cost if wrong |
| --- | --- | --- | --- |
| D1 | Membership via a Seatbelt fingerprint in a host-only directory (`sandbox_check`, canary + fence) | Only unprivileged way found that catches detached descendants (E4, E5, E9) | Private SPI: if Apple changes it, the profile becomes unavailable (fails closed, never weaker). |
| D2 | Separate helper binary `ww-macos-tree-supervisor`, spawned as a per-job copy | Post-fork safety of `sandbox_check` in a multithreaded host is not shown (E7); a fresh helper is single-threaded; Windows already ships helpers | One more binary to build, package, install, uninstall and hash; SDK hosts name its path. |
| D3 | Gate as a fixed `sh` script on fd 3, verified from outside before opening | Mirrors Linux; no werkWorker code in the sandbox; the host sees the applied sandbox before the payload exists | `/bin/sh` variant differences, covered by tests. |
| D4 | `RLIMIT_NPROC = baseline + limit` per real user | The only creation-time process limit without root | Not per job (plan deviation, your sign-off needed). |
| D5 | Memory as sampled `phys_footprint`, no `RLIMIT_AS` | `RLIMIT_AS` breaks compilers; Linux made the same choice | Not kernel-enforced. |
| D6 | Setup default of 128 processes | Processes, not threads, are counted; parallel builds on 10–16 cores need more than 64 | Weaker fork-bomb bound, or too low for large builds (editable). |
| D7 | Read access to the Xcode bundle `Contents`, the licence plist and `/private/etc/ssl` | Needed by the `cc` shim and Cargo (E6) | More readable public files than strictly the linker. |
| D8 | The two existing acceptances as top-level keys of the host file, one copy | Same binding and Mach exception as the single-process mode; no duplicate truth | A user who sets them for the tree also enables them for single-process runs from that file (same meaning, explicit opt-in). |
| D9 | Leave the CI label `macos-14` unchanged | Renaming can break required checks | Misleading label remains. |
| D10 | Redact the proxy token from all output in the shared runtime path | Owner constraint "never in an output"; closes the same gap on Linux | A legitimate output containing the exact random token gets altered (practically impossible). |
| D11 | Proxy bound on both loopback families, fail closed otherwise | The Seatbelt rule cannot express IPv4-only loopback (E8) | A host without IPv6 loopback has no network runs (offline still works). |
| D12 | Saved `process_limits` apply on macOS only to the tree profile | Keeps the single-process descriptor and limits unchanged | Users must pass `--process-limits` for single-process limits, as today. |

## 16. Open risks to settle during implementation

- Online TLS: which TLS stack Cargo uses for downloads through the proxy and whether it needs
  `trustd` (`mach-lookup`). If it does, the run stays offline and the design comes back to
  you; no IPC is opened silently. Only CI or an approved local `--network` run can show it.
- `sysctl` names needed by the toolchain on macOS 15 versus 26 (never the PID-agnostic ones in
  section 4).
- E11 and `same-sandbox` scoping on macOS 15.

## 17. Work breakdown for the plan

1. Profile constant, gate, fingerprint, limit planning and token redaction as pure functions
   with unit tests.
2. Helper binary: job intake, final child (reusing the Mach checks and `close_except`),
   supervision, workspace monitor, teardown, report.
3. Host side: `macos_tree::prepare/run`, job guard with lease and fallback teardown, gate
   verification, dual-stack proxy, receipt; dispatch in `runtime.rs`, `sandbox_contract.rs`,
   `observability.rs` backend list.
4. Host config and CLI: `default_path` on macOS, limit scoping, setup/status/remove/doctor,
   orphans, data list.
5. Packaging: build, release archive, installer and uninstaller handle the helper.
6. Integration tests, e2e script, CI step.
7. Documentation: `docs/macos-process-tree.md`, plan status table, `docs/security.md`,
   `docs/cross-platform-sandbox.md`, CLI reference.

## 18. Implementation notes and decisions that changed behaviour

Deviations of the implementation from revision 2 of this design (the sections above were updated
in place; this list is the summary):

- The helper reports as **JSON lines** on the report pipe, not a fixed-size record: `ready`
  (`gate_pid`, `pgid`, `nproc_limit`, `nproc_baseline`) and exactly one last `done` (`reason`, `cause`, `status`,
  `setup`, `peak_processes`, `limit`, `cleanup_confirmed`, `dirs_removed`). The helper is a fresh
  single-threaded process and may allocate. A truncated `done` is ignored; EOF without `done` is
  helper loss and starts the host teardown.
- `RLIMIT_NPROC` is counted **in the final child**, clamped to the hard limit and read back; the
  kernel may clamp further (`kern.maxprocperuid`).
- There is no lifeline pipe: it is merged into the control pipe. Host loss is control EOF together
  with a changed parent or `NOTE_EXIT` of the host within 150 ms; a control byte, or EOF while the
  host lives, is a cancellation.
- The gate uses `exec --`. The gate process is the helper's direct child and is checked with
  `pbi_ppid` and `pbi_pgid`; the check is retried for up to 10 s.
- The host never calls `killpg`; only the helper does. The host fallback is the fingerprint scan
  (decision D14 below).
- The helper removes the private and the job directory after a confirmed teardown (not after a
  refusal), by literal path and with identity checks. The host always removes what is left.
- `JobDescription` carries the identities of the workspace root and cwd and of the job directory,
  canary and fence.
- A failure of the helper's own event wait (`kevent`) during supervision ends the job with reason
  `supervision_failed`; the cleanup still runs and may be confirmed. The host maps it to
  `sandbox_unavailable` ("The macOS tree helper's supervision failed; the job was ended").
- The host does not wait for `done` forever: at most `timeout_ms` plus the teardown limit plus a
  margin (10 s in all) after the gate opened. After that it closes the control pipe, waits a
  bounded time for `done`, reaps or kills the helper and takes the fingerprint-scan fallback.
- An unconfirmed cleanup is reported as `cleanup_failed` with the original reason in `cause`
  (`scan_failed` where a scan failed during supervision); a memory limit is reason `exit` with
  `limit: memory`.
- The test facade is behind the `test-support` feature, enabled through a self dev-dependency
  (one extra line in `Cargo.lock`); no unsafe API is public in release builds.

Decisions made during the implementation that change what a user sees:

| # | Decision | Reason | Cost if wrong |
| --- | --- | --- | --- |
| D13 | Gate runs `exec -- "$@"` | An option-like first payload argument would be taken as an `exec` option | None |
| D14 | No host-side `killpg`; the host's teardown is the fingerprint scan only | A possibly recycled process group id could hit a foreign group of the user | A member the scan misses is reported as unconfirmed cleanup (fail-safe: lease kept) |
| D15 | An unconfirmed cleanup is `cleanup_failed` and keeps the workspace lease; the host retries every second for 10 minutes and then keeps the lease for the life of the process | Releasing the lease while something may still run in the workspace is worse | The workspace stays unusable until the host exits |
| D16 | `ww sandbox setup` always needs `--yes` to write; its self-check failure does not change the exit status (0, as on Linux) | Consistency with Linux; setup also writes the two acceptances | A script can miss a failed self-check; the text says `Self-check failed` |
| D17 | The host file is now read on macOS and stays fail-closed: a foreign-platform tree section or a host file that fails the trust checks aborts native runs | Same trust model as Linux | A user with synced dotfiles sees failures until the file is fixed or both `--native-sandbox-config` and `--process-limits` are passed |
| D18 | `ww sandbox remove` also clears both acceptances; saved limits are removed only when equal to the ones setup writes | A removed setup must leave no opt-in behind; edited limits are the user's | Single-process mode needs the acceptances passed again (fails closed) |
| D19 | Orphan removal (`ww sandbox remove`, `ww tmp purge`) deletes only entries named like a job (id pattern) with a takeable lock, ends matching processes by stop/re-check/kill (never a group), and deletes nothing when the membership function is missing, a scan fails or a process survives; a directory without fingerprint files is deleted with a note | A live job must never be touched; a directory without fingerprint cannot be scanned | A leftover directory stays until the blocker is gone |
| D20 | Output redaction covers the token and `base64("run:" + token)` only, in the shared drain of Linux tree and macOS tree (superseded: Windows network runs are redacted too, with the same redactor) | Accidental printing is the realistic case | A re-encoding payload can still print its token |
| D21 | Single-process profile: `(deny process-info*)` before the self allow, version 7 to 8 | Measured leak of `proc_pidinfo`, `kern.procargs2` and `kern.proc.pid` of other processes | Existing single-process approvals are asked for again once |
| D22 | `(deny iokit-get-properties)` in both profiles; `file-read-metadata` on the literal `/dev/null` in the tree profile | The registry exposed the hardware serial number and UUID; `cat f > /dev/null` needs the metadata | A toolchain needing the registry would be reverted and reported; none was found |
| D23 | The single-process supervisor removes its private temporary directory on every exit path (`rmdir` before each `_exit`); the directory is created right before the fork and only removed if this run created it | A host killed at that moment left `werk_process_*` behind (measured) | An empty directory can still remain if the host dies between creation and fork; `ww tmp purge` clears it |
| D24 | Homebrew Rust is not supported; a rustup toolchain is required. Other Homebrew tools can be allowed with `--toolchain-dir /opt/homebrew/bin` and the other Homebrew subdirectories (D31, D-impl-38) | The Homebrew `cargo` needs `/opt/homebrew/opt/sqlite` through dyld, which the profile denies | Users must install a rustup toolchain |
| D25 | Output of the `ww sandbox` commands is plain text without colours | The CLI has no colour helpers; colours exist only in the TUI | A separate task for all platforms |
| D26 | Per-job process budget in the helper (the budget counts the payload root like Linux `pids.max`; `RLIMIT_NPROC` = baseline - 1 + budget, so the kernel refuses the (budget + 1)-th member at creation, D36; the sampled `> budget` check is the backstop): at every member scan more than `limits.processes` live members end the job (`reason` `exit`, `limit: "process"`, teardown as for memory). `RLIMIT_NPROC` stays the hard per-user ceiling, but only an approximate per-job one: the kernel's per-user count differs from `proc_listpids` by a host-dependent offset (about 12 looser on the dev machine), so the sampled check is the exact per-job bound (D-impl-36) | `RLIMIT_NPROC` counts the whole user, so the job's own budget was never enforced per job; the helper already scans the members | Sampled: a burst between two scans (100 ms) can exceed the budget; the kernel ceiling is the only hard bound |
| D27 | `ready` also carries `nproc_baseline` (the user's process count at the application of `RLIMIT_NPROC`). The host never opens the gate and fails with `sandbox_unavailable` when `nproc_limit - (nproc_baseline - 1) < limits.processes`; the message names the effective budget and the cause | Near `kern.maxprocperuid` (or the hard limit) the applied limit is clamped and the job gets less budget than it asked for, silently | A user with many processes cannot run until some end or `limits.processes` is lowered; the check uses a count that can be stale by the time the payload starts |
| D28 | `limit: "cpu"` is reported when the final child's wait status is `SIGXCPU` (`RLIMIT_CPU`) and the job simply exited. Descendants are not covered | The gate `exec`s the payload, so the final child is the payload root and its wait status is the only one the helper can observe; a descendant's status goes to its own parent | A descendant killed by `SIGXCPU` shows only as a non-zero exit of whatever waited for it |
| D29 | Memory sampling every 250 ms, every 50 ms while the last footprint is above 75 % of the limit (pure function `memory_interval`) | A fast allocator near the limit overshoots less; the cost is paid only when close to the limit | A jump from below 75 % to far above the limit between two 250 ms samples is still missed |
| D30 | Workspace lock after a double loss: the host records `workspace.id` (canonical path, dev/ino of the workspace root) in the job directory before starting the helper; every tree run first scans orphaned job directories of the user and refuses with `cleanup_required` when one names the same workspace (dev/ino) and has live members (a failing scan blocks too). Orphans without live members, of other workspaces or without a record do not block | The workspace lease lives in the host process and is gone with it, so a surviving payload could write while a new run starts | Matching is by device and inode, so a workspace that was replaced by another directory at the same path is not blocked; an orphan of an older version has no record and does not block; the scan adds one process listing per run; a single loss is not covered while the helper is still alive: it holds `owner.lock` during teardown, and a teardown that then fails leaves an orphan only after a new run may already have started; two separate `ww` processes in the same workspace are not coordinated by this check; nested workspaces are not detected (the match is by root device/inode only) |
| D31 | Opt-in toolchain directories: top-level host-file key `macos_toolchain_dirs` (also `NativeSandboxConfig.macos_toolchain_dirs`, skipped when empty), set by `ww sandbox setup --toolchain-dir` (repeatable, replaces the saved list), shown by `status`, cleared by `remove`. Each directory gets `file-read*`, `file-map-executable` and metadata of its ancestors (no `process-exec`: the profile allows exec globally, so a tool outside the grants fails because it cannot be read or mapped) in the tree profile only. The validated canonical, sorted list is part of the approval descriptor (`toolchain_dirs`, absent when empty) | Tools such as Homebrew's live outside the toolchain and developer root and cannot run otherwise; the widening must be explicit, tied to the approval and fail closed | The directories are not required to be root- or user-owned (Homebrew is group-writable): whoever can change them changes what runs. A list that becomes invalid (directory removed) makes the host file unusable until it is fixed or removed |
| D32 | Validation (`runtime::toolchain_dirs`) at setup, at every host file load and at every launch is an **allowlist** (D-impl-37): absolute, exists, directory, UTF-8, canonicalized, then equal to or below `/opt`, `/usr/local`, `/nix`, `/Applications`, `/Library/Developer` or `/Library/Java` (component-wise `Path::starts_with`); explicitly refused even if the allowlist is edited later: `/System/Volumes`, `/.nofollow`, `/.resolve`, `/.vol`, `/Users`, `/private/var`, `/private/tmp`, `/Volumes`; nothing inside or above the home directory from `$HOME` and from `getpwuid_r(geteuid())` (canonical comparison); at most 16; at launch also not overlapping the workspace or the job directory area (setup checks the job area too). `parameter_path` refuses volume-alias paths for every `-D` value as a second line of defence. Tests inject roots through `allow_root_for_tests` / `validate_with_roots` (feature `test-support`); production uses the fixed list. The list is all-or-nothing. A new `--toolchain-dir` list at setup replaces an invalid saved one (it is loaded unvalidated) | A denylist of secret folders missed `~/.cargo`, `~/.local/state`, `~/Library/Application Support`, and text-prefix checks were bypassed by `/System/Volumes/Data/Users/...` and `/.nofollow/...` aliases that survive `canonicalize`; an allowlist grants only places that hold installed tools | A legitimate tool directory outside the allowed roots (for example under `/Users` or a custom mount) cannot be granted; the home directory can never be granted, even where a user would accept it |
| D33 | The directories reach the profile only as 16 fixed `-D TOOLCHAIN_DIR_<n>` parameters (empty = unused) consumed by one `(define (grant-toolchain-dir slot) ...)`; `TREE_PROFILE` stays one constant, so `profile_sha256` does not depend on the list. Removal and the `remove` plan read the host file with `load_unvalidated` | Parameters keep the project rule that no value is pasted into Scheme; a vanished directory must not lock the user out of `ww sandbox remove` | The cap of 16 is a profile constant; raising it changes the profile and its hash |
| D34 | `git` needs no profile change: `/usr/bin/git` is an `xcrun` shim that finds the real git through `DEVELOPER_DIR`, which the tree environment sets and the developer root grant covers. `tests/macos_process_tree.rs` runs `git init`, `add`, `commit`, `status --porcelain` and `log --oneline` in the workspace and no Seatbelt denial appears for it | Proven rather than assumed; no extra mach-lookup or sysctl was needed | A git outside the Command Line Tools or Xcode (Homebrew) needs `--toolchain-dir` and an absolute path |
| D35 | The DNS claim is proved with a nonce: the test owns UDP listeners on `127.0.0.1` and `[::1]` (after showing that a host query reaches them), the payload sends a DNS query for a unique name directly to each and calls `getaddrinfo` for it; all calls fail and the listeners stay silent. The old `.invalid` probe stays as an extra, because it also fails with a working resolver | Mirrors the Windows nonce check (`dns_nonce`); a failure that a working network would also produce proves nothing | The system resolver is reached through mDNSResponder, whose own upstream traffic the test cannot observe; the proof covers direct sockets and that the lookup fails |
| D36 | The process budget counts the payload root, like Linux `pids.max`: `RLIMIT_NPROC` = `nproc_baseline` - 1 + `limits.processes` (the baseline is counted in the final child and already includes the root), clamped as before, so the kernel refuses the (budget + 1)-th member at creation; the host's headroom check uses `limit - (baseline - 1)` and its message names the clamp (the hard `RLIMIT_NPROC` or `kern.maxprocperuid`); the helper's sampled `> budget` check is the exact per-job bound; the kernel ceiling is approximate per job because the kernel's per-user count differs from `proc_listpids` by a host-dependent offset (about 12 looser on the dev machine; no unprivileged way to read it, and calibrating by test-forking would consume the budget), so bursts between scans can exceed the budget by up to that offset plus scan latency (D-impl-36) | Without it the kernel allowed budget + 1 members while the sampler ended the job at more than budget, an inconsistent bound | The user's other processes still shift the limit; a short burst between two scans can still exceed the budget only if the kernel limit was clamped higher |
