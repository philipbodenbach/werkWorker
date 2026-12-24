# Linux process-tree profile: network through the host proxy and seccomp

Design for step 4 of section 2 in the [native child process plan](native-child-process-plan.md). Status: implemented (7 December 2026); see "Implementation notes" at the end for where the code differs from the text below. Direction approved 5 December 2026.

## Intent

A job in the opt-in `bubblewrap-tree` profile can reach exactly the hosts the user approved (`ww sandbox net allow --global`, or `--net-allow` and `--net-preset` for one process), and nothing else: no direct TCP/UDP, no DNS, no other socket family that leaves the sandbox. With approved Rust hosts, Cargo can download crates through the same proxy. A seccomp filter closes kernel interfaces the sandbox does not need, first of all nested namespaces and `AF_VSOCK`. The guiding rule from the user: security comes first; the sandbox stays intact and no path is opened that bypasses it.

## Findings that shape the design (WSL Ubuntu 20.04, kernel 6.18, bubblewrap 0.6.1)

1. **The proxy exists and is platform-neutral.** `src/net_proxy*` is a CONNECT-only proxy with per-run token, exact-host allowlist, host-side DNS with `public_ip` check, SNI comparison, ECH refusal, limits, content-free counters and an in-memory receipt. `ww sandbox net allow|revoke|list|presets` and the user host list (`ww data` kind `network-hosts`; superseded: this design first used per-project grants files, kind `network-grants`, which are no longer read) are platform-neutral. The allowlist is already computed for every call and set on `sandbox.native.net_allowlist`.
2. **A host-owned listener inside the sandbox's network namespace works.** Probe: bubblewrap held at `--block-fd`; a host process opens `/proc/<child>/ns/net`, gets the owning user namespace with `NS_GET_USERNS`, joins it and the network namespace, binds `127.0.0.1:<port>` and listens. After the gate opens, the payload connects to that port and gets the host's answer; `1.1.1.1:443` is unreachable, other loopback ports are refused. Joining `/proc/<child>/ns/user` directly fails for the network namespace (`EPERM`): bubblewrap nests a second user namespace for the payload, the network namespace belongs to the outer one.
3. **`AF_VSOCK` is open in today's Linux profiles under WSL.** Inside the sandbox `socket(AF_VSOCK)` succeeds and a connect to CID 2 runs into a timeout instead of being refused. vsock is not network-namespaced; on WSL2 and other VMs it leads to the hypervisor host. This affects the default `bubblewrap` profile and `bubblewrap-tree` alike.
4. **WSL interop runs inside the sandbox.** binfmt_misc `WSLInterop` has the flags `PF` (interpreter `/init` opened at registration). An `MZ` file written by the payload is executed by `/init` inside the sandbox. Today it fails only because `/init` cannot find its interop socket (`/run/WSL` is not mounted, environment cleared). That is an accident, not a boundary. The WSL configuration is not changed by werkWorker (user rule); the sandbox has to hold on its own.
5. **bubblewrap 0.6.1 loads seccomp programs** with `--seccomp FD` (classic BPF, one program).
6. **`--block-fd` is not fail-closed.** bubblewrap ignores the result of its gate read, so end-of-file (the host died before admission) releases the payload. `--die-with-parent` kills it shortly after, but the kernel closes the host's descriptors before it signals the children, so the payload can run for a moment without the host's admission check. This affects the implemented tree profile (step 3).
7. **A gate script delivered with `--ro-bind-data` is fail-closed** (probe 6 December 2026). bubblewrap reads the data pipe to end-of-file while it sets up the mounts; `--info-fd` already reports the child PID and its network namespace during that wait, and the listener can be bound then. Host writes the gate script and closes (the probe used `exec "$@"`; the shipped script is `unset PWD; exec "$@"`, see below): the payload runs and reaches the host's listener. Host closes without writing (host loss): `/bin/sh` runs an empty script and exits 0, the payload never starts, no process and no zombie remain. Pitfall seen in the probe: any process that inherits the write end of the data pipe keeps the gate shut until it exits; the write end must be `O_CLOEXEC` and closed in the helper child.

## Goals

- G1: Network for a tree-profile job only through the per-run host proxy, only to approved `host:port`, only while the run lives.
- G2: Cargo downloads through the proxy when the Rust hosts are approved; otherwise Cargo stays offline as today.
- G3: A seccomp filter in both Linux profiles that blocks nested namespaces, mount APIs, `AF_VSOCK` and other unused socket families, and a short list of high-risk kernel interfaces.
- G4: The approval descriptor names the network mode and the filter, so a change asks again.
- G5: Tests and the e2e script prove the fence (direct TCP/UDP, DNS, vsock, nested user namespace, interop executable) and the positive path.

## Non-goals

- No change to the default `bubblewrap` profile's network: it stays without network (it only gets the seccomp filter).
- No persistent Cargo cache between runs; every run downloads into its private `/tmp/cargo-home`. A cache is a later step with its own `ww data` kind.
- No TLS interception, no wildcard hosts, no plain-HTTP forwarding (unchanged proxy rules).
- No change to the browser broker's network path (`runtime.rs`, browser mode) beyond the shared seccomp filter question (see Open for the builder).
- No macOS work.

## Anti-goals (a failure even if it works)

- Any ww code or helper process living inside the sandbox to provide network (a relay the payload can kill, replace or abuse).
- Any host socket, D-Bus, systemd or WSL interop socket mounted into the sandbox.
- Network enabled implicitly: without approved hosts a run is exactly as offline as today.
- Host names in metrics, logs or tool results (existing rule: names stay local, opaque `net_note` id only).
- Changing WSL or systemd configuration on the host.

## Approaches considered

| Approach | How | Trade-off |
| --- | --- | --- |
| A. Relay inside the sandbox (plan N4) | Proxy on a Unix socket mounted into the sandbox; a small ww relay in the sandbox listens on `127.0.0.1:<port>` and forwards. | ww code and a long-lived process inside the sandbox; the payload can kill or impersonate the relay; one more mounted socket; one more task in the budget. |
| B. Starter passes the listener out | ww binary mounted into the sandbox starts first, binds `127.0.0.1:<port>` in the sandbox network namespace, sends the listening socket to the host over an inherited socketpair, closes it and execs the payload. | No long-lived relay, but ww code still runs inside the sandbox before the payload and the ww binary must be mounted. |
| **C. Host-owned listener (chosen)** | Before the gate opens, a short-lived host helper joins the sandbox's network namespace (via its owning user namespace), binds and listens on `127.0.0.1:<port>`, hands the socket to the host process and exits. The proxy serves that socket. | Nothing of ours in the sandbox's mount or PID namespace (the host helper only enters its user and network namespace and exits before the payload starts); the port is held by the host for the whole run; proven by probe. Depends on bubblewrap running unprivileged (namespaces owned by the host user); a setuid bubblewrap gets a clear `network_unavailable`. |

Chosen: C. The user approved the direction ("Cargo online when approved, keep the sandbox, no backdoors, security first") on 5 December 2026; C is the Opus call within that, because it removes the relay and every in-sandbox component.

## Design

### Fail-closed start gate (user decision 6 December 2026: option b)

`--block-fd` is replaced in the tree profile by a gate script: bubblewrap gets `--ro-bind-data <fd> /opt/ww-gate` and the payload command becomes `/bin/sh /opt/ww-gate <argv...>`. The host writes exactly `unset PWD; exec "$@"\n` into the pipe (the first design wrote `exec "$@"\n`; `unset PWD` was added because dash exports `PWD` even from an empty environment, `src/runtime/linux_tree.rs:28-34`) after a successful admission and closes it; on any failure, cancellation or host loss the pipe closes empty and the payload never starts. `/bin/sh` comes from the read-only `/usr` of the host, it is not werkWorker code, and `exec` replaces it with the payload, so no extra process stays. The gate content is fixed (no payload data in it) and its hash is part of the descriptor of both Linux profiles (`start_gate`), so a change of the gate asks for approval again once. This also closes finding 6 for runs without network.

### Cleanup guarantees (user requirement 6 December 2026: no zombies, no blocked ports or resources)

- **Helper child:** reaped by the host in every path (success, error, timeout with `SIGKILL` first); a test asserts the host has no zombie children after each case.
- **Listener and port:** the listening socket lives only in the job's private network namespace and is held by the host's proxy. It is closed at proxy shutdown; the namespace disappears with the last sandbox process. No host-side port is ever bound, so nothing on the host can be blocked. Tests assert no socket of the run is left in the host (`/proc/self/fd` of the host and `ss` inside a fresh check).
- **Proxy tasks:** ended with the run (`ProxyHandle` shutdown, no keepalive outliving the run); a test asserts the proxy no longer accepts after the run.
- **Gate and info pipes, memfd of the seccomp program:** `O_CLOEXEC`, closed in the host right after use; never inherited by the helper.
- **Scope:** as in step 3: `cgroup.kill`, `populated 0` confirmed, `--collect`; on host loss `--die-with-parent` plus the empty gate. Every failure path of the new steps (helper, listener check, proxy start) goes through the same teardown.
- **Files:** none new on disk (seccomp program in a memfd, gate in a pipe).

### Run flow (tree profile with at least one approved host)

1. `TreePlan::prepare` as today (systemd scope) with the gate script above instead of `--block-fd`. bubblewrap additionally gets `--info-fd <fd>` to report the payload's host PID, and `--seccomp <fd>` with the filter.
2. Admission as today (scope path, `pids.max`, `memory.max`, `memory.swap.max`, `cgroup.kill`). In addition, once `child-pid` is known:
   - The host verifies the child is inside the job's scope (`/proc/<pid>/cgroup` equals the admitted scope path) and that `/proc/<pid>/ns/net` differs from the host's own network namespace.
   - A helper process (fork without exec from the host, see "Helper" below) receives the `ns/net` descriptor, resolves the owner with `NS_GET_USERNS`, checks that the owner user namespace is owned by the host's euid (`NS_GET_OWNER_UID`), joins user then network namespace, creates a `SOCK_STREAM | SOCK_CLOEXEC` socket, binds `127.0.0.1:<port>`, listens, sends it with `SCM_RIGHTS` over a socketpair and exits. The host waits for its exit with a short timeout.
   - The host checks the received socket: family `AF_INET`, bound to `127.0.0.1:<port>`, listening, and its network namespace (`SIOCGSKNS`) is the sandbox's.
   - Port: a fixed value (proposal: 47820, like the Windows default range start). The namespace is private, so there is nothing to collide with.
3. The proxy (`net_proxy::start`) serves the received listener (new `Bind` variant for an already-bound listener), with a fresh token and the allowlist of this call.
4. Only then the gate script is written. The payload starts with the proxy environment.
5. On the end of the run: proxy shutdown, `NetworkObservation` into `ProcessOutput.network`, receipt and `net_note` exactly as on Windows. The listener closes with the proxy.

**Failure (Opus call after the builder check):** bubblewrap fixes the payload's environment at spawn, before the listener exists, so a fallback to "offline" is not possible without a relaunch. Any failure in step 2 or 3 therefore fails the run closed: the gate is never opened, the scope is killed and confirmed empty, and the tool result is `network_unavailable` with plain text (the payload never ran, so the run can simply be repeated after `--net-off`, `ww sandbox net revoke --global` or a fix). No relaunch logic, nothing half-enabled. This is now the rule on every platform (superseded: this paragraph first said that Windows differs because its runner applies the environment after the probe and runs offline when the fence probe fails; design record [3.8](network-approvals-design.md) made every platform fail before the program starts).

**Helper (Opus call after the builder check):** the helper is a `fork()` from the host without `exec`, using only raw async-signal-safe system calls in the child (`ioctl`, `setns`, `socket`, `bind`, `listen`, `sendmsg`, `_exit`); no allocation, no locks, no Rust runtime. The forked child is single-threaded, so `setns(CLONE_NEWUSER)` works; there is no helper path to trust and it behaves the same in `ww`, SDK hosts and test binaries. The host reaps the child with a timeout and kills it on expiry.

### Environment (set by the host, only in network runs)

- `HTTPS_PROXY`, `HTTP_PROXY`, `https_proxy`, `http_proxy`, `PIP_PROXY`: `http://run:<token>@127.0.0.1:<port>`; `NO_PROXY` and `no_proxy` empty.
- `SSL_CERT_FILE` and `GIT_SSL_CAINFO`: the host's CA bundle, mounted read-only (`/etc/ssl/certs` via `--ro-bind-try`; the file must exist, owned by root and not writable by others, else the run does not start with `sandbox_network_ca_missing`).
- `GIT_TERMINAL_PROMPT=0`, `GIT_CEILING_DIRECTORIES=/`, `PIP_DISABLE_PIP_VERSION_CHECK=1`.
- Cargo (G2): if the allowlist contains `index.crates.io:443` and `static.crates.io:443`, the host sets `CARGO_HTTP_PROXY` to the same URL and does not set `CARGO_NET_OFFLINE`; otherwise `CARGO_NET_OFFLINE=true` stays. Cargo's TLS uses the mounted CA bundle (`CARGO_HTTP_CAINFO`). `crates.io:443` is not required for downloads, and the `rust` preset does not contain it.
- A Linux-specific builder and validator (not `windows_net_env`), unit-tested for exact key set and values.

### seccomp filter (both Linux profiles)

Default action allow; listed calls fail with `EPERM` (not kill, so tools get a clean error). Generated in Rust at start, passed to bubblewrap as `--seccomp <fd>` from a sealed memfd. Architectures: x86_64 and aarch64; on x86_64 every x32 system call (`nr & 0x40000000`) is denied; a different `AUDIT_ARCH` kills the process. Other architectures: the tree profile is unavailable; the default profile keeps working without the filter and its descriptor says so.

- Namespaces: `unshare`, `setns`, `clone` with any `CLONE_NEW*` flag, `clone3` (returns `ENOSYS` so libc falls back to `clone`, whose flags can be checked).
- Mounts: `mount`, `umount2`, `pivot_root`, `chroot`, `open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`.
- Sockets: `socket` and `socketpair` only for `AF_UNIX`, `AF_INET`, `AF_INET6`, and `AF_NETLINK` with protocol `NETLINK_ROUTE`; everything else (`AF_VSOCK`, `AF_PACKET`, `AF_ALG`, `AF_KEY`, `AF_XDP`, Bluetooth, ...) fails.
- Kernel interfaces: `bpf`, `perf_event_open`, `userfaultfd`, `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `keyctl`, `add_key`, `request_key`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `ptrace`, `process_vm_readv`, `process_vm_writev`, `personality` other than the default, `ioctl` with `TIOCSTI` and `TIOCLINUX`.
- `AF_UNIX` stays allowed: abstract sockets are bound to the private network namespace, and no host socket path is mounted. Tools (Cargo jobserver, Python, test harnesses) need it.
- The interop case (finding 4) is covered by the boundary, not by the filter: `/init` runs inside the sandbox with the filter, no vsock and no interop socket. The tests keep it that way.

Implementation choice: the `seccompiler` crate (Firecracker, pure Rust, no libseccomp) to build the BPF program, unless the builder finds a reason against it; then a hand-written program with the same rules and table tests.

### Approval descriptor

- Tree profile: `network` becomes `"proxy"` and `network_proxy` `{hosts: <count>, listener: "host-owned loopback in the job network namespace", cargo: <bool>}` when hosts are approved (existing generic handling in `sandbox_contract.rs`), plus `hosts_digest` (a digest of the exact approved host set, so a changed set asks again).
- Both profiles: `seccomp` `{sha256: <hash of the BPF program>, arch}`. This changes the default `bubblewrap` descriptor once (one new approval prompt after the update); stated in the release notes. This is a deliberate exception to "default descriptor unchanged", because finding 3 is a gap in the default profile.

### Order of work

1. Seccomp filter for both profiles, with tests (closes finding 3 independent of the network work).
2. Fail-closed gate script replacing `--block-fd`, with a test that kills the host during admission and proves the payload never starts and nothing remains.
3. Host-owned listener helper, proxy per run, environment, descriptor, receipt.
4. Cargo through the proxy.
5. Docs (`linux-process-tree.md`, `security.md` incl. the stale "not yet wired" paragraph, `cli.md`, plan status), e2e script, CI step.

## Tests and proof

- Unit: filter tables (each listed call and family denied, a sample of allowed calls passes) via a test binary that installs the filter in a child; env builder and validator; descriptor changes.
- Integration (`tests/linux_process_tree.rs`, gated by `REQUIRE_LINUX_TREE=1`): without grants no listener and `CARGO_NET_OFFLINE=true`; with a grant the payload reaches the proxy, gets 407 without token and `proxy_host_denied` for an unapproved host; direct TCP to a public IP and UDP to port 53 fail; `socket(AF_VSOCK)` fails with `EPERM`; `unshare -U` and `mount` fail; an `MZ` executable written by the payload does not reach Windows (on WSL only). There is deliberately no test hook that swaps the resolver or the public-address check in a sandbox run (Opus call after the builder check: such a hook would be a path around the fence for every SDK host). The integration tests prove the listener and the policy through the proxy's answers (407, `proxy_host_denied`, `proxy_private_address`); the approved-host success is proven at the `net_proxy` unit level (interchangeable resolver, already there) and end to end in the e2e script with real internet.
- e2e (`scripts/linux-tree-e2e.py`): with the `rust` preset approved for the test workspace, `cargo fetch` of one small crate succeeds through the proxy, then `cargo test --offline`; the grant is revoked at the end. Runs in CI (GitHub's Linux runner has internet); locally only on request.
- Cleanup: no listener, helper process, scope or `/tmp/ww-*` left after every case, including host loss.

## Constraints

- Code and docs in English. No git actions by the agents; the user commits.
- Never build Linux into `/mnt/f/werkWorker/target`; WSL builds use `~/.cache/ww-target-linux-tree`.
- No change to WSL or systemd configuration; nothing runs elevated.
- Persisted data: none new (the user host list `network-hosts.json` exists, listable and deletable with `ww data`; superseded: this line first named the per-project grants file).
- Opus plans and reviews, Sonnet implements and writes tests, Haiku runs tests and summarizes; failures go back to Sonnet.

## Open for the builder

- Exact helper mode name and how it is dispatched in `main` (pattern: the existing hidden first-argument modes).
- Whether the browser broker on Linux also gets the seccomp filter (recommendation: yes, if its tests stay green; otherwise documented follow-up).
- Exact `Bind` extension in `net_proxy` for a pre-bound listener, and how its tests cover it.

## Implementation notes (7 December 2026)

The design above was implemented as written, with these deviations. Where this list and the design text differ, this list describes the code.

- **One seccomp program, `--seccomp`.** bubblewrap 0.6.1 lists `--add-seccomp` in its help but rejects it when parsing, and `--seccomp FD` takes exactly one program. The filter is therefore one hand-written classic BPF program (not the `seccompiler` crate: it cannot express the x32 check and two different errno actions cleanly), with `clone3` answering `ENOSYS` inside the same program and everything else listed answering `EPERM`. One sealed memfd per run (`src/runtime/linux_seccomp.rs`).
- **Environment through `--args`.** The proxy variables (with the per-run token) are not given as `--setenv` command-line arguments: the host writes them as NUL-separated `--setenv NAME VALUE` triples into a sealed memfd and passes `--args FD`, so the token is in no command line (`src/runtime/linux_net_env.rs`, `setenv_args`).
- **Fixed scope description.** `systemd-run` gets `--description=werkWorker job`, so the transient unit has a fixed text instead of one derived from the command line.
- **Certificates.** `/etc/ssl/certs` is mounted with `--ro-bind` (not `--ro-bind-try`), because the bundle was validated before the launch. A host without a trusted bundle fails a run with approved hosts with `sandbox_network_ca_missing` before the program starts (superseded: the first implementation went ahead offline with a local note `net_unavailable`, which no longer exists).
- **Listener timing.** bubblewrap reports the sandbox before it has brought `lo` up, so a bind failing with `EADDRNOTAVAIL` is retried for a short time (3 s overall) before the run fails with `network_unavailable`.
- **e2e shape.** One online `cargo test` run with `--network` (the pinned crate `itoa = "=1.0.11"`), not `cargo fetch` followed by `cargo test --offline`: every run has its own private `/tmp/cargo-home`, so a download in one run is not visible to the next. The script approves the `rust` preset with `ww sandbox net allow --global --preset rust --yes`, keeps the approval in a private configuration folder (`XDG_CONFIG_HOME` in its scratch folder) and revokes it host by host at the end, also on failure, then purges the left lock file with `ww data purge --kind network-hosts --orphaned`. CI runs the script once without and once with `--network`.
- **Browser mode** does not load the filter yet (documented follow-up); the default profile's browser launch is unchanged.
