# Linux process-tree profile

The Linux process-tree profile runs `process.run` and `process.start` commands so that Cargo can start rustc, the linker and the test binary, and those may start further programs, all inside one boundary that bounds the whole tree: a bubblewrap sandbox in a transient systemd user scope with cgroup v2 limits. Its backend id is `bubblewrap-tree`.

The profile is an explicit host choice. Without `linux_process_tree` in the trusted host configuration the default `bubblewrap` profile stays active and keeps its behaviour: no network, no start gate. Its approval descriptor changed once when the seccomp filter was added (new key `seccomp`, see [Seccomp filter](#seccomp-filter)), so the first action after that update asks for approval again; the `bubblewrap-tree` descriptor also changes once (`PROFILE_VERSION` 1 to 2, new keys `start_gate` and `seccomp`, and to 3 when the read-only `.werkworker` bind was added). Windows has its own profile: [Windows process-tree provisioning](windows-process-tree-provisioning.md).

## Requirements

- bubblewrap (the same launcher the default profile uses; `WERK_WORKER_BWRAP` or `--bubblewrap` select it).
- cgroup v2 mounted at `/sys/fs/cgroup`, Linux 5.14 or newer (`cgroup.kill`).
- A running systemd user manager that delegates the `pids` and `memory` controllers, `/usr/bin/systemd-run`, and `/run/user/<uid>` (private, owned by you, with the `bus` socket). Check the delegation with:

  ```sh
  cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers
  ```

  The output must contain `pids` and `memory`. On a server without a login session run `sudo loginctl enable-linger "$USER"` once.
- A Rust toolchain directory with `bin/cargo` and `bin/rustc` as regular files, owned by you or root and not writable by group or others (a rustup toolchain such as `~/.rustup/toolchains/stable-x86_64-unknown-linux-gnu`).

WSL 2: enable systemd with `[boot]` / `systemd=true` in `/etc/wsl.conf`, then run `wsl --shutdown` once. Without a systemd user session the profile fails before the payload with `sandbox_unavailable` and the message "The Linux process-tree profile needs a systemd user session with cgroup v2 (pids and memory delegated)".

## Setup, status and removal

```text
ww sandbox setup  [--toolchain DIR] [--yes] [--dry-run [--json]]
ww sandbox status [--json]
ww sandbox remove [--yes] [--dry-run] [--json]
```

`setup` validates the toolchain and the systemd user session with the same checks as every launch, and saves one entry, `linux_process_tree.toolchain`, in `$XDG_CONFIG_HOME/werkworker/native-sandbox.json` (else `~/.config/werkworker/native-sandbox.json`). Then it runs the doctor probe (`cargo --version` inside the sandbox) as a self-check. Without `--toolchain` it proposes the rustup default toolchain, read from `$RUSTUP_HOME` or `~/.rustup` (`settings.toml`, `toolchains/`; rustup is never run), and saves it only with `--yes`. If the file has no `process_limits` entry, setup writes coding limits sized for real Cargo builds (300 s timeout, 8 GiB memory for the whole tree, 600 s CPU, 512 tasks including threads; the Windows setup writes the same budget with 64 processes); an existing entry is kept untouched and the output says so. `--dry-run` shows everything without writing; `--json` (with `--dry-run`) prints it machine-readable.

The host file is trusted input: it must be a plain file (no link), owned by you or root, with no group or other write bit, in a folder that is owned by you or root without group or other write bit. Ubuntu's usual umask 002 can leave an existing `~/.config/werkworker` (made by the TUI) at 0775. Only `setup` repairs this, and only for folders: when you own a folder of the `werkworker` tree it removes the group/other write bits (`chmod go-w`) and says so, also in `--dry-run`. Setup never changes a file. A file below that folder that others could write (for example a `ui.json` of mode 0664) is listed with the reason: another account may have changed it, so check its content, then run `chmod go-w` on it yourself, or delete it. If the host file itself is such a file, setup stops. A folder you do not own is never changed; setup stops with the reason.

`status` shows whether the profile is selected, the toolchain and its validation, cgroup v2 and the session check with the delegated controllers. `remove` deletes the `linux_process_tree` entry and the file and its folder when nothing else remains. Saved `process_limits` are removed only when they are exactly the limits setup wrote; limits you chose or edited stay, and the output says which case applies. Nothing else is persisted: job scopes are transient systemd units that end with their job. `ww sandbox list` and `ww data list` show the file as `host-config`.

You can also select the profile for one run with `--native-sandbox-config <file>` containing `{"linux_process_tree":{"toolchain":"/path/to/toolchain"}}`.

## What a job gets

| Layer | Effect |
| --- | --- |
| systemd user scope `ww-job-<random>.scope` | One cgroup per job: `pids.max` = `limits.processes`, `memory.max` = `limits.memory_bytes`, `memory.swap.max` = 0. Counted are tasks, including threads. On systemd 253 or newer the scope also gets `OOMPolicy=continue`, so an OOM kill ends only the killed process (as on older systemd, where scopes have no OOM policy) and the job keeps running until it ends or hits its timeout; if the systemd version cannot be determined, the property is not passed. |
| Start gate | `systemd-run --scope` executes bubblewrap, which binds a gate script at `/opt/ww-gate` (`--ro-bind-data`) and runs the payload as `/bin/sh /opt/ww-gate <argv...>`. The script is exactly `unset PWD; exec "$@"` and a newline (`GATE_SCRIPT`, `src/runtime/linux_tree.rs:34`). The `unset PWD` is there because dash exports `PWD` even from an empty environment, and the descriptor does not list it. A program that does not exist makes the shell exit with its own status (127 with dash). The default Linux profile uses the same gate. The host writes it only after it has found the scope, verified its limits and (in a network run) opened the proxy listener; a scope that systemd did not create, or created with other limits, never runs the payload (`sandbox_unavailable`). The gate fails closed: if the host fails, is cancelled or disappears, the pipe closes empty, `/bin/sh` runs an empty script and exits, and the payload never starts. |
| bubblewrap | The same namespaces, mounts and environment as the default profile (private `/tmp` and `/run`, `/workspace` bound by descriptor), plus the seccomp filter. No network, unless hosts are approved (see [Network](#network-for-approved-hosts)). |
| seccomp | One filter in the program loaded with `--seccomp`; see [Seccomp filter](#seccomp-filter). |
| Mounts | `/usr` read-only, `/etc/alternatives` read-only (so `/usr/bin/cc` resolves), the toolchain read-only at `/opt/toolchain`. `PATH=/opt/toolchain/bin:/usr/bin:/bin`, `CARGO_HOME=/tmp/cargo-home` (private, gone with the job). |
| Scope description | The unit carries the fixed description `werkWorker job` (`--description`), so the description carries no payload data, host name or token. The process list in `systemctl status` shows command lines: they never contain the token, and werkWorker adds no host names (the payload's own argv is shown as given). |
| Teardown | On exit, timeout, cancel, input failure or a dropped future, the host writes `1` to `cgroup.kill` and waits for `populated 0` in `cgroup.events` (up to 5 s, else `cleanup_failed`) before the workspace lease is released. If the host disappears, bubblewrap `--die-with-parent` and the PID namespace end the job and systemd removes the empty scope. |

All cgroup management happens in the host, outside the sandbox. The approval descriptor (tree profile version 4, `src/runtime/linux_tree.rs:27`) names the backend and carries the SHA-256 of the gate script (`start_gate`, `linux_tree.rs:413`), the policy version of the [protected-path table](security.md#the-protected-path-table) (`protected_paths`), bubblewrap, `systemd-run`, `bin/cargo` and `bin/rustc` and the canonical toolchain path; digests are cached until the file changes.

### Limits

`RLIMIT_NPROC` is charged to the real user ID, so it counts all processes of the user and cannot bound one job. `RLIMIT_AS` limits virtual size, which breaks compilers that reserve large address ranges. Both are replaced by the per-job `pids.max` and `memory.max`. The per-process limits `RLIMIT_CPU` (`cpu_seconds`), `RLIMIT_FSIZE` (1 GiB), `RLIMIT_NOFILE` (1024) and `RLIMIT_CORE` (0) and `PR_SET_NO_NEW_PRIVS` stay. `memory.max` also counts page cache of the private `/tmp`; size `memory_bytes` for build output. Rust builds spawn many threads, which is why the setup default is 512 tasks; the generic defaults (128 tasks, 1 GiB, 30 s) are too small for a real build.

Observations: the receipt's `total_processes` is the cgroup's peak task count, and `limit` is `process` when forks were refused (`pids.events`) or `memory` when the OOM killer ran (`memory.events`). They are sampled every 250 ms, and systemd removes an empty scope immediately, so a job that ends in under about 250 ms may report no count at all (unknown, never zero) and a limit hit that kills the whole job at once may go unnoticed.

### Seccomp filter

Both Linux bubblewrap profiles (the default `bubblewrap` profile and `bubblewrap-tree`) load one hand-written classic BPF program with `--seccomp`, from a sealed memfd (bubblewrap 0.6.1 lists `--add-seccomp` but rejects it, so there is exactly one program). It is built in `src/runtime/linux_seccomp.rs`. The default action is allow. These calls fail with `EPERM`:

- namespaces: `unshare`, `setns`, and `clone` with any `CLONE_NEW*` flag;
- mounts: `mount`, `umount2`, `pivot_root`, `chroot`, `open_tree`, `move_mount`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `mount_setattr`;
- `socket` and `socketpair` for every family except `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` with protocol 0 (`NETLINK_ROUTE`), so `AF_VSOCK`, `AF_PACKET`, `AF_ALG` and the rest fail;
- kernel interfaces: `bpf`, `perf_event_open`, `userfaultfd`, `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `keyctl`, `add_key`, `request_key`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`, `delete_module`, `ptrace`, `process_vm_readv`, `process_vm_writev`, `ioctl` with `TIOCSTI` or `TIOCLINUX`, and `personality` with any value except 0, `PER_LINUX32` and the query value `0xffffffff`.

`clone3` returns `ENOSYS`, so glibc falls back to `clone`, whose flags the filter can check; threads and `posix_spawn` keep working. On x86_64 every x32 system call is denied; a different audit architecture kills the process. Only x86_64 and aarch64 are supported: on another architecture the tree profile is unavailable (`sandbox_unavailable`) and the default profile runs without the filter and says so in its descriptor (`"seccomp": false`).

The descriptor of both profiles carries `seccomp: {sha256, arch}` (hash of the program), so a changed filter asks for approval again. The filter is applied to `process.run` and `process.start`; the browser launch of the default profile does not load it yet (documented follow-up, its behaviour is unchanged).

Two findings from WSL 2 (Ubuntu 20.04) that the filter closes: `socket(AF_VSOCK)` used to succeed inside the sandbox and led out of the VM (it now fails with `EPERM`), and the WSL interop binfmt handler (`/init`, registered with the `PF` flags) would execute a Windows `MZ` file written by the payload. The handler runs inside the sandbox without a vsock and without `/run/WSL`, so it has no way to reach Windows; the WSL configuration is not changed. `tests/linux_process_tree.rs` checks both (`direct_routes_fail`, `windows_executable_does_not_reach_windows`, the latter only on WSL).

### Network for approved hosts

Without approved hosts a run is offline: no network namespace route, no DNS, `CARGO_NET_OFFLINE=true`. The user approves exact `host:port` entries for every project with `ww sandbox net allow --global` (the user host list), or for one process with `--net-allow` and `--net-preset`; both are merged and read for every tool call (see [Network approvals](sandbox-commands.md#network-approvals)). A run with at least one approved host gets the network only through a per-run host proxy. Only this tree profile can serve approved hosts: the default `bubblewrap` profile has no network, so a start that carries approved hosts fails there with `network_unavailable` before the program starts (`ww sandbox setup` selects this profile; `--net-off` starts `ww` without the hosts):

1. The sandbox keeps its own network namespace (no interface but loopback). After the host has admitted the scope, it reads the sandbox's host PID from bubblewrap (`--info-fd`) and checks that the process is in the admitted scope.
2. A short-lived forked host child joins the user namespace that owns the sandbox's network namespace and then the network namespace, binds `127.0.0.1:47820` there, passes the listening socket back with `SCM_RIGHTS` and exits (`src/runtime/linux_netns.rs`). The host verifies the socket (listening, bound to that address, in the sandbox's namespace) and serves it with the `net_proxy` (a CONNECT-only proxy with a per-run token). The port is private to the job's namespace, so two runs at the same time do not collide, and no port is ever bound in the host's network namespace. No werkWorker code runs in the sandbox's mount or PID namespace; a short-lived host helper enters only its user and network namespace to bind the listener, and exits before the payload starts.
3. Only then the gate script is written and the payload starts with the proxy environment.

The proxy answers `407` without the run's credentials and `403` (`X-Werk-Proxy-Error: proxy_host_denied`) for a host that is not approved; a name that resolves to a non-public address is refused (`proxy_private_address`). Direct TCP and UDP, IPv6 and DNS do not leave the namespace. The receipt carries only counters (`network.allowed_connections`, `network.denied_connections`); host names stay local (see [security](security.md#network-proxy-developer-note)).

If anything between the spawn and the gate fails (no PID report, the listener, the ownership check, the proxy start) the run fails closed with `network_unavailable`: the gate stays unwritten, the scope is killed and confirmed empty, and the payload never ran. A host whose bubblewrap is setuid leaves the namespace owned by root; the ownership check refuses it with `network_unavailable`, and the way out is to start `ww` with `--net-off` (or to revoke the hosts). Every such failure is the same one rule on all platforms: a run that carries approved hosts never goes ahead without them.

The host sets the environment before the payload exists and passes it to bubblewrap as `--args` from a sealed memfd, so the per-run token is in no command line (the scope description is the fixed text above): `HTTPS_PROXY`, `HTTP_PROXY`, `https_proxy`, `http_proxy` and `PIP_PROXY` (all `http://run:<token>@127.0.0.1:47820`), empty `NO_PROXY`/`no_proxy`, `SSL_CERT_FILE` and `GIT_SSL_CAINFO` (`/etc/ssl/certs/ca-certificates.crt`), `GIT_TERMINAL_PROMPT=0`, `GIT_CEILING_DIRECTORIES=/` and `PIP_DISABLE_PIP_VERSION_CHECK=1`. `/etc/ssl/certs` is mounted read-only. The host first checks the bundle: a regular file after resolving links, inside `/etc/ssl/certs` or `/usr`, owned by root, not writable by group or others, in directories with the same properties. If that fails, a run with approved hosts does not start and ends with `sandbox_network_ca_missing` (the check is the first step of preparation; no local note and no offline fallback exist any more). The approval descriptor shows `network: "proxy"`, `network_proxy: {hosts, listener: "host-owned loopback in the job network namespace", cargo}` and `hosts_digest` (a digest of the exact approved host set, so a changed set asks again); without approved hosts it keeps `network: false`.

### Cargo and the network

Cargo is online only when both `index.crates.io:443` and `static.crates.io:443` are approved (`ww sandbox net allow --global --preset rust` approves exactly these two; `crates.io` is the API host of `cargo publish` and is not part of the preset, so `cargo search` and `cargo publish` in the sandbox need it approved on its own). Then the run also carries `CARGO_HTTP_PROXY` (same URL) and `CARGO_HTTP_CAINFO` and no `CARGO_NET_OFFLINE`, so `cargo test` resolves and downloads dependencies through the proxy. Otherwise `CARGO_NET_OFFLINE=true` stays set and cargo runs offline: the project may use path dependencies or vendored sources only (`cargo vendor`, with `[source]` replacement in the project). Every run has its own private `CARGO_HOME=/tmp/cargo-home`, which disappears with the job: there is no registry cache between runs, so every online run downloads again. `scripts/linux-tree-e2e.py` shows a minimal offline crate; with `--network` it adds one pinned registry crate and runs cargo online (see [Tests](#tests)).

### Browser

Browser sessions keep the default profile's isolation. With the process-tree profile selected, the one-shot `browser.check` is refused with `sandbox_unavailable` instead of running with a different boundary.

## Protected paths

The profile enforces the [protected-path table](security.md#the-protected-path-table) with bubblewrap mounts and a check after the run. This section says what the mounts do. The policy, the table and its limits are in [Protected paths](security.md#protected-paths).

**Before the run.** A scan of the workspace lists every protected object that exists (`src/runtime/launch_scan.rs`). The mounts follow the workspace bind (`src/runtime/linux_mounts.rs:1-17`):

- Existing Repository and AutoRun objects (`.git`, `.husky`, `.vscode`, `.github/workflows` and the others in the table) are bound read-only, from a descriptor opened beneath the pinned workspace root. This happens for a writable workspace only; a read-only workspace needs no mount for them.
- Existing werkWorker state is hidden. A `.werkworker` folder gets an empty read-only tmpfs. Other state objects get `/dev/null` bound over them. This applies to a read-only workspace and below dependency trees too.
- Existing secret files (`.env*` except the three templates, `*.pem`, `*.key`) get `/dev/null` bound over them, always. They are neither readable nor writable in the sandbox.
- A link named like state, repository or auto-run data is a pre-run finding (`sandbox_review_required`), listed by `ww sandbox review` (`src/runtime/launch_scan.rs:909-955`). A link with a secret name is not a finding: when its target lies inside the workspace, the target is masked as a secret. A secret name on anything but a file is ignored.
- At most 1,500 objects and 256 descriptors for binds. More than that is refused with `sandbox_scan_limit` (`linux_mounts.rs:31-34`).

**New objects.** A command can create an object that did not exist at the start, for example `git init` in a subfolder or a new `.vscode`. The mounts cannot cover what does not exist. The check after the run finds the new object, reports it at once and blocks the next start with `sandbox_review_required`. A `.git` that existed at the start stays read-only, so `git commit` fails there. A new secret file is not a finding: it is noted and protected from the next run on.

**Review.** `ww sandbox review` lists the findings with an id each, and `--accept-id <id>` records one as reviewed after you have looked at it. `--accept <path>` also works, for scripts or a path you type; never paste a listed path into a command line. A writable launch is exclusive: while another run of the same, a nested or an enclosing workspace is live, it is refused with `sandbox_busy` (`src/runtime/linux_review.rs:10-14`). If a run's future is dropped, its findings appear at the next launch, not at once (`linux_review.rs:27-30`). The whole flow is in [Post-run check and review](security.md#post-run-check-and-review).

**Environment of the payload.** Git and hook runners get their settings from environment variables only (`GIT_CONFIG_COUNT=4`, `credential.helper` empty, `core.hooksPath=/dev/null`, `core.fsmonitor=false`, `safe.directory=/workspace`, `GIT_OPTIONAL_LOCKS=0`, `HUSKY=0`; `src/runtime/payload_env.rs:10-25`). Where `/bin/sh` is dash (Debian, Ubuntu, CI), the payload environment is exactly the one the descriptor lists. Another `/bin/sh` may add variables of its own, so the environment can differ there.

**Setup failure.** In the default profile, a bubblewrap that exits during its own setup is reported as `sandbox_unavailable` with its message, at most 4 KiB of it and waited for at most 1 s (`src/runtime/linux_init.rs:218-252`, `src/runtime.rs:1897`). The tree profile adds only a short excerpt (512 bytes, 200 ms) of the launcher's message when the gate cannot be opened (`linux_tree.rs:1092-1096`).

## Remaining boundaries

- Network exists only for approved exact hosts through the run's proxy. An approved general-purpose host (for example `github.com`) remains a possible exfiltration channel, and the proxy cannot see inside the TLS tunnel.
- `AF_UNIX` stays allowed (abstract sockets belong to the private network namespace and no host socket is mounted); tools such as Cargo's jobserver need it.
- The seccomp filter is not loaded for browser sessions of the default profile yet (documented follow-up).
- The sandbox still shares the host kernel; the filter narrows its attack surface, it is not VM isolation.
- `/usr` and `/etc/alternatives` are readable, as in the default profile. The rest of the host file system, your home and the host `/tmp` are not visible.
- Toolchain digests are checked when the approval is prepared and again before dispatch, not at the instant of the mount; a toolchain you own can be changed in that window. Keep it writable only by you.
- The cgroup limits bound the user's own scope. They are not a security boundary against a host root and need a user session that the same user controls.

## Tests

`cargo nextest run --locked --test linux_process_tree` (set `REQUIRE_LINUX_TREE=1` to fail instead of skipping when the prerequisites are missing; `WERK_WORKER_TREE_TOOLCHAIN` selects the toolchain) and `python3 scripts/linux-tree-e2e.py` (after `cargo build --bin ww`) run the real kernel checks: a Cargo build with a grandchild, process and memory budgets, timeout, cancel and dropped-future teardown with detached descendants, the unavailable-session and bad-toolchain paths, the descriptor, the seccomp filter, the fail-closed gate (including host loss), and the network path: proxy answers, direct routes that must fail, two runs at once, cleanup on cancel and the Cargo environment. The library tests of the gate, the listener and the filter run with `cargo nextest run --locked --lib -E 'test(/linux_tree|linux_netns|linux_seccomp/)'` (also with `REQUIRE_LINUX_TREE=1`).

`python3 scripts/linux-tree-e2e.py --network` additionally approves the `rust` host group in the user host list of its private configuration folder (`ww sandbox net allow --global --preset rust --yes`), adds the pinned crate `itoa = "=1.0.11"` to the generated crate and runs `cargo test` online through the proxy. It needs internet access, checks that the run was executed with exit 0, that the markers appear and that the receipt counts at least one allowed connection. The list is stored in a private configuration folder inside the script's temporary folder (the script sets `XDG_CONFIG_HOME` for the commands it starts; your own configuration is never touched). At the end, also when the run failed, the script revokes every host of the preset (`ww sandbox net revoke --global <host>`), runs `ww data purge --kind network-hosts --orphaned` (the last revoke leaves the lock file) and checks that the list, its lock file and its temporary files no longer exist; leftovers make the script fail. The CI job `linux-real-sandbox` enables lingering for its user and runs all of it, the e2e script once without and once with `--network`.
