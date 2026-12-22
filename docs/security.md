# Trust boundaries and sandbox matrix

Werk Protocol carries native inference and model-generated tool intents. The
host also supports a directly selected compatible API and an explicitly
authorized routing policy. Every selection reaches the same local registry,
approval checks, workspace rules and process supervisor.
[Trust-boundary decision](inference-and-execution-adr.md) and
[provider routing and disclosure](provider-routing.md).

The host principal owns engine setup, provider secrets, installed Rust tools,
grants and the control channel. Model replies, skills, workspace instructions,
documents, HTTP responses and tool output are untrusted data. A skill cannot
register tools or change grants. Trusted Rust tool plugins can execute host
code and must be reviewed/installed by the host; they are not sandboxed plugins.

Three independent gates apply: operating-system isolation, explicit resource
capabilities, and approval of a prepared invocation. A denial or unavailable
sandbox is never retried through a host shell. Internal questions/plans/allowed
skill metadata require no extra external permission.

The interactive host may opt into `HostPolicy.request_approvals`. This exposes
valid registered actions for approval even without prewritten resource grants.
Every non-internal action returns **Ask** in this mode, even with FullAccess or
a previously reusable scope. Hard denies, path validation and read-only child
restrictions are checked first. This is host authority, not a model instruction:
`interaction.ask` answers cannot enable it. The TUI confirmation invokes the
trusted `session.enable_tool_approvals` API, records the host command, expands
registered tool/skill availability and persists the policy in the same session.
Existing skill snapshots are retained; newly available skills are snapshotted.
No action executes merely because this mode was enabled.

## Linux backend

Bubblewrap creates user, mount, PID, network, IPC and UTS namespaces with
read-only `/usr`, fresh `/proc` and `/dev`, private `/tmp`, empty `/home` and
`/run`, no host root/home/Docker socket and no inherited environment. Only the
explicit workspace is bound, read-only unless the host assigned write access.
The workspace is mounted from its pinned descriptor (`--bind-fd`), preventing
a path-swap between validation and mount. All host descriptors are marked
close-on-exec except those bubblewrap consumes: this mount descriptor and the
seccomp memfd (both Linux profiles), and in the tree profile also the gate read
end, the `--info-fd` write end and the `--args` memfd. Bubblewrap closes all of
them before exec. Host stdin is not passed.
`no_new_privs` and dropped capabilities apply before untrusted execution.

A seccomp filter is loaded into every `process.run` and `process.start` sandbox of both Linux
profiles (`--seccomp`, one classic BPF program from a sealed memfd, x86_64 and aarch64). It
denies, with `EPERM`, nested namespaces (`unshare`, `setns`, `clone` with `CLONE_NEW*`), the mount
API (`mount`, `pivot_root`, `chroot`, `open_tree`, `fsopen` and relatives), every socket family
except `AF_UNIX`, `AF_INET`, `AF_INET6` and `AF_NETLINK` with `NETLINK_ROUTE` (so no `AF_VSOCK`,
`AF_PACKET` or `AF_ALG`), `bpf`, `perf_event_open`, `userfaultfd`, `io_uring_*`, the keyring calls,
`kexec_*`, module loading, `ptrace`, `process_vm_*`, `TIOCSTI`/`TIOCLINUX` and a changed
`personality`; `clone3` returns `ENOSYS` so libc falls back to `clone`, and x32 system calls are
denied. The exact list is in [Linux process-tree profile](linux-process-tree.md#seccomp-filter).
Two WSL 2 findings are closed by it: `AF_VSOCK` was open inside the sandbox and led out of the VM
(it now fails), and the WSL interop handler would run a Windows executable written by the
payload; inside the sandbox the handler has no vsock and no interop socket, so it cannot reach
Windows (the WSL configuration is not changed). The browser launch of the default profile does
not load the filter yet; that is a documented follow-up. The filter hash and architecture are
part of the approval descriptor (`seccomp`), so **after updating to the first version with the
filter, the default `bubblewrap` profile's descriptor changes once and the next process action
asks for approval again** (a deliberate exception to "descriptor unchanged": the vsock gap affected
the default profile). The opt-in `bubblewrap-tree` descriptor also changes once (`PROFILE_VERSION`
1 to 2, new keys `start_gate` and `seccomp`, then to 3 for the read-only `.werkworker` bind, now 4 for the protected-path mounts; the default descriptor gained `protected_paths` and a `start_gate` entry in the same round). On another architecture the default profile runs without the filter and
its descriptor says `"seccomp": false`; the tree profile is then unavailable.

Files use `openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS|RESOLVE_NO_XDEV`.
Relative paths only; no traversal, symlinks, special files or foreign mounts.
File and process tools see the same allocated workspace. Edits compare the
observed hash and atomically rename in a pinned parent. Worker-owned mutations
and writable processes hold exclusive operation leases across overlapping
workspaces in one engine; reads and inference can overlap across sessions.
Background processes retain their lease until actual cleanup.
External writers are not filesystem transactions: an external process modifying
the same inode at the instant after comparison can race an edit. Use an isolated
staged workspace where concurrent untrusted writers are possible.

Processes have bounded wall time/output, RLIMIT_AS (1 GiB default), CPU (30 s),
file size (16 MiB), open descriptors (128), core size (zero) and a finite
RLIMIT_NPROC ceiling. Linux charges NPROC to the real UID, including host
threads: the effective ceiling is the observed UID task baseline plus 128,
not a private 128-process cgroup quota. CPU/address-space/file-size limits are
per process; aggregate memory, total workspace disk consumption and per-run CPU
accounting are **not cgroup quotas**. This backend shares the host kernel and
is not VM isolation. It is unsuitable for claiming aggregate resource containment
against deliberately hostile fork-heavy workloads. The wall deadline and PID
namespace teardown still bound managed lifetime and reap descendants.

The opt-in Linux process-tree profile (`bubblewrap-tree`) adds what this
paragraph says is missing: a per-job cgroup v2 quota for tasks and memory in a
transient systemd user scope, verified by the host before the payload starts
(start gate), and teardown of the whole scope with `cgroup.kill`. It still
shares the host kernel and keeps `/usr` and `/etc/alternatives` readable. Its start gate is
fail-closed: bubblewrap reads a fixed gate script (`unset PWD; exec "$@"`, bound with `--ro-bind-data` at `/opt/ww-gate`) that
the host writes only after admission, so a host that fails or dies before that never starts the
payload (the former `--block-fd` gate released the payload on end-of-file). The default `bubblewrap` profile starts its payload through the same gate. The profile also
carries the network for approved hosts described below; see
[Linux process-tree profile](linux-process-tree.md).

By default no network is provided to processes; the exception is the tree profile on Linux and
macOS and the Windows tree profile with the network option, where only approved hosts are reachable
(`ww sandbox net allow --global`, `--net-allow`, `--net-preset`; see
[Network approvals](#network-approvals)), through a per-run host proxy. A process start that carries
approved hosts on any other sandbox fails before the program starts. A fixed approved program/argv can execute
arbitrary code from its workspace; the approval UI therefore shows actual mount,
write and network rights, not a claim to understand subprocess semantics.
Shell execution is possible only as explicitly requested program/argv (for
example `/bin/sh -c ...`) and is fully visible in its concrete approval.

## macOS backends

### Single-process profile (`seatbelt-single-process`)

The macOS single-process Seatbelt profile (`seatbelt-single-process`) now starts with
`(deny process-info*)` before `(allow process-info-pidinfo (target self))`. Under `(deny default)`
the profile still let the payload read `proc_pidinfo`, `sysctl kern.procargs2` and
`kern.proc.pid` of other processes (the host, helpers, unrelated processes of the same user);
these now fail, while pidinfo on the payload itself keeps working. `PROFILE_VERSION` went from 7
to 8 and the profile hash changed, so **existing approvals for macOS single-process runs must be
approved once again**. The `seatbelt-tree` profile has the same rule from its first version.

Both macOS Seatbelt profiles also carry `(deny iokit-get-properties)`: under `(deny default)`
alone the IOKit registry stayed readable, including `IOPlatformSerialNumber` and
`IOPlatformUUID`. The single-process descriptor added this in version 8 and is now at version 10
(version 9 denied writes below `.werkworker`; version 10 enforces the whole protected-path table, see
[Protected paths](#protected-paths)); the `seatbelt-tree` profile has the same rules and is now at
version 3. Both profiles allow `file-read-metadata` on the literal `/dev/null` (the
single-process profile since version 8, the tree profile since its version 1), so `cat f > /dev/null` and `cp f /dev/null` work; this exposes only
the metadata of that one device node.

Residual risks of both macOS profiles, because no SBPL operation filters them:
the payload can still probe foreign processes with `getpriority`, `getpgid` and `getsid` (the
existence, process group and session of any pid of the same user, an oracle without contents),
and `csops` with the status or cdhash flavours answers for foreign pids (the code-signing
status and cdhash of another process; `process-codesigning*` denies have no effect on it).
Neither reveals arguments, environment or memory.

The single-process supervisor also removes its private temporary directory (`werk_process_*`, mode 0700, created right before the fork and removed only if this run created it) on every exit path, including a supervisor that starts after the host died; before, a host killed at that moment left the empty directory behind. If the host dies between creating the directory and the fork, or the payload left files in it, the directory can still remain: `ww tmp list` shows it and `ww tmp purge` removes it.

### macOS process-tree profile (`seatbelt-tree`)

The opt-in `seatbelt-tree` profile (`ww sandbox setup`, see [macOS process-tree profile](macos-process-tree.md)) runs `process.run` and `process.start` so that a whole program tree (Cargo, rustc, the linker, test binaries) runs inside one Seatbelt boundary:

- **Profile.** A separate deny-default profile with `process-fork` and `process-exec` allowed; every descendant inherits it and none can drop it. Access is limited to the toolchain, the developer root, `/private/etc/ssl`, the workspace and a private temporary directory. `(deny process-info*)` precedes `(allow process-info* (target same-sandbox))`, `signal` is allowed only `(target same-sandbox)`, `(deny iokit-get-properties)` closes the IOKit registry, and there is no `mach-lookup`, `iokit-open` or shared memory. `sysctl-read` has an explicit name list that never contains the PID-specific names (`kern.proc.*`, `kern.procargs`, `kern.procargs2`).
- **Start gate and membership.** A fixed shell gate reads `go` from a pipe; the host writes it only after checking the gate process from outside. A job's processes are identified by a fingerprint: `sandbox_check` for the sandbox itself, writable canary and not writable fence in a host-only directory. The payload can neither drop the sandbox nor remove or replace the fingerprint files. The host side never calls `killpg`.
- **Teardown.** Helper: `killpg`, then stop/re-check/kill of every member until two consecutive scans are empty. An unconfirmed cleanup keeps the workspace lease. Details and limits of the guarantee: [macOS process-tree profile](macos-process-tree.md#lifecycle-and-cleanup).
- **Limits.** `RLIMIT_NPROC` is charged to the real user, so the kernel's process bound is per user, not per job and only approximate even per job (the kernel's per-user count differs from `proc_listpids` by a host-dependent offset, about 12 looser on the development machine); the helper adds a sampled per-job bound (more live members than the budget at a scan ends the job with `limit: process`; a burst between scans can exceed it), and the host refuses to start when the user's headroom below `kern.maxprocperuid` is smaller than the budget. Memory is sampled (`phys_footprint`, 250 ms, 50 ms above 75 % of the limit), not kernel-enforced. `limit: cpu` is reported only when the payload root itself is ended by `SIGXCPU`. This is weaker than the Linux cgroup and the Windows Job Object. If host and helper both die with payload processes alive, the next run in the same workspace is refused with `cleanup_required` until `ww sandbox remove` ended them. That check does not cover a single loss while the helper still holds `owner.lock` during a failing teardown, two separate `ww` processes in one workspace, or nested workspaces (the match is by root device and inode only).
- **Network.** Only approved hosts ([Network approvals](#network-approvals)), only through the per-run host proxy on `127.0.0.1` and `[::1]` (both are bound, otherwise `network_unavailable`; a missing or untrusted `/private/etc/ssl/cert.pem` gives `sandbox_network_ca_missing`; either way the program does not start); direct TCP, UDP and DNS fail.
- **Opt-in toolchain directories.** `ww sandbox setup --toolchain-dir DIR` (host file key `macos_toolchain_dirs`, for Homebrew the subdirectories `/opt/homebrew/bin`, `Cellar`, `opt`, `lib`, `include`, `share` rather than the whole prefix, because `var` and `etc` hold service data) adds read and map-executable access (running a program needs no grant of its own, exec is allowed globally) to those directories in the tree profile; it **widens the read and exec surface** of every sandboxed job to everything below them, so it is user opt-in only, never implied, never writable and never read from a workspace. The list is validated and fails closed (an allowlist: absolute, existing, canonical, and equal to or below `/opt`, `/usr/local`, `/nix`, `/Applications`, `/Library/Developer` or `/Library/Java`; volume aliases such as `/System/Volumes/...` and `/.nofollow`, `/Users`, `/private/var`, `/private/tmp` and `/Volumes` are refused explicitly, and nothing in or above the home directory can ever be granted; at most 16; at launch not overlapping the workspace or the job directory area), is passed as `-D` parameters only and is part of the approval descriptor. The directories need not be root-owned, so keep them writable only by trusted accounts. See [Toolchain directories](macos-process-tree.md#toolchain-directories-homebrew-and-others).
- **Descriptor.** Backend `seatbelt-tree`, `PROFILE_VERSION` 3 (the protected-path table, see [Protected paths](#protected-paths)). The single-process descriptor is unchanged by it (the descriptor and limits of single-process runs do not depend on saved tree limits; a test compares them byte for byte).
- **Host file.** On macOS `native-sandbox.json` is now read (trust checks as on Linux). A foreign-platform tree section or a host file that fails the trust checks makes macOS process runs fail, and if `native-sandbox.json` exists and fails its checks, ww stops `run`, `tui`, `rpc`, `resume`, `diagnose`, `sandbox doctor`, `sandbox create-workspace` and `sandbox remove-workspace-profiles` at startup (every command that reaches the load; it is skipped only when both `--native-sandbox-config` and `--process-limits` are given), as on Linux and Windows; see [the host file on macOS](macos-process-tree.md#the-host-file-on-macos).

Residual risks of the tree profile in addition to the ones above: a payload can re-encode the proxy token to defeat the output redaction (below); the helper's descriptors are created without `pipe2` on macOS, so a foreign `Command::spawn` in another host thread in a short window can pass a raw pipe end on (it carries no secret); the sysctl name list is only partly witnessed (built from Seatbelt deny logs, which are lossy); a failed or unconfirmed cleanup is possible and is reported, never hidden; and the profile relies on the private function `sandbox_check`, so a macOS update can make it unavailable (it then fails closed).

**Output redaction.** For runs of the Linux process-tree profile, the macOS process-tree profile and the Windows process-tree profile that have a proxy token, the host replaces the token and `base64("run:" + token)` with `<redacted>` in stdout, stderr and live output before anything reaches the tool result, the session store or the provider. This protects against accidental printing (a tool that echoes its environment or a request header); it does not protect against a malicious payload that re-encodes the token, because the payload can always read its own environment. On Windows one redactor per stream is kept across reads, so a token cut by a read boundary is still found.

## Native capabilities

| Capability | Linux | macOS Apple Silicon | Windows x86_64 |
|---|---|---|---|
| Native packages / shared SDK | Available | Available | Available |
| Secure workspace files | `openat2` | Descriptor-relative APFS/HFS+ | Handle-relative local NTFS |
| Persisted session / saved workspace rights | Immutable inode incarnation required | Unavailable; live sessions only | NTFS allocation-sequence identity |
| Isolated process | Bubblewrap | Opt-in Seatbelt single-process mode, macOS 15+; authenticated system task-access exception; opt-in [process-tree profile](macos-process-tree.md) | LPAC single-process mode in an explicitly provisioned workspace; opt-in [process-tree profile](windows-process-tree-provisioning.md) after administrator provisioning |
| Descendants / cleanup | PID namespace teardown | Single-process: fork/spawn denied; independent supervisor. Tree profile: descendants inherit the boundary; fingerprint scan until two empty scans | LPAC: child creation denied. Process tree: descendants inherit the boundary. Both: kill-on-close Job Object |
| Resources | Per-process rlimits; UID process ceiling (tree profile: per-job cgroup) | Single-process rlimits (tree profile: per-user `RLIMIT_NPROC` budget, sampled memory) | Job memory, CPU and process limits |
| `browser.check` | Separate browser runtime | Unavailable | Unavailable |
| Persistent browser | Separate isolated proxy/runtime | Unavailable | Unavailable |

Implementation and successful native validation are different. The macOS mode
cannot provide inode-bound workspace paths, complete host IPC denial or kernel
kill-on-close supervision. It is disabled by default. The trusted host must
separately accept path-based workspaces (`macos_path_based_workspace`) and the
system task-access exception (`macos_system_task_access`). That exception is a
readable, usable send right to `com.apple.taskgated`, authenticated against a
privileged launchd lookup before untrusted execution. Unknown, dead, mismatched
or unverifiable endpoints are rejected; an arbitrary inherited send right is
not accepted. Other registered/bootstrap/exception ports are cleared, and the
profile continues to deny direct network and additional Mach service lookups.
This constrained native mode is not VM isolation. Windows requires
explicit creation of a new dedicated workspace; ordinary project ACLs are never
silently rewritten. See [contracts, setup and actual validation results](cross-platform-sandbox.md).
Neither backend exposes user home/cache trees as a toolchain convenience.
Approvals bind the actual backend, workspace identity, write access and limits;
changing that contract requires preparation and approval again. The approval of a networked run also
binds the exact set of approved hosts through `hosts_digest` (not only their number): adding, removing
or replacing a host, from any source, asks again, and a resumed action whose hosts changed meanwhile ends
with `sandbox_contract_changed`.

File operations remain available when process prerequisites are missing.
`sandbox doctor` reports implementation, host availability, active probe scope
and errors separately for each capability. A startup probe is not a substitute
for the native denial/cleanup tests. The existing three CI jobs require their
native tests; a missing required backend fails instead of silently skipping.

## Brokers and credentials

Generic `http.fetch` permits only GET/HEAD, disallows redirects, userinfo and
fragments, disables inherited proxies, bounds DNS/time/body, rejects private,
loopback, metadata, mapped/transition/reserved targets and pins every connection
to validated DNS results. The low-level trusted `runtime::fetch` API can receive
an explicit exact private origin; the generic model tool never enables it.

Werk and the example ticket connector use separate fixed-origin broker clients.
Remote credentials require validated HTTPS. Optional literal-loopback HTTP is
explicit. Redirects never receive credentials. Auth is resolved separately from
serializable config; broker keys are absent from tool inputs and sandbox env.
Provider errors never include response bodies/URLs. Known credentials are
redacted from response data, including secret strings split across SSE fragments.
No cloud fallback is configured, and nothing is exported by default. The only
telemetry path is the opt-in `ww observe serve` exporter: it is started by the
user, binds loopback only (other addresses are refused), requires its own API key
(`ww observe key generate`, stored protected for SYSTEM, Administrators and the
user), reads session stores read-only without the owner lock, and is content-free.
It exports counts and states only (runs by status, model requests and tokens by
local/remote route, tool outcomes, approvals, sandbox results, limit hits and
error categories). Prompts, file names, paths, command arguments, process output
and URLs are never exported, and correlation ids appear only in the JSON snapshot,
never as Prometheus labels. `ww observe key remove` deletes the key. Arbitrary
secrets a user puts directly in their own prompt/file are still their data; this
is not a universal DLP system.

Persistent browser control classifies every tool as an external write because
page scripts may write remotely. Explicit browser mode applies host-owned
per-origin/category rules; observations inside an approved session proceed
without repeated prompts. Submissions, coordinate actions, downloads and history
ask by default. Page scripts always require one-time approval, including with
Full Access, and sensitive fields reject standard model typing. Manual takeover
pauses the agent between actions; human input is not written to chat or commands. Workspace and
process grants do not cover it. The prepared invocation binds browser kind,
origin allowlist, explicit private-origin exceptions, session revision and action.
The browser runs in a fresh Bubblewrap namespace without the workspace, personal
profiles or direct network. A private HTTP/TLS proxy communicates with a host
broker over private stdio; each request checks its exact origin. Within one
operation, clients reuse connections pinned to DNS addresses validated for that
origin; a new operation resolves again. Non-public addresses are rejected unless
that origin was explicitly approved for private access. The broker ignores
inherited proxies and validates upstream
TLS. Browser-side TLS trust covers only the ephemeral proxy certificate inside
that isolated namespace. Redirects receive fresh checks, never inherited access
to a new origin. HTTP bodies, request count, tab count, process resources and
concurrency are bounded. Session lifetime and idle expiry are optional host
settings, disabled by default; explicit closure remains available. Background HTTP outside active actions,
WebSockets, service workers and uploads are unavailable. Downloads are bounded
artifacts; reviewed JavaScript executes in the isolated page. The loopback panel
requires an unguessable path and same-origin JSON/custom-header POST for changes.
Browser broker requests to every live panel port are denied, even with explicit
private-origin scope, so page scripts cannot approve their own operations. Cancellation cannot roll back a submitted form; interrupted actions
report uncertain outcomes and are not replayed automatically. See
[browser control](authoring.md#persistent-browser-control) for the supported scope.

The page of a workspace file is served by the host's workspace server (the internal origin
`http://workspace.invalid`), which reads files through the pinned workspace. It follows the
protected-path policy: it answers 403 ("Protected workspace file") for werkWorker state, for
secret files and for files with several names outside `.git` and dependency trees. A `HEAD` request gets the same status and no body. The entry
check of a page (validation and `entry_sha256`) never hashes such a file either (see "No hash of a
protected file" under [File tools](#file-tools)).

Stores/artifacts are local private files. Session creation and reopening reject workspaces
containing configured SQLite/artifact storage, host root and host home. The CLI
defaults to XDG_STATE_HOME/werk-worker (or ~/.local/state/werk-worker),
and LOCALAPPDATA/werk-worker on Windows. Custom
store wrappers must preserve `SessionStore::protected_paths`. Artifact IDs are not host paths; access checks
session ownership, hash, seven-day retention and size. Quotas: 4 MiB/artifact,
1,024 artifacts/store. Expired data is denied, not silently re-exposed. Operator
cleanup/export is explicit; secure erasure and automatic garbage collection are
not claimed.

## Network proxy (developer note)

`net_proxy` is a host-side, CONNECT-only allowlist proxy. It serves sandbox launches of the
Windows process-tree profile (N2, below), of the Linux `bubblewrap-tree` profile (next
paragraph) and of the macOS `seatbelt-tree` profile (listeners on `127.0.0.1` and `[::1]`, one
ephemeral port per run); the default Linux profile, the single-process macOS profile and the browser do not use it. Guarantees:

- Listens on loopback only (IPv4, plus IPv6 when available) or a mode-0600 Unix
  socket. Every request needs `Proxy-Authorization: Basic base64(run:<token>)` with a
  random per-run token, compared in constant time; otherwise 407. Anything but
  `CONNECT` gets 405. Header size and time are bounded.
- No TLS interception. The proxy relays bytes; with the optional SNI check it
  parses only the first ClientHello record (bounded, no TLS library) and closes
  the tunnel if the server name differs from the CONNECT host.
- Allowlist: exact `host:port` entries, merged for every tool call from the session policy,
  the hosts of the process and the user host list (see [Network approvals](#network-approvals);
  expired entries are skipped). No wildcards or suffixes. Hosts are
  lowercased, one trailing dot is stripped, non-ASCII names are rejected,
  userinfo is rejected, IP literals only when listed explicitly. Default port is
  443; the port must be in the grant. Unknown hosts are denied immediately.
- The host resolves a name once, every address must pass `runtime::public_ip`,
  and the connection goes to those addresses only. It never resolves again.
- Limits: concurrent connections, total bytes per run, idle timeout.
- Telemetry is counters only (allowed, denied by reason `not_allowed`,
  `private_address`, `bad_auth`, `limit`, `sni_mismatch`, bytes up/down). Host
  names of the proxy's own denials and uses appear only in the local run receipt
  (at most 32 denied and 32 used hosts) and never in metrics. The names of the
  hosts that are approved appear in the approval request (`description.reachable_hosts`), so they are
  stored with the session and reach exports and RPC/SDK events. Presets (Rust,
  Python, GitHub) are suggestions and grant nothing until approved.

Limits of the guarantees: the proxy pins the CONNECT host, the SNI and the
resolved IPs, but it cannot see the inner TLS or HTTP `Host`. Tunnels whose
ClientHello carries Encrypted Client Hello are refused (counted as
`sni_mismatch`). Allowlisted general-purpose hosts (for example github.com or
pypi.org) remain potential exfiltration channels. Unauthenticated peers only
hold short-lived pre-auth slots (2 s head deadline) and never a connection
slot. `RunReceipt.denied_hosts` is untrusted text from the sandboxed process:
keep it local and never send it to a model or render it unescaped. With
`Bind::Range` the WFP permit covers the whole range, so another local process on
a range port could receive sandbox traffic; the sandbox environment must point
only at the bound port, and `reserve_range` holds the unused range ports (and
fails if one is already taken). Unix sockets are bound inside a private (0700) staging directory next to the final path,
chmodded to 0600 and renamed into place; the process umask is never changed.

The account filters match with an access check against the socket's token. The payload token is a
lowbox, write-restricted token, so the blocks grant the account, ALL APPLICATION PACKAGES, ALL
RESTRICTED APPLICATION PACKAGES and the (empty) writer group, and the proxy permits grant the
account, exactly the manifest's package and the writer group. The normal pass always needs the
account SID, so no other user's token matches. With the account SID alone the condition never
matched the payload, and the loopback exemption of the network option opened every loopback port
(TCP and UDP). The RPC block is effective for the payload only since this fix, so a re-provisioned
sandbox needs requalification. Provisionings of earlier versions (manifest schema 7 or lower) are refused with
`sandbox_reprovision_required` and must be re-created; see
[provisioning](windows-process-tree-provisioning.md#what-the-filters-match).

The resource-assignment permits of the network option match the account alone (network schema
10). Schema 9 added TCP and local-port-0 conditions that never matched (the bind is classified
with the already chosen port), so every bind and therefore every connect was blocked; provisionings
of schema 9 are refused with `sandbox_reprovision_required` and must be re-created. Accepted
residual: during a run the payload can bind TCP/UDP sockets to local ports. It still cannot
listen, accept inbound or connect anywhere but loopback inside the proxy range, and the run holds
the range ports before launch, so they cannot be squatted; the worst effect is occupying a free
host port for at most the run's lifetime. The range is held (by the proxy in a networked run,
otherwise by a deny-all holder) because the permits cover every port of the range: if another local
program could take one, the sandbox could reach it; during a networked run `ww.exe` therefore
listens on all ports of the range (default 47820-47829) on `127.0.0.1` and `::1`.

The startup probe counts UDP as leaked only when it is observed. The host binds a UDP socket
next to each TCP decoy (loopback IPv4, loopback IPv6, the host's own address; outside the proxy
range) and the probe sends a datagram carrying a per-run random token to each; any datagram with
the token that arrives, including during a short drain window after the probe exits, fails the
check. The external UDP check is "open" only when a well-formed DNS answer (matching transaction
id, QR bit set) arrives from 8.8.8.8:53 or [2606:4700:4700::1111]:53; a local `send()` that
succeeds proves nothing, because for UDP the filter drops the datagram silently. Residual: an
outbound-only datagram to a truly external address whose reply is blocked cannot be observed by
the probe. The probe is a canary; the fence itself is the WFP filter set, which every launch
verifies exactly against the manifest. The host decoys observe outbound UDP directly for loopback
and the host's own address. Network schema 11 (filters identical to schema 10) carries the probe
that does this (schema 18 since the git settings, crash mode, proxy auth method and single-process mode below); provisionings of schema 10 are refused
with `sandbox_reprovision_required` and must be re-created.

### Git in an attached folder (parent entries, payload git settings)

Git stats every component of the absolute path before it creates a directory below it, and the
sandbox could not stat the parents of an attached folder. `ww sandbox attach` therefore adds one
explicit, non-inheritable entry with exactly `FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE`
to every directory strictly between the volume root and the attached folder, for the sandbox
principals that lack it there (the AppContainer package; the sandbox account where its group
memberships give it nothing, for example below `C:\Users\<host>`). What it exposes: the
attributes and timestamps of those parent folders and the fact that they exist; no listing, no
file names, no content, no permission reading, no write of any kind. The volume root is excluded
on purpose: git skips it, and changing its DACL has the widest blast radius. The entry is shown in
the attach preview before the administrator prompt, recorded in the journal before it is written,
and removed on detach (also by `ww sandbox remove`) unless another attachment still records it.
Nothing else on a parent changes: the entry is written through a handle on the exact directory
(never propagated to children) after its identity was checked, and the original DACL comes back
byte for byte. A parent that could not be changed only costs a warning; running `ww sandbox attach` again
on the already attached folder retries exactly the missing entries (journalled first, like the first
attach) and changes nothing else; with nothing missing it reports that nothing was changed.

Objects the sandbox created with permissions only for itself are handed back with no permission
entries (they cannot be opened, but can be deleted): detach lists each one, showing the path only
as sanitized data. The name is chosen by the sandbox, so no werkWorker text holds a command with a
path the sandbox chose. A command in a text uses the literal `"<path>"`, and the text names the
path once, as data. Each note gives generic advice to give the object the folder's normal
permissions, and detach does not re-inherit from a parent that may still carry sandbox entries.
An object the sandbox account still owns is listed in one of two ways:

- A file with a table name is protected configuration the sandbox wrote. The note gives the way out
  (delete it, and recreate it yourself if you need it) and says not to take it over.
- Any other file (for example a hard-linked file) keeps the note that taking ownership needs an
  elevated terminal: `takeown` on that file without `/r`, then `icacls` with `/reset` on that
  file.

A junction or symbolic link gets no reset advice (permission tools would act on its target): review
it and delete it if it is not needed.

A link inside protected configuration gets a text that names its kind, in the refusal of attach and
in the refusal of `ww sandbox review --accept`:

- A folder link (a junction, or a symbolic link to a folder): `rmdir "<path>"` in Command Prompt.
- A file link, or a file with several names: `del "<path>"`.
- Never `rmdir /s`, `del` on a folder link, or PowerShell `Remove-Item` on a link. These can delete
  what the link points to.

The host also passes the payload one `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n`
list (never a config file the payload could write): `credential.helper` empty (the copied Git's
system config would otherwise start `git credential-manager` as an msys shell, which cannot run in
the sandbox: an AppContainer may not create objects in the global namespace, so no msys `sh` or
`bash` runs there), for an attached workspace `safe.directory` = that folder and that folder `/*`
(not `*`, not other folders; the host-owned repository would otherwise be "dubious ownership"),
and with the network option `http.sslBackend=openssl` and `http.proxyAuthMethod=basic`. The runner accepts exactly this shape.
`.git` stays write-denied for the sandbox; `safe.directory` only lets git read it. Schemas 17 and
18 (the current ones: 17 without, 18 with the network option) carry the runner that accepts these keys; every provisioning of an older schema (5 to 16) is refused with
`sandbox_reprovision_required`, each with the reason of its own schema (filters that did not cover the app
container, a proxy permit that never matched, a network self-check that misread blocked UDP, a runner that cannot pass git
settings, a runner whose crash opens an error dialog, (schema 15) a runner that rejects `http.proxyAuthMethod`, or (schemas 14 and 16) a runner whose single-process mode blocked the payload's console host), and must be re-created; only the removal tools still read them.

Known limits: AppContainer processes may not create objects in `\BaseNamedObjects`, so msys
(Git for Windows) `sh.exe` and `bash.exe` fail to start in the sandbox (`NtCreateDirectoryObject`,
0xC0000022). Git hooks, `!` aliases and credential helpers that are shell scripts therefore do not
run there; for the payload's git the host sets `credential.helper` empty.

Error codes: `proxy_host_denied`, `proxy_private_address`, `proxy_auth_failed`,
`proxy_limit`, `proxy_bind_failed`, `network_probe_failed`, `network_unavailable`
(category `sandbox_denied_network`). A run that carries approved hosts and cannot get the network does
not start: `network_probe_failed`, `proxy_bind_failed` and every other run-time reason are reported as
`network_unavailable` (see [Network approvals](#network-approvals); the guide entries of the first two
stay).

Windows wiring (N2): the proxy is started only for a run of a provisioning that has the
network option and only with approved hosts (a run with approved hosts on a provisioning without the option does not start: `network_unavailable`); the sandbox reaches it through four TCP loopback permit
filters (no receive permit), two listen blocks and a package loopback exemption; the proxy holds
every range port exclusively (`SO_EXCLUSIVEADDRUSE`, IPv4 and IPv6), a startup probe checks the fence from inside, the
runner accepts exactly the host-set proxy variables, and refused host names stay in a local,
sanitized, in-memory note that the tool result refers to by an opaque id. See
[provisioning](windows-process-tree-provisioning.md#network-for-approved-hosts-optional).

Linux wiring (tree profile only): a run with at least one approved host and a trusted CA bundle
gets the network only through a per-run proxy. The proxy runs in the host. Its listening socket
is opened inside the job's own network namespace (`127.0.0.1:47820`, private to that
namespace): a forked host child joins the user namespace that owns the sandbox's network
namespace and then the network namespace, binds and listens, passes the socket back with
`SCM_RIGHTS` and exits. No werkWorker code runs in the sandbox's mount or PID namespace; a short-lived host helper enters only its user and network namespace to bind the listener, and exits before the payload starts. No host port is bound and no
host socket is mounted. The sandbox has no other route: direct TCP, UDP, IPv6 and DNS fail
and the seccomp filter blocks vsock and packet (`AF_PACKET`) sockets; raw IP sockets need `CAP_NET_RAW`, which the sandbox does not have. Before the gate script is written
the host checks that the sandbox process is in the admitted scope, that the namespace-owning
user namespace belongs to the host user (a setuid bubblewrap fails this check) and that the
received socket is the right one; any failure ends the run with `network_unavailable` before the
payload starts, and the scope is killed and confirmed empty. The per-run token and the proxy
variables reach bubblewrap through `--args` from a sealed memfd, never a command line, and the
systemd scope has the fixed description `werkWorker job`. `/etc/ssl/certs` is mounted read-only
after the bundle was checked (owned by root, not writable by others, all directories above
likewise); without a trusted bundle a run with approved hosts does not start
(`sandbox_network_ca_missing`). Cargo is online only when both
`index.crates.io:443` and `static.crates.io:443` are approved (`CARGO_HTTP_PROXY`,
`CARGO_HTTP_CAINFO`); otherwise `CARGO_NET_OFFLINE=true`. An unapproved host gets `403` with
`proxy_host_denied`, a request without the token `407`. The same limits as above apply.

### Network approvals

Approved hosts follow one model on macOS, Linux and Windows, on every filesystem. The design record,
with the decisions and their costs, is [Network approvals: design](network-approvals-design.md); the
commands are in [Network approvals](sandbox-commands.md#network-approvals).

- **Inputs.** The allowlist of a tool call is built in one place from: the session policy (chosen by
  the host; a `net.proxy` deny or hard-deny empties everything), the hosts of the process
  (`--net-allow`, `--net-preset`, the `net.proxy` grants of `--grants`; in memory, never stored with a
  session, gone with the process) and the user host list `network-hosts.json`
  (`ww sandbox net allow --global`). `ww run`, `ww tui` and `ww resume` read the list by default; `ww rpc`
  only with `--net-user-hosts`, so a trusted host keeps exact control of its sessions; SDK hosts opt in by
  setting `NativeSandboxConfig::net_user_hosts_file`. `--net-off` makes one process use no approved host
  from any source and is never stored. Nothing in a repository grants a host; per-project approvals of
  older versions are not read.
- **The list is trusted like `native-sandbox.json`.** It is one of the files of
  [Trusted files in the configuration folder](#trusted-files-in-the-configuration-folder): at most 256
  entries and 64 KiB, opened without following links, and the file and every folder from
  `<config root>/werkworker` down to it must pass the one folder rule, the same on macOS, Linux and
  Windows. It lives in the hard-protected configuration folder, so no backend lets a sandboxed workspace
  contain or lie inside it. Writers take a separate lock after the confirmation and rename a temporary
  file over the list. A list that fails the checks is never used and never rewritten.
- **An untrusted list stops every sandboxed start (D12).** A list that exists but fails a trust check
  (`network_hosts_untrusted`) or does not parse (`network_hosts_invalid`) makes every process start of a
  process that reads the list fail before the program starts, even with an empty allowlist: a tampered
  file is a signal, not something to swallow. A process that switched the network off (a `net.proxy` deny
  in `--grants`, or `--net-off`) does not read the list and fails nothing. The refusal that reaches the
  model and the stored session carries the code and a fixed text without the path; the path and reason
  appear locally. A list that breaks while an approval is pending refuses the start too: the engine
  computes the hosts of a gated call again after every wait (approval, browser operator) and before the
  start, with the same merge as at the beginning of the call, so a broken list, a revoke or a
  `net.proxy` deny is never overtaken by a dialog that was already open. A call that has not started uses
  the hosts current at its start; if its host set differs from the one the dialog showed, it ends with
  `sandbox_contract_changed` and `executed: false` (on a sandbox that cannot serve hosts, a host added
  meanwhile ends with `network_unavailable` instead, also `executed: false`: the failure rule runs
  first). Browser tools never use the approved hosts; for them only this refusal applies. A running job
  keeps the hosts it started with. The exact rule: a policy change (a revoke, a `net.proxy` deny) applies
  to every call whose start is not announced yet, and the list file counts as it was at its last read,
  just before the start.
- **Every approval is visible.** `ww sandbox net list` and the doctor show the list and its path; the
  approval dialog lists the effective hosts with their origin ("your user list (every project)", "this
  process (--net-allow, --net-preset or --grants)", "the session policy"). The approval binds the exact
  host set through `hosts_digest`.
- **Every approval is revocable and deletable.** `ww sandbox net revoke --global <host>`, `ww data purge
  --kind network-hosts` (the list needs `--include-config`) and `ww uninstall` ([cleanup](cleanup.md#network-approvals)).
- **Global scope is explicit.** `allow` has no default scope (`net_scope_required`); `--global` asks `[y/N]`
  every time, shows the scope ("every project, including repositories you do not trust") and names hosts
  that accept uploads (`github.com` accepts pushes; the `rust` preset holds only the two download hosts of
  cargo, not `crates.io`, the API host of `cargo publish`). Programs in the sandbox can send data to every
  approved host, not only download from it.
- **The failure rule.** When the allowlist is not empty and the sandbox cannot serve it, the process start
  fails before the program starts with `network_unavailable` (the message holds the reason, the fix for the
  platform and the way out: `--net-off` or `ww sandbox net revoke --global <host>`) or
  `sandbox_network_ca_missing`. There is no offline fallback. Sandboxes that can serve hosts: the macOS and
  Linux process-tree profiles with a trusted CA bundle, and the Windows process tree set up with
  `--network`; every other profile fails. It is checked in the engine before any approval, at preparation,
  at execution and at launch (`failed` with `executed: false`, also for a failure that only shows at
  execution or launch, such as a listener, a proxy or the fence check, and for
  `sandbox_contract_changed`, a host set that changed after the preparation). Messages carry no host names and no paths
  below your home folder; see [Text that reaches the model](#text-that-reaches-the-model). Browser tools never use approved hosts.
- **Known differences (documented, not closed).** The trust source of the CA bundle differs (a root-owned
  system file on macOS and Linux, a hash-pinned copy made at setup on Windows); cargo is always offline on
  Windows (`ww sandbox fetch` loads dependencies); Windows needs `ww sandbox setup --network`. Other network
  approvals of the saved tool policy (`http.fetch` origins, connectors, browser site rules) still depend on
  a durable workspace identity and diverge by platform; they belong to a later round.

## Trusted files in the configuration folder

Some small files of ww carry authority: a changed `config.json` sends prompts and the API key to
another server, a changed grants file lets the model run processes, a changed host file selects the
sandbox. ww keeps them in one folder, the **anchor** `<config root>/werkworker`, and reads and writes
every file below it through one reader and one writer (`src/trusted_file.rs`). The model is the same on
macOS, Linux and Windows. The config root is `%APPDATA%` on Windows, and elsewhere an absolute
`$XDG_CONFIG_HOME`, else `$HOME/.config` ([Folders and environment
variables](cleanup.md#folders-and-environment-variables)).

### The files, and what happens when one fails

| File | Missing | Untrusted, too large or unreadable | Does not parse |
| --- | --- | --- | --- |
| `config.json` (saved connection) | Defaults | Not used. The form starts from defaults and shows the reason, with the file named and the fix. Continue works only with a trusted connection file. | Defaults, plus "invalid" |
| `connections/<fp>.json` | None | Not used; the form shows one line with the reason | Not used; one line |
| `workspace-access/v2-<fp>.json` (saved grants) | None | Loud error, with the fix | Error |
| `workspace-access/hint-v2-<fp>.json` | Hint shown | Hint shown (it grants nothing) | Hint shown |
| `ui.json` (layout, 65,536 bytes at most) | Compact layout | Compact layout, and the reason once in the TUI | The same |
| `profiles/<name>.toml` | `unknown_profile` | Loud error, with the fix | `invalid_profile` |
| `observe-api-key` (4,096 bytes at most) | `observe_key_missing` | Loud error, with the fix | `observe_key` (not valid UTF-8) |
| `native-sandbox.json` | No host configuration | The start fails with `invalid_sandbox_config`; `ww data` lists `untrusted: <reason>` (`unreadable: <reason>` when the read of the content itself failed, `invalid: <reason>` when the trusted file is not a valid configuration) | `invalid_sandbox_config` |
| `network-hosts.json` and its lock | No approved hosts | `network_hosts_untrusted`: every sandboxed start fails ([D12](#network-approvals)) | `network_hosts_invalid` |

The profiles of a workspace (`.werkworker/profiles`) are not part of this. No file grants anything by
being missing: a missing file is read as missing, and so is a path below a regular file (a file
where a folder of the path should be; nothing can exist there, on every platform). Writers still
refuse in that case. Saving `config.json` or a connection replaces an
untrusted file only when every folder on its path passes the rule. A folder that fails is reported
and nothing is written into it.

### The folder rule

When a file exists, the file and every folder from its folder up to the anchor (the anchor
included) must pass:

- **No link.** Unix: no symbolic link. Windows: no reparse point of any kind, junctions and cloud
  placeholders included. A link at `werkworker` itself is refused too. A file is also opened without
  following a final link.
- **The owner** is this user or root. On Windows it is this user, Administrators or SYSTEM; the owner
  of a folder is checked there too.
- **Nobody else can write.** Unix: group and others have no write bit. macOS, in addition: no
  extended ACL entry lets another account write (write, append, delete, change attributes, security
  or owner; inherited entries count). Every group counts as another account, `admin`, `staff` and
  `everyone` included, because an `admin` entry gives write without `sudo`. An entry whose
  qualifier cannot be resolved means trust cannot be established. An inherit-only entry on a folder
  is skipped, because it does not apply to the folder. Windows: no access list entry grants write to
  anyone else (inherit-only entries are skipped, as on macOS). Any allow entry that is not a plain
  allow entry (a compound, object, callback or callback-object allow entry) is refused whatever its
  mask, because ww cannot judge what it grants; deny, audit and alarm entries are not a reason.
  Remove such an entry with `icacls`. Linux needs no ACL code on local
  filesystems: the group bits of the mode are the ACL mask.
- **Above the anchor nothing is checked.** Links there are followed and the folders are not
  examined, on every platform.

The order is the same everywhere: file type, the file's owner, mode and ACL, every folder up to the
anchor, then the size, then the content. "Untrusted" therefore wins over "too large".

**A missing file stays missing.** The rule applies only to a file that exists. If the file is not
found, the result is "missing", whatever state the folders are in. A 0775 folder without the file
is fine. With the file, it is untrusted.

**Writers** walk from the anchor down to the file's folder. A folder that exists is checked. A
missing folder is created alone, private (0700, or the protected access list on Windows), and then
checked; nothing is created inside a folder that has not passed. The file is written to a temporary
file next to the target (mode 0600, created exclusively without following links), flushed and renamed
over the target. On macOS every new file and folder, the lock file included, is created without
inherited ACL entries, and the new object is checked afterwards; on Windows it gets the protected
access list. The observe key is created exclusively and never replaced without `--force`.

### Threat model

The rule defends against **other local accounts**. A principal that can write a folder above the
anchor can swap the anchor between the check and its use, on every platform. The rule does not
defend against that, because such a principal already controls the user's home. The configuration
folder is hard-protected: no sandboxed workspace can contain it or lie inside it.

### The codes

- **Readers.** `trusted_file_untrusted` when something that exists fails the rule or cannot be
  inspected (any error other than "not found" while opening, stat-ing or reading the owner, mode,
  ACL or access list of the file or of a folder). `trusted_file_too_large` for a file over its limit.
  `io_error` only when reading the content fails after the checks passed.
- **Writers.** `io_error` when the system refuses a stat, a creation, a write, a flush, a rename or a
  removal. `trusted_file_untrusted` when something at a path fails the rule: a non-folder where a
  folder must be, a link, the owner, other writers or the ACL.
- **Specific codes.** The host configuration reports `invalid_sandbox_config` (also for a failed
  stat), the host list `network_hosts_untrusted`, the observe key `observe_key_exists` (an existing
  key or a link at its path), `observe_key_missing` and `observe_key`.
- The inspection text is `cannot inspect <path>: <error>`. Two read paths treat a failed inspection as a
  hint and not as authority: the fallback of `ww sandbox doctor --audit` and the support check of
  the net CLI. The start itself loads the host file loudly.

### The upgrade fix

Older versions created `werkworker`, `connections` and `workspace-access` with the umask (0775 under
umask 002), and `ui.json` as 0664. Newer versions refuse them. Every refusal ends with the exact fix
for its fault:

- **A folder writable by group or others.** Run `find '<anchor>' -type d -exec chmod go-w {} +`. It
  changes folders only and never follows a link.
- **A file writable by group or others.** The message says that another account may have changed it.
  Check its content, then run `chmod go-w '<file>'`, or delete it. A file that root owns needs root
  for this: the message says "ask root to run".
- **A foreign owner.** Replace the folder with one you own, or delete the file.
- **A link.** Replace it with a real folder or file.
- **macOS ACL.** Run `chmod -N '<path>'`. For a file, check the content first.
- **Windows.** The message names the principal that can write. For a file it gives the same content
  advice.
- A `'` in a path is written as `'\''` in these commands.

`ww sandbox setup` (macOS and Linux) tightens folders only and never changes a file. A file that
fails the rule is listed under "Files to check", and a loose host file is refused. The reason is that
a writable file may hold another account's content: removing the write bit would turn possibly foreign
content into trusted content. The advice `chmod -R go-w` is not given anywhere, because it does exactly
that. Windows has no automatic tightening.

Residual risk: an account that opened a file for writing while the file was writable keeps that open
descriptor after your `chmod`. If in doubt, delete the file and let ww write it again.

### The uninstall and purge interlock

An unusable host file means "cannot tell". If `native-sandbox.json` is present but untrusted,
unreadable or invalid, ww cannot tell whether a sandbox provisioning (Windows) still exists. So
`ww uninstall` refuses with `uninstall_provisioned`, and `ww data purge --kind host-config` protects
the file, with the reason and the fix in the message. A missing file still means "no provisioning".
`ww uninstall` keeps `profiles/*.toml`, which you write yourself. The folder `werkworker` therefore
stays while profiles exist.

### The bubblewrap launcher (Linux)

The launcher runs on the host before any isolation, so another account that could replace it would
get code execution as you. Before ww starts a launcher, whatever its source (`/usr/bin/bwrap`, the
hand install in `<data home>/werk-worker/tools/bubblewrap`, `--bubblewrap PATH`, or a library
caller), the canonical file must be a regular file, owned by you or root, and not writable by group or
others. The same holds for every folder from the anchor down to it. The anchor is
`<data home>/werk-worker` for a launcher inside it (the canonical path must then stay inside; a link
out of it is refused), and the file's own folder otherwise (for example `/usr/bin`). Folders above the
anchor are not checked. The check runs at the start and when the sandbox description is built for
the doctor and for approvals; the canonical path that passed is the one that runs and the one that is
hashed. A launcher that fails gives `sandbox_unavailable` with `Bubblewrap launcher <path> is not
trusted: <reason>` before anything runs. Inside the data anchor the fix for a folder is the folder
command above. A launcher file that others could write is not fixed with `chmod`: reinstall
bubblewrap as [Setup](setup.md#bubblewrap-linux) describes. For a system folder, ask its owner.

### Text that reaches the model

Network setup failures (`network_unavailable`, `sandbox_network_ca_missing`) reach the model and the
stored session. They are built in one place (`src/runtime/net_failure.rs`), and a source scan test
enforces that. The detail in their text is a fixed sentence or the kind of the system error. It holds
no path, no host name and no lower error message. You find the real cause locally: `ww sandbox doctor`
shows persistent causes (on Windows in `capabilities.network_proxy.cause` and a `Cause:` line, which
stay local; the error that a run gets stays fixed). Two causes are not shown on purpose: why the
allowlist proxy could not start (for example a busy port), and which check of the macOS start gate
failed in a network run.

### Residual risks

- Windows refuses every reparse point on the folder chain, cloud placeholders and volume mount points
  included. Unix refuses only symbolic links. Windows is stricter here and fails closed.
- NFSv4 or CIFS on Linux, and SMB on macOS, show mode bits that may not reflect grants made by
  server-side ACLs.
- On macOS, a file system where the ACL cannot be read (SMB, FAT) makes the files untrusted. This fails
  closed.
- Redirected AppData with extra principals (for example Domain Admins with write access) makes the
  files fail the check. The message names the principal.
- A principal that can write above the anchor is not defended against (see the threat model).
- An account that kept a file open for writing keeps that descriptor after your `chmod` (see the
  upgrade fix).
- `sessions.sqlite` is not covered yet. It holds stored session policies, and its folder is created
  with the umask. A `sessions.sqlite` that another account can write could change a stored policy
  until session resume applies the folder rule to it.
- The review store and the macOS job folders keep their own trust models; the ACL check is not
  adopted there yet. The browser runtime under `<data home>/werk-worker/tools/browser` runs inside the
  sandbox.

## Delegated workers

Children inherit grants and may only narrow tools/workspace write access. Fresh
conversations are context separation, not separate filesystem containers. Parent
revocation, cancellation and expiry remain effective for new child tool starts;
reusable approvals are not inherited. Child results are untrusted data. Active
children, nesting and total tree model requests are bounded. A child cannot
address another root through the delegation tools. `read_only` restricts workspace
writes, not independently granted network-write brokers. See [subagents](subagents.md).

<a id="protected-workspace-targets-file-tools"></a>

## Protected paths

Some files in a project can run code or carry secrets, even though they look like data: git hooks, editor tasks, build configuration, `.env` files, and werkWorker's own settings. One table names them. It is enforced at two points:

- **File tools** run on the host. They check every target against the table and refuse it, or ask for a one-time approval ([File tools](#file-tools)).
- **Commands** run in the OS sandbox. Each platform enforces the table with the means it has. Where it cannot prevent a change, it detects the change after the run and blocks the next start until you have reviewed it ([Commands in the sandbox](#commands-in-the-sandbox), [Post-run check and review](#post-run-check-and-review)).

The table has a version (`POLICY_VERSION`, now 1). Every sandbox descriptor on macOS and Linux carries it as `protected_paths`. The matcher is one platform-neutral module (`src/protected_paths.rs`). What each platform does, side by side: [Protected paths on each platform](cross-platform-sandbox.md#protected-paths-on-each-platform). What is not covered: [Limits of the protected-path policy](#limits-of-the-protected-path-policy).

### The protected-path table

Names match as consecutive path components at any depth. Where a name has a slash (`.github/workflows`), both components must follow each other.

| Class | Entries | File tools | Commands in the sandbox |
| --- | --- | --- | --- |
| werkWorker state | `.werkworker`; werkWorker's own settings, data, state and store folders, when they lie inside the workspace | Read and write refused, no approval possible | Unreadable and unwritable. A workspace that contains the settings, data, state or store folders is refused (macOS, Linux, Windows) |
| Repository | `.git` (a folder or a file) | Read free. Write refused | Readable. Not writable |
| Auto-run | `.husky`, `.vscode`, `.github/workflows`, `.idea`, `.devcontainer`, `.pre-commit-config.yaml`, `.cargo/config.toml`, `.cargo/config`, `rust-toolchain.toml`, `rust-toolchain`, `.npmrc`, `.yarnrc.yml`, `.yarnrc`, `.pnpmfile.cjs` | Read free. Write only after "Allow once" | Readable. Not writable |
| Secrets | A file whose name starts with `.env`, except `.env.example`, `.env.sample` and `.env.template`; a file ending in `.pem`; a file ending in `.key` | Read and write only after "Allow once" | Unreadable and unwritable |

Further rules:

- werkWorker's own folders (the settings, data and state folders) are protected for every value of `XDG_CONFIG_HOME`, `XDG_DATA_HOME` and `XDG_STATE_HOME`: unset, empty, relative or absolute ([File tools](#file-tools)).
- Only the last component decides whether a file is a secret. A folder is never a secret: a virtual environment `.env/` and a bundle `x.key/` are ordinary folders.
- `.gitignore`, `.gitattributes`, `.gitmodules`, `.github/dependabot.yml` and `.env.example` are not in the table and stay writable.
- Dependency trees (`node_modules`, `site-packages`, `dist-packages`) are special for commands: repository and auto-run names inside them are exempt, because package managers install such files. werkWorker state and secrets are not exempt ([Commands in the sandbox](#commands-in-the-sandbox)).
- A change to the table raises `POLICY_VERSION`.

### File tools

The file tools run on the host, so edits to repository or werkWorker metadata can mean host code execution (git hooks, `.git/config`, workflows, a build configuration that cargo or npm reads with your rights) or redirected egress (`.werkworker/werk-config.json`). A secret read can put a secret into the model context.

**Two tiers.**

| Tier | Targets | Effect |
| --- | --- | --- |
| Hard | `.werkworker` (read and write); any `.git` component (write); and, when they lie under the workspace (for example a home directory used as the workspace), werkWorker's own directories: the settings directory (`<config root>/werkworker`), the data and state roots (`<data home>/werk-worker`, `<state home>/werk-worker`; on Windows `%APPDATA%\werkworker`, `%LOCALAPPDATA%\werk-worker`, `%LOCALAPPDATA%\werkWorker\fetch` and `%LOCALAPPDATA%\werkWorker\sandbox`), and a custom `--store` database with its `-wal`, `-shm` and `-journal` files, `.owner.lock` and the `artifacts` directory beside it | Refused with `protected_path`; no approval can unlock it. Checked in prepare and again in execute of `files.read`, `files.write`, `files.edit`, `files.insert`, and for the search root of `files.list`, `files.find`, `files.search` and `files.read_image`. Recursive discovery (`files.list`, `files.find`, `files.search`, also with `hidden: true`) skips every entry whose read is refused, including these directories, and `files.search` checks again before each read |
| Allow once | Writes to the auto-run entries; reads and writes of secret files | The normal policy decision is computed first; a protected path only turns an `Allow` into a one-time `Ask` labelled "protected path" (`protected_path` in the approval description, present only for these calls). A `Deny` (no grant, no approval possible, read-only workspace) stays a `Deny`. Remembered grants, path grants, `.` grants, `ToolPermission::Allow`, full-access mode and run-local similar approvals never satisfy it. Only `AllowOnce` or `Deny` is accepted as the answer (`protected_path_approval` otherwise) |

`werk.fetch_output` and the on-disk check refuse every path that would need an approval, because they cannot ask.

**Search never returns secrets.** `files.search` does not return the content of a file whose read is not free. It counts such files and reports `skipped_protected: N`, without their paths. A file with several names (a hard link) is skipped and counted in the same way, unless it lies in `.git` or a dependency tree. A secret file is read only with `files.read` and an approval. `files.list` and `files.find` still show the names of secret files.

**No hash of a protected file.** A hash of a file is a way to confirm a guess about its content. So werkWorker never hashes, or compares the hash of, a file that the file tools may not read for the model. These answer `protected_path` for werkWorker state, secrets, and files with several names outside `.git` and dependency trees:

- verification paths (`verification.paths`);
- the entry checks of the browser: the validation of a page entry and `entry_sha256`;
- `files.write` with `expected_hash` on a file with several names.

The working-state observation shows such a file as `unverified`, with no hash.

`files.write` needs `expected_hash` to replace an existing file. Without it, it only creates a new file and gives `write_conflict` for an existing one. So an existing file with several names (outside `.git` and dependency trees) can no longer be replaced with `files.write` at all. Remove the other name first. `files.edit` and `files.insert` refuse these files too, because they read the content first.

**Files with several names.** On macOS and Linux the file tools refuse the content of a regular file with more than one name when it is requested under a free name, except inside `.git` and dependency trees and under a name that you approved once. The message is "This file has several names (hard links) and may be a protected file, such as a secret, under another name; file tools do not return its content". On Windows the file tools refuse every file with several names, with the code `file_limit`. Details and limits: [Limits of the protected-path policy](#limits-of-the-protected-path-policy).

**werkWorker's own folders.** The settings, data and state folders of werkWorker (see the table above) are protected for every value of `XDG_CONFIG_HOME`, `XDG_DATA_HOME` and `XDG_STATE_HOME`: unset, empty, relative or absolute. The code paths that compute these homes treat an empty or a relative value differently, so werkWorker protects the folder below the value as given (made absolute against the current folder) and the folder below the default (`~/.config`, `~/.local/share`, `~/.local/state`). An absolute value gives exactly one folder.

**Names are compared folded.** The matcher is case-insensitive and folds Unicode look-alikes (Kelvin sign, long s, dotless and dotted i, ligatures such as `U+FB02`, full-width and mathematical letters). It ignores zero-width and bidi format characters, so a name that differs from a protected name only by such characters is refused like the protected name. The crate does not depend on `unicode-normalization`, so the fold is a hand-written table. In addition, a non-ASCII component whose fold consists only of ASCII letters, digits, `.`, `-` and `_` and starts with `.` or with the stem of a protected name (`git`, `werkworker`, `werk-worker`, `vscode`, `husky`, `github`, `workflows`, `env`, `rust-toolchain`) is refused as a possible spelling of a protected name. Other non-ASCII names (`kılavuz.md`, `ﬁnal.txt`, `İzmir.csv`) stay ordinary.

**Windows short names.** A component of the form `<prefix>~<digit>` is refused when `<prefix>` is a case-insensitive prefix of a protected name without its leading dot (`WERKWO~1`, `GIT~1`, `VSCODE~1`, `HUSKY~1`, `GITHUB~1`, `ENV~1`). `notes~1.txt` stays allowed. The stems also cover every part of a table entry, so `CONFIG~1` is refused anywhere, and the final names of the hard directories (`WERK-W~1`).

**The real path is checked too.** On macOS (`fcntl(F_GETPATH)`) and Windows (`GetFinalPathNameByHandleW`) the execute step reads the real path of the opened target, or of its parent plus the leaf when the target is missing or cannot be opened. It runs the matcher on the path relative to the canonical workspace root. A spelling or 8.3 alias that the lexical check missed, but that the volume resolves to a protected name, is refused as well. It is also refused when it needs a stricter level than the requested spelling: an approval cannot be asked at that point. A directory is never a secret there. A target that exists but whose parent cannot be opened is refused. On Linux, `openat2` refuses links.

**Without a prompt.** A run without an approval prompt cannot write auto-run entries and cannot read or write secret files. The `ww run` prompt reads standard input; closed input means deny. A host that never answers an approval (for example a headless SDK host) waits until the approval expires (24 hours). Such hosts should answer it or deny it.

`Workspace::write` itself is not restricted, so the host's own project save keeps working.

### Commands in the sandbox

Commands run in the OS sandbox, which cannot ask. Each platform enforces what it can before the run and checks the rest after it.

**macOS.** The Seatbelt profile prevents the changes. `src/runtime/macos_protect.rs` generates its protection block from the table, and the block is part of the hashed profile (single-process profile version 10, tree profile version 4). The rules:

- Writes below `.git` and below every auto-run entry are denied at any depth, whether the object exists or not. So `git init`, `git commit` and a new `.vscode` are denied.
- The first part of a multi-component entry (`.github`, `.cargo`) cannot be created, renamed or linked into place, so `.github/workflows` and `.cargo/config.toml` cannot be planted that way. Writing inside an existing `.github` stays possible.
- `.werkworker` is unreadable and unwritable at any depth, also in a read-only workspace and inside dependency trees. Its metadata stays readable (`ls -la`).
- Secret files that exist at launch are unreadable and unwritable, including their hard links. Folders that hold a protected object cannot be deleted, renamed or have their mode, ACL or flags changed. Bare-repository-shaped folders and the targets of `gitdir:` and `commondir` files inside the workspace are write-protected too. The list of paths is passed as parameters: 16 KiB for each of 28 slots (16 for secrets, 4 for these extra repository objects, 8 for folders), at most 448 KiB for all; more than that is refused with `sandbox_scan_limit`.
- Cloning a directory (`clonefile`) is denied.
- The rules cover the spellings that APFS treats as the same name: both cases of each letter, U+212A for `k`, U+017F for `s`, and the ligatures `ﬀ` to `ﬆ` and `ß`.

A new secret file that a command makes is not prevented; it is noted and protected from the next run on.

**Linux.** Bubblewrap mounts existing objects, and the check after the run finds new ones. Before the run, a scan of the workspace lists every protected object. The mounts follow the workspace bind:

- Existing `.git` and auto-run objects (writable workspaces) are bound read-only, from descriptors opened beneath the pinned root. A read-only workspace needs no mount for them.
- Existing `.werkworker` folders get an empty read-only tmpfs; other state objects and every existing secret file get `/dev/null` bound over them. This applies also in a read-only workspace and inside dependency trees.
- At most 1,500 objects and 256 descriptors; more is refused with `sandbox_scan_limit`.
- A command can create an object that does not exist at launch (`git init`, a new `.vscode`, a new `.werkworker`). The check after the run finds it, reports it at once, and blocks the next start. An existing `.git` stays read-only, so `git commit` fails there.
- A writable launch is exclusive: while another run of the same, a nested or an enclosing workspace is live, it is refused with `sandbox_busy`.

**Windows.** The policy applies to project folders attached with `ww sandbox attach` for the process-tree profile. The primary workspace gets no deny list and is not scanned; it is refused only when it holds werkWorker's own folders. For an attached folder:

- Attach writes deny entries on the objects that exist: writes for repository and auto-run objects; reads and writes for `.werkworker` and for secret files (`.env*` without the three templates, `*.pem`, `*.key`). Folder entries that are missing at the root get a placeholder with the same entries. The folders that hold protected objects cannot be deleted or renamed.
- Every start checks that the deny entries are still there and scans the folder for objects that were not protected: a link named like an entry or like the first part of one (`.github`, `.cargo`) refuses the start until it is removed, and so does a table-named object that the sandbox owns (below). An attachment made by an older version is refused at the start until you detach and attach it once.
- **Secret files** (`.env*` without the three templates, `*.pem`, `*.key`; the project's own `secret` lines too):
  - Existing at attach: no access for the sandbox (deny read and write).
  - Made by you after the attach: protected at the next start, by the same deny. This covers any depth, also below dependency trees and inside protected folders such as `.git`. It does not cover a protected folder that the sandbox owns. The receipt names the file: "protected new secret file (the sandbox can neither read nor change it): <path>".
  - Made by the sandbox: open to the sandbox, because the owner can change the permissions of its own file (the text under Windows in the limits below).
  - A file with several names, or a file of another account, is not protected. The receipt says so: "secret file NOT protected (has several names (hard link)): <path>", or "(is owned by another account)", or "(its permissions could not be changed)", or "(it could not be checked)". Below a dependency tree, a file with several names is skipped without a note.
  - The secret part of the scan never refuses a start and never makes a finding. A folder that cannot be listed gives "secret files below this folder were NOT checked (the folder cannot be listed): <path>" (the other reasons are "an entry cannot be read" and "an entry's metadata cannot be read"). A scan that reaches its limit gives "secret files were NOT all checked (the check reached its limit); <n> folder(s) left, the first: <path>".
  - The receipt shows at most 10 secret lines, with the "NOT checked" lines first, then "NOT protected", then the protected ones. More become one line: "... and <n> more secret file notes (<p> protected, <q> NOT protected or NOT checked)".
  - Detach removes these entries like all others. Nothing in this list has run on Windows here; the tests run in CI.
- After the run, a table-named object that the sandbox made is a blocking finding. A repository folder `.git` that the sandbox made is the exception: git refuses it while the sandbox owns it, so it is inert and only reported (see [Limits](#limits-of-the-protected-path-policy)).
- **An object with a table name that the sandbox owns can only be deleted.** `ww sandbox review --accept` refuses it with `review_unresolved`, and every start refuses it too. The reason: as the owner, the sandbox keeps the right to change the object's permissions (WRITE_DAC). It can rewrite an accepted object in place without changing its identity, so neither a deny entry nor the identity check after the run could hold it. werkWorker never takes ownership of it. File tools write as you, so a file written after "Allow once" is yours and stays protected.
- Attach is stricter than before ([Limits](#limits-of-the-protected-path-policy) lists the consequences): it refuses a folder that holds a table-named object the sandbox owns, and a link inside a protected folder.

**Dependency trees (all platforms).** Below a `node_modules`, `site-packages` or `dist-packages` folder, repository and auto-run names are exempt: package managers install `.github` folders, `.npmrc` files and nested repositories there, and a build there must keep working. werkWorker state (`.werkworker`) and secrets are not exempt. The folder names are compared with the same fold as the table. A dependency-named folder inside a protected folder is not a dependency tree.

**The payload environment.** Git and hook runners inside the sandbox get their settings only through environment variables, never through a file in the workspace. On macOS and Linux (`src/runtime/payload_env.rs`) the payload gets:

```text
GIT_CONFIG_COUNT=4
GIT_CONFIG_KEY_0=credential.helper       GIT_CONFIG_VALUE_0=
GIT_CONFIG_KEY_1=core.hooksPath          GIT_CONFIG_VALUE_1=/dev/null
GIT_CONFIG_KEY_2=core.fsmonitor          GIT_CONFIG_VALUE_2=false
GIT_CONFIG_KEY_3=safe.directory          GIT_CONFIG_VALUE_3=<workspace>
GIT_OPTIONAL_LOCKS=0
HUSKY=0
```

`<workspace>` is the canonical workspace path on macOS and `/workspace` on Linux. The descriptor lists the same entries, so a change asks for approval again. `HUSKY=0` keeps `npm install` working: hooks are not installed by sandboxed runs. On Windows the host passes `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_n` and `GIT_CONFIG_VALUE_n` too (`src/runtime/windows_git_env.rs`), with another list: an empty `credential.helper`; for an attached folder `safe.directory` (the folder, and the same with `/*`); with the network option `http.sslBackend=openssl` and `http.proxyAuthMethod=basic`. It sets no `HUSKY` and no `core.hooksPath`.

### Post-run check and review

The check runs after every sandboxed command on macOS and Linux, on every path: success, failure, timeout, cancel, spawn error and output error. It runs once the run's processes are confirmed gone. Windows has its own check of attached folders (below).

**How it works.** Before a command starts, the scan records every protected object by identity (device, inode, kind, size, change time) in a run file in the review store, and holds a lock on it for the whole run. After the run, a second walk compares the folder with that baseline. These are findings:

- a new object with a table name (`.git`, an auto-run entry, `.werkworker`) at any depth outside dependency trees;
- a new repository-shaped folder, a `.git` file, a link named like an entry, or a file with more than one link that is named like an entry;
- a protected object that was replaced, changed, or can no longer be reached (also a folder that was made unsearchable);
- a check that could not finish.

New secret files are not findings. A new secret file outside dependency trees is a note; it is protected from the next run on. A new secret file inside a dependency tree is recorded as made by the sandbox and stays accessible while its identity does not change.

**Findings block the next start.** The next sandboxed command in that workspace, or in a workspace that overlaps it, is refused with `sandbox_review_required`. The run's own result carries the findings at once; a failed run's error text says how many there are and names `ww sandbox review`. While findings, an interrupted run or a live writable run are open for a workspace, `.werkworker` project settings in it are not read either.

**The review store.** One store per user: `<state home>/werk-worker/sandbox-review` (`$XDG_STATE_HOME` or `~/.local/state`; folder mode 0700, files 0600). It holds one record per workspace, the run files and lock files. It is found again by the folder's identity, so a moved workspace keeps its findings. A copy does not.

**`ww sandbox review`.** Without options it lists the findings of all workspaces: path, kind, class, time, and an id of 12 hex characters. It settles interrupted runs first, as a launch does.

- Each finding has an id (12 hex characters) on every platform. The listing leads with `ww sandbox review --accept-id <id>`. It accepts exactly one finding. This is the way to prefer, because an id holds no name that the sandbox chose. On macOS and Linux it also drops one pending check.
- `ww sandbox review --accept <path>` is the second way, for scripts or a path you type yourself. It accepts one finding by its path as listed. Control and bidi characters are shown as `\u{...}`, a backslash as `\\`; `--accept` takes them back. An exact match of the raw path wins; otherwise a unique match of the displayed form; otherwise `review_ambiguous`.
- Never paste a listed path into a command line. The sandbox chose these names, and a shell can run parts of a name as code.
- A finding whose name holds a shell-active character gets a warning line under it: "this name holds characters that a shell can run as code: accept it by its id and never paste it into a command line". The characters are `$`, the backtick, `'`, `"`, `%`, `!`, `;`, `&`, `|`, `(`, `)`, `<` and `>`, and the seven typographic quotes U+2018, U+2019, U+201A, U+201B, U+201C, U+201D and U+201E.
- Accepting records the object as reviewed: it is part of the baseline from then on, and the next command can start once no other finding is open. Look at each object first, and delete it if you do not want it.
- A finding whose cause is still there cannot be accepted (`review_unresolved`): a link or multi-link file named like an entry, or a `.git` file or `commondir` that cannot be followed. The message says how to fix it.
- On Windows both `--accept-id <id>` and `--accept <path>` exist. Dropping a pending check (`--accept-id`) is macOS and Linux only. On Windows a check that cannot finish counts as a finding.

**Pending checks.** A check that could not finish (the second walk failed, or the folder is not at its recorded path) leaves its run file as a pending check. It blocks like a finding. Every start in that workspace and every `ww sandbox review` tries the check again. `ww sandbox review` lists it with an id. It can be dropped with `ww sandbox review --accept-id <id>` only when no folder with its identity is at the recorded path any more, or when its run file cannot be read. Otherwise fix what the message names. The drop prints that what the run left in the folder was not checked. If you only moved the folder, run a sandboxed command in its new place instead: that completes the check. Mount a drive that is not mounted.

**Earlier folders and overlaps.** Data is tied to the folder's identity, not to its path. If a different folder now stands at a path that held a folder with open findings, the new folder is blocked by a pointer finding `earlier folder` until you have looked at the old findings. Findings of a folder that is not at its recorded path are listed as "earlier folder at ..." with paths relative to that folder, and only `--accept-id` accepts them. Workspaces that overlap (one lies inside the other) count for each other: findings of an enclosing workspace at or below the nested one block the nested one, and a finding at `.` of the enclosing workspace (a cap summary or pointer) blocks every workspace inside it.

**The cap.** At most 1,000 findings are kept per workspace. A summary finding says how many more changes are not listed. Accepting it accepts them unseen: check the whole folder first, for example with `git status --ignored`. When findings are cut, werkWorker state is kept first, then repository, then auto-run.

**Data and uninstall.** `ww data list --kind review-findings` lists the store: workspaces, findings with ids, owned records, open runs, pending checks and anything damaged. `ww data purge` never clears a finding. `ww uninstall` removes the store; its dry run lists the open findings, run files and their paths first. `ww sandbox remove` leaves it.

**Windows.** The check after each run of an attached folder works against a baseline kept for that folder. Findings are listed by `ww sandbox review` and block the next start with `attach_findings_pending`. `ww sandbox review --accept-id <id>` (or `--accept <path>`) retries the protection of that one object. The id is 12 hex characters of SHA-256 over the attached folder, the path and the kind. It clears the finding when the object is yours and can be protected; otherwise it names what is in the way. An id that matches nothing gives `review_not_found`, and one that matches more than one finding gives `review_ambiguous`.

### Limits of the protected-path policy

Each item names its platform.

**Where prevention is not possible (detect after the run).**

- **Linux:** an object that does not exist at launch can be created. The check after the run finds it and blocks the next start. `git init`, `git clone`, `cargo new` (without `--vcs none`) and a new `.vscode` are therefore possible in one run and blocked afterwards.
- **All platforms:** a repository planted inside the workspace is detected, not prevented, and the window is the run time. Example: write `node_modules/x/.git` (allowed below dependency trees), then `mv node_modules/x sub`. Host tools that run git in subfolders during a run (editor git discovery, a shell prompt) can run its configuration. On macOS this is the only route left for repository and auto-run names, because direct writes and creations are denied.
- **macOS, Linux:** commands cannot commit, install hooks or run `git init` where the policy applies. On macOS `git init`, `git commit` and hook installation are denied inside the workspace at once (any `.git` write is denied). On Linux `git commit` and hook installation fail in an existing `.git`, which is read-only; `git init` and `git clone` work and are found after the run. On Windows `git init` and `git clone` into a new subfolder of an attached folder work (at the folder's root a placeholder `.git` blocks them); the repository folder that the sandbox makes is inert and reported, and a `git commit` in a repository you own fails (write denied). Use `cargo new --vcs none`, or clone or run `git init` on the host.
- **All platforms:** protected configuration can call unprotected code: `.husky` calls `node_modules/.bin`, a local pre-commit hook calls `scripts/*`, `.vscode/tasks.json` calls scripts. `.venv/bin` and `target/` stay writable. Only a review of what a run changed closes that. A working copy and a separate sandbox account are later rounds and not part of this policy.
- Existing secret files are unreadable for commands (on Windows: those that exist at attach, and those you make later, from the next start on), including tracked test fixtures (`tests/**/*.pem`) and dependency trees installed on the host (`node_modules/**/test/*.pem`, a virtual environment's `certifi/cacert.pem`). Such trees must be installed by the sandbox, or tests that read those files fail. A sandboxed `npm ci` cannot delete a host-installed dependency tree that holds secret-named files on macOS and Linux; delete it on the host or install it inside the sandbox.
- **macOS, Linux:** a secret file that the sandbox makes outside dependency trees is protected from the next run on. **Windows:** a secret file that you make after the attach is protected at the next start. A secret file made by the sandbox stays accessible to the sandbox.
- **Hard links of a secret inside the workspace.** For commands, the launch scan on macOS and Linux covers the other names of a secret file that exists at launch. For the file tools the rules differ by platform:
  - **macOS, Linux:** `files.read`, `files.read_image`, `files.edit`, `files.insert` and `files.search` do not return the content of a regular file with more than one name when it is requested under a free name. The check uses the link count of the opened descriptor, not of the path. The refusal is `protected_path` with the message "This file has several names (hard links) and may be a protected file, such as a secret, under another name; file tools do not return its content". `files.search` skips such a file and counts it in `skipped_protected`. Two kinds of name are exempt: a path inside `.git` or a dependency tree, where hard links are routine, and a name that you approved once with "Allow once" (for example `.env`).
  - **Windows:** the file tools refuse every file with several names, `.git` and dependency trees included. The refusal is `file_limit` with the message "Expected a bounded regular file with one link". No name is exempt there. This code has been compiled on Windows here and is tested only in CI.
  - **Writes (all platforms)** replace the file by rename, so another name of the file keeps the old content. On Linux the code creates a temporary file and calls `renameat2` (`runtime.rs`), on macOS `renameatx_np`, and on Windows a rename by handle.
  - **Residual limit:** hard links inside `.git` and dependency trees are read. A secret that a sandboxed command linked into one of them can be read through the file tools.
  - **No hash either.** See "No hash of a protected file" under File tools: an existing file with several names (outside `.git` and dependency trees) can no longer be replaced with `files.write`. Remove the other name first.
  - **Advice, on all platforms:** if a sandboxed command made a secret file, delete it and create it yourself before you put secrets into it.
  - Links outside the workspace cannot be found.
- `.git/config` credentials (tokens in remote URLs) stay readable: repository data is readable. Committed secrets stay readable through `git show`.
- Linked `.npmrc`, `rust-toolchain.toml` or `.vscode` (for example in monorepos) refuse the start until the link is removed (macOS, Linux; Windows refuses a link named like an entry too).
- **macOS, Linux:** a mount point or subvolume inside the workspace refuses sandboxed commands (`sandbox_scan_unsafe`). A workspace of more than 1,000,000 entries, 4,000 protected objects or 128 levels is refused (`sandbox_scan_limit`). Two walks run per command.
- **Linux:** a workspace root that is not valid UTF-8 is refused. If the host deletes a secret or `.werkworker` between the scan and bubblewrap's setup, bubblewrap makes an empty placeholder on the host; the next check reports it. This is host-side only.
- **macOS, Linux:** a record in the review store that cannot be read does not block other workspaces: its file name is a hash, so it cannot be matched to one. Only damage on the host side or a downgrade makes records unreadable.
- **macOS, Linux:** the host editing an owned secret file in a dependency tree during a run counts as the run's own change.
- **macOS, Linux:** inside a `.werkworker` folder the scan skips a folder that cannot be searched and that another user owns, as in the normal walk. It cannot fail open: the sandbox has your uid and fewer rights, and cannot enter it. A folder you own but cannot search fails closed (`sandbox_scan_unsafe`), also there.
- **macOS, Linux:** the findings of a run whose future was dropped, or whose host died, appear at the next launch, not at once. On Linux a dropped future leaves its run file with the recorded process stamps, which keep it live until the sandbox's init is gone.

**Review store and its limits.**

- **Cap:** 1,000 findings per workspace and a summary (above).
- **Torn run file:** a run file that records the processes of a run is rewritten in place (written over, cut to length, synced). A crash in the middle can leave a torn file. It then counts as a broken run file: a pending check that can only be dropped with `--accept-id`.
- **Overlapping workspaces:** workspaces are matched by their recorded root paths and identities. A workspace whose folder was moved counts only at its exact path (as an earlier folder).
- **Embedders:** there is one review store per user. The store and the project-settings gate both use the standard location (`$XDG_STATE_HOME`, else `~/.local/state`). A process that wants another place sets `XDG_STATE_HOME` for itself, so both agree. The `review_store` field of the sandbox configuration exists only with the `test-support` feature, for this package's own tests; it is unsupported.

**Names and file systems.**

- **macOS:** the sandbox rules are verified on APFS only (macOS 26.6, Darwin 25.6). They match APFS folding, which is not the same as the folding of the file tools: only the spellings that APFS equates with the ASCII name are in the rules (case, U+212A, U+017F, the listed ligatures). Other look-alikes are different names on APFS. A look-alike name (for example one with ligature characters) can be counted as werkWorker state by the launch scan, which folds names like the file tools do. That gives a finding that blocks the next start. It fails safe: remove the object or accept it. HFS+ ignores U+200C to U+200F and some other format characters in names; the file tools fold them, the Seatbelt rules do not, so HFS+ is not protected.
- **macOS:** the Seatbelt matching of names is an observation on this macOS version, not a documented guarantee. The file-tool layer stays the primary protection.
- **macOS:** bun under the directory-clone denial is unverified: bun was not installed where the policy was tested.
- **macOS CI:** the CI runner is `macos-15`, while the required check is still named `macos-14`. The name was not changed.
- **macOS test limit:** the test that checks the toolchain needs no sysctl that the profile denies relies on the unified log. When the log holds no Seatbelt lines, it passes without proof. It tolerates names that the toolchain asks for and does without.

**Linux start gate and environment.**

- The gate script is `unset PWD; exec "$@"`. Both Linux profiles start the payload as `/bin/sh /opt/ww-gate <argv...>`. The script stays empty until the host has recorded the run's processes; a host that dies before then never starts the payload.
- A program that does not exist makes the gate shell exit with status 127, the shell's own status for "not found".
- Both Linux descriptors (default and tree, tree profile version 4) carry the hash of the gate script, so **after the update the next process action asks for approval again**.
- A bubblewrap setup failure (a refused uid map, a failed mount, an init that ended) is reported as `sandbox_unavailable` with bubblewrap's message, at most 4 KiB, read for at most one second. This applies to the default profile.
- The payload environment equals the descriptor's list only where `/bin/sh` is dash (Ubuntu). dash exports `PWD`, which `unset PWD` removes. Another `/bin/sh` may export other variables.

**Other limits.**

- The doctor's probe folder `werk_doctor_*` is removed with bounded retries. A rare leftover (a dropped doctor future) is listed by `ww tmp list` and removed by `ww tmp purge`.
- **macOS:** two writable runs in one workspace can run at the same time (a launch is not exclusive). Seatbelt checks every access by path at the moment of access, so a concurrent run covers every protected object that existed at its own scan. It can only move or link objects made after that scan, which it could already read and write. **Linux** needs the exclusive launch, because mounts are set up after the scan, and bubblewrap makes placeholders.
- `AGENTS.md`, `CLAUDE.md`, `.werkworker.md` (loaded into the model prompt) and `.github/actions` are not protected yet. That is proposed for a later round.

**Windows.**

- **Only attached folders are covered.** The primary workspace gets no deny list and is not scanned: do not run your own git, editor or build tools in it without looking at what the sandbox wrote. A primary workspace or an attached folder that holds werkWorker's own folders is refused at every launch (`sandbox_workspace_holds_ww_state`).
- **Sandbox-owned names.** `cargo vendor`, or a `git clone` inside the sandbox that brings table-named folders (`.github\workflows`, `.vscode`, ...) outside dependency trees, blocks the next start until they are deleted. Delete them yourself. A sandbox-made `.git` folder is not part of this: it stays inert.
- **A repository folder that the sandbox made** (`git init`, `cargo new`, a clone) stays. Git refuses it while the sandbox account owns it. **Never add it to `safe.directory`**, although git's own hint suggests it: the sandbox, as its owner, could then change its configuration in a later run. Delete the folder, or clone it yourself. The receipt after a run, the warnings of attach, and `ww sandbox doctor` and `ww sandbox status` name each such folder.
- **The way out for an object the sandbox wrote:** delete it (`del "<path>"` for a file, `rmdir /s /q "<path>"` for a folder, with the path the message names). If deleting is refused, move it, or the folder that holds it, out of the project folder to a folder of yours on the same drive (`move "<path>" "<that folder>"`): that needs no ownership. Never take ownership of it or of anything inside it (links inside it can point anywhere), and never use its content. For an administrator who must remove such a folder in an elevated prompt: go one level at a time, without `/r` or `/t`, and remove links, never take them over. This recipe is unverified on Windows.
- **An entry behind a link** is skipped at attach, with the warning "lies behind a link: NOT protected". Nothing outside the folder is changed. The launch scan then refuses a link named `.github` or `.cargo`. An entry that cannot be checked is skipped with the warning "cannot be checked: NOT protected".
- **Attach refuses** a folder that holds a table-named object the sandbox owns, a link inside protected configuration (delete the link itself: `rmdir "<path>"` in Command Prompt for a folder link, `del "<path>"` for a file link or a file with several names, with the path the message names; this removes only the link; never `rmdir /s`, `del` on a folder link or PowerShell `Remove-Item` on a link; then attach again), and an object whose owner cannot be read. It changes nothing then, and `ww sandbox review` lists nothing (`attach_sandbox_object`). The dry run of attach (`ww sandbox attach --dry-run`) shows such a refusal in advance; an owner it cannot read without administrator rights is reported as checked again by the administrator step.
- **Existing attachments** must be detached and attached once after the upgrade: a journal without the owner check is refused at launch with "attached by an older version".
- **A project's own `secret .env*` line** in the deny file also hides the three templates (`.env.example`, `.env.sample`, `.env.template`). Only the built-in pattern leaves them out.
- **A secret file the sandbox made** (for example a `.env` that a sandboxed setup copied from `.env.example`) stays readable for the sandbox: as owner it can change the file's permissions. Delete it and create it yourself before you put secrets into it. The scan leaves such a file alone and says nothing about it. Possible later hardening is an OWNER RIGHTS entry or delete-only handling for secrets.
- **The pre-existing hints for objects of other owners** (`takeown`) are unchanged.

## Saving Werk job outputs (`werk.fetch_output`)

`werk.fetch_output {output_id, path}` saves an output of a Werk job into the workspace. It is
registered only when the host allowlisted `get_job` and the server advertises an executable
`api.outputs` capability with the `read` operation; a read-only workspace does not offer it, and
neither does a host policy that denies `werk.get_job` (the tool only works on ids that lookup
yields).

Threat model: the server is not trusted. It names the outputs, their type and size, and it
streams the bytes; it must not be able to pick where they land, overwrite work, exhaust memory
or make the host trust ids from somewhere else.

- Ids come only from host receipts. After a successful native call the host writes a `ww_receipt`
  field on the tool result, outside `data`: `{origin, credential_ref, job_id?, output_ids[]}`. It
  holds no content. A `ww_receipt` key anywhere in a server answer is dropped before the result
  is built, so a server cannot forge one. Output ids are harvested only from a native result
  whose job has `url` `/werk/v1/jobs/<id>` and whose `outputs[].url` is `/werk/v1/outputs/<id>`
  (never from `cancel_job`). The receipt is a field of the stored result, so it survives the
  8 KiB truncation of a large `get_job` answer; the model-visible message does not carry it.
- Binding: `werk.fetch_output` uses a receipt only when its `origin` and `credential_ref` equal
  those of the current connection. `werk.get_job` and `werk.cancel_job` accept any job id that a
  `werk.*` result of the session named, whatever its origin or credential. `credential_ref` is the non-secret credential name (the secret's
  environment variable name or the settings entry id; a connection-local name for a key passed
  as an opaque value), never a hash of the key. Opaque-key names do not survive a restart. After a restart, or under
  another origin or credential, the agent runs `werk.get_job` once more before
  `werk.fetch_output`; that new result carries a receipt for the current connection.
- Results stored before receipts existed carry job ids only, which `werk.get_job` and
  `werk.cancel_job` accept. Output ids are never taken from them.
- Subagent runs keep their own results; their job and output ids are not visible in the parent
  (fail closed).
- The target goes through the normal policy layer (path grants, writable workspace). When the
  host policy asks for approval, the prompt shows the output id, the path, and the MIME type and
  size the server declared, labelled as declared; the type is reduced to plain ASCII token
  characters (at most 100) so it cannot carry bidi, zero-width or markup text. Whether a
  prompt appears at all is the host's permission policy, not a property of the tool. It refuses escapes and both protected tiers (hard and step-up, see
  above); no approval can make a protected path writable here. It is create-only: an existing
  path is a `write_conflict` ("choose a new path").
- Download: at most 64 MiB (`OUTPUT_LIMIT`, not configurable, held in memory). A declared size
  over the limit is `output_too_large` before any download request. The response needs a
  `Content-Length` equal to the bytes received and to the declared size, otherwise
  `output_incomplete`; nothing is written then. The announced length is reserved in one
  allocation (never more than the limit), so a 64 MiB download holds 64 MiB at once; the whole download
  must finish within the connection's `timeout_ms` (default 120 s, at most 600000 ms = 600 s),
  so a slow link to a remote server can end it as `output_incomplete` before 64 MiB arrive;
  raise `timeout_ms` there (up to 600 s), retrying alone does not help. On a very slow link a
  large output cannot be fetched with this tool at all: 64 MiB at 100 KiB/s needs about 11
  minutes. A reverse proxy in front of werk1112 must pass
  `/werk/v1/outputs/<id>` through unchanged (keep `Content-Length`, no re-chunking, no
  compression); otherwise `werk.fetch_output` reports `output_incomplete` and writes nothing. 401/403 are `auth_error`, a valid 404/410 envelope
  is `output_unavailable`. All of these are definite: nothing was written.
- Writing reuses `Workspace::write` (pinned parent, 0600, exclusive create, rename without
  replace); there is no second write path. Cancellation is checked before the write starts;
  once it started the result is `written`, or `outcome_unknown` if an error follows. Only the checks before anything is published
  (`write_conflict`, path and protected-path refusals) are definite failures; every other write
  error (an I/O error while writing, syncing or after the rename, a lost file worker) is
  `outcome_unknown`: check whether the path exists.
  Fetched files are 0600; the ids live in the session and are deleted with it.
- The declared size and type come from `GET /werk/v1/jobs/<id>`, a job record whose outputs are
  `result.outputs[]` (matched by `id`). A record with many outputs or large request metadata can
  exceed the client's `max_body_bytes`; the lookup then fails (`body_limit`) and nothing is
  downloaded.
- After a `SIGKILL` an interrupted write can leave `.werk-<uuid>.tmp` in the target directory.
  `ww data list --kind stray` lists them (in the workspaces of stored sessions; only with the
  explicit `stray` kind, never in plain `ww data list`, `ww data purge --kind all --all` or `ww uninstall`),
  `ww data purge --kind stray --all --dry-run` shows what would go. Entries younger than 10 minutes are
  protected. Only plain files are removed: an entry that became a folder after it was listed is
  left alone.

## Interactive setup and project metadata

Global connection files contain no API-key values; typed keys remain in memory,
while an environment **name** can be remembered. The project format cannot select
a server origin or credential source. Project/model profiles and instruction files
are lower-trust context and never become grants or sandbox settings. Test commands
are suggestions, not startup hooks. TUI access choices are explicit, session-only
and still require per-action approval; existing `--grants` takes precedence.

Project metadata reads use the pinned workspace reader, reject symlinks and path
traversal, and are bounded. Linux, supported local macOS filesystems and local
NTFS use their respective pinned native readers. Sources/hashes/text are frozen into each CLI session;
subagents inherit them without gaining authority. See [setup](setup.md) and
[project configuration](project-configuration.md) for scope and platform limits.

<a id="measured-write-surface"></a>

## Measured write surface (Windows process tree)

The payload token is write-restricted and runs in a zero-capability AppContainer: a
write must pass the account check, the check against the restricting SIDs (the private
writer group **and Everyone**), the AppContainer check and the mandatory integrity
check, and Windows applies these to an AppContainer token in its own way. Everyone is
a deliberate part of the restriction: system DLL initialization opens
`\Device\KsecDD` for write (bcrypt.dll), and that device is granted to Everyone and
ALL APPLICATION PACKAGES, never to a private group. The compromise is measured, not
assumed (an object granting Everyone and ALL APPLICATION PACKAGES is writable even
with a Medium or no integrity label; Everyone alone is not):

```powershell
ww sandbox doctor --audit              # summary, grouped by kind, with the granting entry
ww sandbox doctor --audit --json       # machine-readable
ww sandbox doctor --audit --out audit.json   # also save the JSON to a new file
```

The audit needs no administrator rights, creates no process and writes nothing (only
`--out`, to a new file that is never overwritten and never left half-written). The
verdict is never modelled: the host logs the sandbox account on, builds the payload
token with the runner's own function, turns it into an AppContainer (lowbox) token for
the provisioned package SID with `NtCreateLowBoxToken` (no capabilities; needs no
privilege and, unlike `CreateAppContainerToken`, creates no named object directory) and
asks Windows with `AccessCheck`. The DACL is read afterwards only to name the entries
that granted the access. An object is listed if Windows grants write data or append
data (files, folders, devices) or set value or create subkey (registry keys).

Where the audit differs from a launch, honestly: a launch decrypts the credential and
logs on inside the hash-pinned runner (`--host-launcher`, `CreateProcessWithLogonW`);
the audit does both in `ww.exe` with `LogonUserW`, because creating a process for an
audit would be worse. The password is zeroed right after the logon and the logon token
is closed as soon as the lowbox token exists. The launch token also carries the host's
logon SID (deny-only), which the audit token lacks, so the audit can report slightly
more than a launch could write, never less.

Checked: the root of every fixed local volume and its first-level folders (links are
not followed), `%ProgramData%`, `%PUBLIC%`, `%SystemRoot%\Temp`, `%SystemRoot%\Tasks`,
`HKLM\SOFTWARE` and `HKU\.DEFAULT` with their first-level keys, and the devices
`KsecDD`, `CNG`, `Null`, `ConDrv`, `DeviceApi`, `NamedPipe`, `Mailslot` and `Afd`.
Limits: 4000 objects, 1000 first-level entries per root and 60 seconds; a run that hits one says so under
"Incomplete". An object whose descriptor cannot be read, whose open fails (other than
"not found") or whose `AccessCheck` fails is listed by path under "Not evaluated"; it is
neither reported writable nor claimed safe. Everything below the first level is out of
scope by design.

Expected result: among the checked targets only devices that Windows grants to Everyone and
ALL APPLICATION PACKAGES (`\Device\KsecDD`, `\Device\Null`, `\Device\CNG`) should be listed.
The workspace and the private temp are not targets of their own; they show up only if they
are first-level folders of a volume root. Anything else in the list is a finding to review.

Measured on one machine (live `ww sandbox doctor --audit`, 2026-11-25, provisioning schema 10; a
measurement of that machine at that time, not a guarantee for any other): of 201 host objects
checked, 3 were writable, `\Device\CNG`, `\Device\KsecDD` and `\Device\Null`, each granted by
Everyone (`0x1201bf`) in the account and restricting-SID pass and by ALL APPLICATION PACKAGES in the
AppContainer pass. 11 objects were not evaluated: access denied for `C:\Config.Msi`, `C:\found.001`,
`C:\Recovery`, `System Volume Information` on each drive, `F:\Recovery` and `C:\Windows\Temp`;
error 1168 for `\Device\ConDrv`; error 87 for `\Device\DeviceApi`. 2 links were not followed. The
limits (4000 objects, 1000 first-level entries, 60 s) were not reached, so the result was not
truncated.

## Crash dialogs

A crashing payload must not open an error box on the user's desktop. The payload runs on a
private desktop, but the Windows hard-error box for an unhandled exception ("... stopped
working", with an OK / debugger choice) lands on the interactive input desktop, where the user
sees it, and the process blocks on it until the run times out.

The decisive mechanism is the **error mode of the runner**: before it creates the payload it sets
`SEM_NOGPFAULTERRORBOX` (together with `SEM_FAILCRITICALERRORS`) and never passes
`CREATE_DEFAULT_ERROR_MODE`, so every payload process and its descendants inherit the mode and an
unhandled exception ends the process with its exception code, silently. Live test, schema 13: a
crashing `git.exe` (0xC0000008) ended the run within 5 s with no box when its parent had set the
mode, and the box appeared with the old runner (mode 0x1 only).

The process-tree Jobs (run Job and the one-process payload Job) also carry
`JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION`, and the host's Job checks and the launcher's Job
check require it (a Job without it fails closed). This is defence in depth only: with that flag
alone, on a machine with a JIT debugger registered (`AeDebug`), the live test still showed the
box. No breakaway flag is added.

Because the runner is copied into the provisioning at setup, provisionings of schema 12 and 13
(runner without the mode) are refused with `sandbox_reprovision_required`; schemas 14 and 16 carry
that runner but are refused as well (see "Payload console"); schemas 17 and 18 carry
the new runner (which also gives the payload its own hidden console, see "Payload console" below).

Residual risk: a payload can clear its own error mode (`SetErrorMode(0)`) and then crash on
purpose, which can still show the box on the user's desktop. The dialog is a nuisance (the run is
bounded by its timeout and is cancellable), not a boundary break: it exposes nothing and grants
the payload nothing.

## Payload console

The payload tree has a console of its own. The runner creates the payload with
`CREATE_NEW_CONSOLE` (never `DETACHED_PROCESS`) and `STARTF_USESHOWWINDOW` with `SW_HIDE`; its
standard input, output and error stay the three authenticated stdio pipes. Every process the
payload starts shares that one console instead of each getting an invisible console of its own.

Why: a payload without a console hands every console program it starts without its own
redirection (`cmd /c git ...`, `subprocess.run(["git", ...])`) a brand-new console whose handles
become that program's standard handles. Its output never reached the captured pipes, and git for
Windows died with `0xC0000008` on those fresh console handles under the AppContainer's strict
handle checks. With the shared console, git works and the output of children started without
redirection arrives in the captured stdout.

Where it lives: the console window is created on the payload's private, noninteractive desktop
only and hidden, so it never appears on the user's desktop. The console host (`conhost.exe`) that
serves it is started inside the run's Job under the payload's token (the live cell `console-host`
checks this) and is a full Job member: it is under the Job's memory, CPU-time and UI limits, and
the Job's kill-on-close and the cleanup confirmation end it. The process limit does not refuse the
console host that the system starts for a console; the host is still included in the Job's
`ActiveProcesses` accounting. The limit's creation gate refuses the trusted runner's and the payload's own process creations.
Every console a member opens adds at most one host, so the live members are at most twice the
limit. The smallest valid limit is three (the runner and the payload root, with the leaf Job
below). At exactly three the payload may not create any child, because the host binds its root,
while it is still suspended, to a one-process leaf Job (`ActiveProcessLimit` 1, verified before
the payload is resumed) that refuses further programs. This is a resource limit, not a
confinement boundary: the system-started console host is exempt from the Job's `ActiveProcessLimit`
creation gate (not from its accounting). Measured (Windows 11 26200, limit 3, below): the payload
cannot obtain that exemption for an image it creates itself. The live cell `console-exemption`
(`NATIVE_TREE_CONSOLE_EXEMPTION_OK`) measures this at limit 3: from inside the sandbox it attempts to
start `conhost.exe` directly (headless and plain, with and without `CREATE_NEW_CONSOLE`), a renamed byte
copy of it, the payload's own code and the system bytes under the name `conhost.exe` outside
System32, two ConPTYs with a client, and it attempts a write to `HKCU\Console\%%Startup`. After each
attempt the host records every Job member (pid, parent, image, whether it is a system console host)
next to the Job's `ActiveProcesses`. It asserts only the invariant: every process the payload tree
started is provably a Job member, at limit 3 no process of a non-console-host image runs beyond the
runner and the payload root (the one-process leaf Job leaves no room, so such a process would be an
exemption for a foreign image), the Job's accounting covers every gated member, and nothing
survives the cell; which attempt succeeds, and which image is exempt, is evidence in the run log
(`NATIVE_TREE_CONSOLE_EXEMPTION_STEP`). Measured (Windows 11 26200, limit 3, 15 steps): the Job
had three members, the runner, the payload and the `C:\Windows\System32\conhost.exe` that the system
started for the payload's own console, and its `ActiveProcesses` was 3, so the host is counted
although the payload's leaf Job refuses every other process. Every process creation the payload
attempted failed with Win32 error 1816 (`ERROR_NOT_ENOUGH_QUOTA`), with and without
`CREATE_NEW_CONSOLE`: the System32 `conhost.exe` directly, a byte copy under another name, the
payload's own executable named `conhost.exe`, and the System32 bytes named `conhost.exe` outside
System32. So the exemption is not granted by image name, bytes or path to a process the payload
creates itself. `CreatePseudoConsole` failed with `0x80070718` (1816), so ConPTY is gated too;
`RegCreateKeyExW` on `HKCU\Console\%%Startup` returned 5 (access denied); the cells `console-alloc`
(`AllocConsole`, error 5) and `console-child` (error 1816) agree. No process ran outside the Job,
no new `OpenConsole.exe` or `WindowsTerminal.exe` appeared, and nothing survived. Not measured:
larger limits, where the payload may start up to `limit - 2` processes anyway and each console a
member owns adds at most one host, and the kernel's internal criterion for the system-started host.
The detection follows the payload's own lineage and its
reports; a process started through a broker (COM/DCOM, for example a default-terminal handoff) has a
service as parent and is only listed as evidence (new `OpenConsole.exe` or `WindowsTerminal.exe`
processes that are not Job members). Such a process would still run with
the same token, AppContainer, Job (memory, CPU time, UI limits, kill-on-close) and WFP filters. At
limit 3 the one-process Job is created, bound and verified by the host; the runner cannot observe
it.
The runner sets no child-process restriction (`PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY`) at any
limit: that restriction also blocks the start of the payload's own console host, and the payload
died in DLL initialisation (`0xC0000142`). Every larger limit leaves `limit - 2` processes for
descendants. The creation flags never include `CREATE_DEFAULT_ERROR_MODE`, so the silent error
mode of the previous section is still inherited. Schemas 17 and 18 carry this runner; older
provisionings (schemas 14 and 16 are the "runner whose single-process mode blocked the payload's
console host") are refused as described there, and the user re-provisions with `ww sandbox remove`,
then `ww sandbox setup` (`--network` for the network option) and attaches the folders again.

## Win32k decision

In the process-tree profile Win32k system calls stay **available** to the payload.
Toolchains (Cargo, rustc, MSVC tools) import `user32.dll`, whose initialization needs
them; disabling Win32k would fail every build. Instead the impact is bounded by the
private window station and desktop (the payload sees no host windows, clipboard or
input), by the Job's UI limits (handles to windows outside the Job, clipboard
read/write, system parameters, display settings, global atoms, desktop switching and
exit-windows are all denied; the host verifies them before it releases the payload)
and by the AppContainer and Low integrity level, which limit what a compromised
process can reach even through user32. The Win32k system-call disable policy is not
applied to the process-tree payload; the single-process LPAC mode does apply it, and
the restricted-token unit tests exercise it.
Revisit this decision if the toolchains stop needing `user32.dll`.