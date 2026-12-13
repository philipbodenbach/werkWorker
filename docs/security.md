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
1 to 2, new keys `start_gate` and `seccomp`, then to 3 for the read-only `.werkworker` bind). On another architecture the default profile runs without the filter and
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
fail-closed: bubblewrap reads a fixed gate script (`exec "$@"`, bound with `--ro-bind-data`) that
the host writes only after admission, so a host that fails or dies before that never starts the
payload (the former `--block-fd` gate released the payload on end-of-file). The profile also
carries the network for approved hosts described below; see
[Linux process-tree profile](linux-process-tree.md).

By default no network is provided to processes; the exception is the tree profile on Linux and
macOS and the Windows tree profile with the network option, where only hosts approved with
`ww sandbox net allow` are reachable, through a per-run host proxy. A fixed approved program/argv can execute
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
`IOPlatformUUID`. The single-process descriptor added this in version 8 and is now at version 9
(the `.werkworker` write deny below); the `seatbelt-tree` profile has the same rules and is now at
version 2. Both profiles allow `file-read-metadata` on the literal `/dev/null` (the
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
- **Network.** Only hosts approved with `ww sandbox net allow`, only through the per-run host proxy on `127.0.0.1` and `[::1]` (both are bound, otherwise `network_unavailable`); direct TCP, UDP and DNS fail.
- **Opt-in toolchain directories.** `ww sandbox setup --toolchain-dir DIR` (host file key `macos_toolchain_dirs`, for Homebrew the subdirectories `/opt/homebrew/bin`, `Cellar`, `opt`, `lib`, `include`, `share` rather than the whole prefix, because `var` and `etc` hold service data) adds read and map-executable access (running a program needs no grant of its own, exec is allowed globally) to those directories in the tree profile; it **widens the read and exec surface** of every sandboxed job to everything below them, so it is user opt-in only, never implied, never writable and never read from a workspace. The list is validated and fails closed (an allowlist: absolute, existing, canonical, and equal to or below `/opt`, `/usr/local`, `/nix`, `/Applications`, `/Library/Developer` or `/Library/Java`; volume aliases such as `/System/Volumes/...` and `/.nofollow`, `/Users`, `/private/var`, `/private/tmp` and `/Volumes` are refused explicitly, and nothing in or above the home directory can ever be granted; at most 16; at launch not overlapping the workspace or the job directory area), is passed as `-D` parameters only and is part of the approval descriptor. The directories need not be root-owned, so keep them writable only by trusted accounts. See [Toolchain directories](macos-process-tree.md#toolchain-directories-homebrew-and-others).
- **Descriptor.** Backend `seatbelt-tree`, `PROFILE_VERSION` 2. The single-process descriptor is unchanged by it (the descriptor and limits of single-process runs do not depend on saved tree limits; a test compares them byte for byte).
- **Host file.** On macOS `native-sandbox.json` is now read (trust checks as on Linux). A foreign-platform tree section or a host file that fails the trust checks makes macOS process runs fail, and if `native-sandbox.json` exists and fails its checks, ww stops `run`, `tui`, `rpc`, `resume`, `diagnose`, `sandbox doctor`, `sandbox create-workspace` and `sandbox remove-workspace-profiles` at startup (every command that reaches the load; it is skipped only when both `--native-sandbox-config` and `--process-limits` are given), as on Linux and Windows; see [the host file on macOS](macos-process-tree.md#the-host-file-on-macos).

Residual risks of the tree profile in addition to the ones above: a payload can re-encode the proxy token to defeat the output redaction (below); the helper's descriptors are created without `pipe2` on macOS, so a foreign `Command::spawn` in another host thread in a short window can pass a raw pipe end on (it carries no secret); the sysctl name list is only partly witnessed (built from Seatbelt deny logs, which are lossy); a failed or unconfirmed cleanup is possible and is reported, never hidden; and the profile relies on the private function `sandbox_check`, so a macOS update can make it unavailable (it then fails closed).

**Output redaction.** For runs of the Linux process-tree profile and the macOS process-tree profile that have a proxy token, the host replaces the token and `base64("run:" + token)` with `<redacted>` in stdout, stderr and live output before anything reaches the tool result, the session store or the provider. This protects against accidental printing (a tool that echoes its environment or a request header); it does not protect against a malicious payload that re-encodes the token, because the payload can always read its own environment. **Windows network runs are not redacted** (they use their own proxy flow): a token printed by a Windows payload stays visible in its own output.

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
changing that contract requires preparation and approval again.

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
- Allowlist: exact `host:port` entries from `net.proxy` grants (policy and
  remembered grants, expired ones skipped). No wildcards or suffixes. Hosts are
  lowercased, one trailing dot is stripped, non-ASCII names are rejected,
  userinfo is rejected, IP literals only when listed explicitly. Default port is
  443; the port must be in the grant. Unknown hosts are denied immediately.
- The host resolves a name once, every address must pass `runtime::public_ip`,
  and the connection goes to those addresses only. It never resolves again.
- Limits: concurrent connections, total bytes per run, idle timeout.
- Telemetry is counters only (allowed, denied by reason `not_allowed`,
  `private_address`, `bad_auth`, `limit`, `sni_mismatch`, bytes up/down). Host
  names appear only in the local run receipt (at most 32 denied and 32 used
  hosts) and never in metrics. Presets (Rust, Python, GitHub) are suggestions
  and grant nothing until approved.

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
as sanitized data (the name is chosen by the sandbox, so no note contains a command with a path),
with generic advice to give it the folder's normal permissions, and does not re-inherit from a
parent that may still carry sandbox entries. An object the sandbox account still owns (a
hard-linked file) is listed with the note that taking ownership needs an elevated terminal. A
junction or symbolic link gets no reset advice (permission tools would act on its target): review
it and delete it if it is not needed.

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
(category `sandbox_denied_network`).

Windows wiring (N2): the proxy is started only for a run of a provisioning that has the
network option and only with approved hosts; the sandbox reaches it through four TCP loopback permit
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
likewise); without a trusted bundle the run goes ahead offline. Cargo is online only when both
`index.crates.io:443` and `static.crates.io:443` are approved (`CARGO_HTTP_PROXY`,
`CARGO_HTTP_CAINFO`); otherwise `CARGO_NET_OFFLINE=true`. An unapproved host gets `403` with
`proxy_host_denied`, a request without the token `407`. The same limits as above apply.

## Delegated workers

Children inherit grants and may only narrow tools/workspace write access. Fresh
conversations are context separation, not separate filesystem containers. Parent
revocation, cancellation and expiry remain effective for new child tool starts;
reusable approvals are not inherited. Child results are untrusted data. Active
children, nesting and total tree model requests are bounded. A child cannot
address another root through the delegation tools. `read_only` restricts workspace
writes, not independently granted network-write brokers. See [subagents](subagents.md).

## Protected workspace targets (file tools)

The file tools run on the host, so edits to repository or werkWorker metadata can mean host code
execution (git hooks, `.git/config`, workflows) or redirected egress (`.werkworker/werk-config.json`).
One platform-neutral matcher (`src/protected_paths.rs`) classifies a target by its path
components: `.` and empty components are dropped, matching is case-insensitive and folds
Unicode look-alikes (NFKC-style: Kelvin sign, long s, dotless and dotted i, ligatures such as
`U+FB02`, full-width and mathematical letters), and a match applies at any depth. The crate does
not depend on `unicode-normalization`, so the fold is a hand-written table; in addition a
non-ASCII component whose fold consists only of ASCII letters, digits, `.`, `-` and `_` and
starts with `.` or with the stem of a protected name (`git`, `werkworker`, `werk-worker`,
`vscode`, `husky`, `github`, `workflows`, `env`) is refused as a possible spelling of a
protected name. Other non-ASCII names (`kılavuz.md`, `ﬁnal.txt`, `İzmir.csv`) stay ordinary. On Windows, a component of the form
`<prefix>~<digit>` is refused when `<prefix>` is a case-insensitive prefix of a protected name
without its leading dot (`WERKWO~1`, `GIT~1`, `VSCODE~1`, `HUSKY~1`, `GITHUB~1`, `ENV~1`);
`notes~1.txt` stays allowed; the stems also cover the final names of the hard directories
(`WERK-W~1`). On macOS (`fcntl(F_GETPATH)`) and Windows (`GetFinalPathNameByHandleW`) the execute
step also reads the real path of the opened target, or of its parent plus the leaf when the target
is missing or cannot be opened, and runs the matcher on the path relative to the canonical
workspace root, so a spelling or 8.3 alias the lexical check missed but the volume resolves to a
protected directory is refused as well. The name comparison ignores zero-width and bidi format characters: a name that only
differs from a protected or dot-name by such characters is refused like a protected name. A target that exists but whose parent cannot be opened is
refused. The Windows layer is written but has not been compiled or run on a Windows host.

| Tier | Targets | Effect |
| --- | --- | --- |
| Hard | `.werkworker` (read and write), any `.git` component (write), and, when they lie under the workspace (for example a home directory used as the workspace), werkWorker's own directories: the settings directory (`<config root>/werkworker`), the data and state roots (`<data home>/werk-worker`, `<state home>/werk-worker`; on Windows `%APPDATA%\werkworker`, `%LOCALAPPDATA%\werk-worker`, `%LOCALAPPDATA%\werkWorker\fetch` and `%LOCALAPPDATA%\werkWorker\sandbox`), and a custom `--store` database with its `-wal`, `-shm` and `-journal` files, `.owner.lock` and the `artifacts` directory beside it | Refused with `protected_path`; no approval can unlock it. Enforced in prepare and again in execute of `files.read`, `files.write`, `files.edit`, `files.insert`, and for the search root of `files.list`, `files.find`, `files.search` and `files.read_image`. Recursive discovery (`files.list`, `files.find`, `files.search`, also with `hidden: true`) skips every entry with a hard read tier, including these directories, and `files.search` checks again before each read. |
| Step-up | `.husky`, `.vscode`, `.github/workflows`, `.env*` except `.env.example`, `.env.sample`, `.env.template` | The normal policy decision is computed first; a step-up path only turns an `Allow` into a one-time `Ask` labelled "protected path" (`protected_path` in the approval description, present only for these calls). A `Deny` (no grant, no approval possible, read-only workspace) stays a `Deny`. Remembered grants, path grants, `.` grants, `ToolPermission::Allow`, full-access mode and run-local similar approvals never satisfy it, and only `AllowOnce` or `Deny` are accepted as the answer (`protected_path_approval` otherwise). |

`.gitignore`, `.gitattributes`, `.gitmodules`, `.github/dependabot.yml` and `.env.example` stay
writable. Headless consequence: a run without an approval prompt cannot edit step-up paths (the
`ww run` prompt reads standard input; closed input means deny). Runs that relied on `Allow` for
workflow or `.env` edits now need an interactive approval. A host that never answers a step-up
approval (for example a headless SDK host) waits until the approval expires (24 h); such hosts
should answer it or deny it.

`Workspace::write` itself is not restricted, so the host's own project save keeps working.
Sandboxed processes: macOS single-process and tree profiles deny `file-write*` below
`WORKSPACE/.werkworker` (profile versions 9 and 2). Linux bubblewrap mounts an existing
`.werkworker` read-only (`--ro-bind-fd` on a descriptor opened beneath the workspace root with
`O_PATH|O_DIRECTORY|O_NOFOLLOW`, so no host path can be swapped before bubblewrap starts; tree
profile version 3). Limit: on Linux a sandboxed process can still create `.werkworker` when it
does not exist at launch. The Seatbelt `subpath` rule was observed (Darwin 25.6, case- and
normalization-insensitive APFS) to match differently cased and normalized spellings as well; this
is an empirical observation, not a documented guarantee, so the file-tool layer above stays the
primary protection. Windows already denies these paths through its attach deny list, which derives its built-in entries from
the same table.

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