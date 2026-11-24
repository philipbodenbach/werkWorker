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
close-on-exec except this consumed mount descriptor. Host stdin is not passed.
`no_new_privs` and dropped capabilities apply before untrusted execution.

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

No network is provided to processes. A fixed approved program/argv can execute
arbitrary code from its workspace; the approval UI therefore shows actual mount,
write and network rights, not a claim to understand subprocess semantics.
Shell execution is possible only as explicitly requested program/argv (for
example `/bin/sh -c ...`) and is fully visible in its concrete approval.

## Native capabilities

| Capability | Linux | macOS Apple Silicon | Windows x86_64 |
|---|---|---|---|
| Native packages / shared SDK | Available | Available | Available |
| Secure workspace files | `openat2` | Descriptor-relative APFS/HFS+ | Handle-relative local NTFS |
| Persisted session / saved workspace rights | Immutable inode incarnation required | Unavailable; live sessions only | NTFS allocation-sequence identity |
| Isolated process | Bubblewrap | Opt-in Seatbelt single-process mode, macOS 15+; authenticated system task-access exception | LPAC single-process mode in an explicitly provisioned workspace; opt-in [process-tree profile](windows-process-tree-provisioning.md) after administrator provisioning |
| Descendants / cleanup | PID namespace teardown | Fork/spawn denied; independent supervisor | LPAC: child creation denied. Process tree: descendants inherit the boundary. Both: kill-on-close Job Object |
| Resources | Per-process rlimits; UID process ceiling | Single-process rlimits | Job memory, CPU and process limits |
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

`net_proxy` is a host-side, CONNECT-only allowlist proxy. It is not yet wired into
sandbox launches (Windows integration is a separate step). Guarantees:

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
fails if one is already taken). Unix sockets are created under a 0177 umask.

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

## Delegated workers

Children inherit grants and may only narrow tools/workspace write access. Fresh
conversations are context separation, not separate filesystem containers. Parent
revocation, cancellation and expiry remain effective for new child tool starts;
reusable approvals are not inherited. Child results are untrusted data. Active
children, nesting and total tree model requests are bounded. A child cannot
address another root through the delegation tools. `read_only` restricts workspace
writes, not independently granted network-write brokers. See [subagents](subagents.md).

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