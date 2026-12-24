# SDK and events, schema 1

The authoritative contracts are `src/core.rs`, `src/api.rs` and Rustdoc. Public
operations return `Result<T, WorkerError>` with a stable machine-readable code.

| Operation | Result and meaning |
|---|---|
| `WorkerEngine::builder(Arc<dyn ModelProvider>)` | Explicit composition, no import-time effects |
| `.store(...).tools(...).skills(...).sandbox(...).artifacts(...).context(...).execution(...).harness(...).principal(...).build().await` | Open a host with chosen components |
| `engine.create_session(profile, workspace, policy, metadata).await` | Pinned profile/skills, workspace identity, host principal |
| `engine.open_session(id).await` | Recover durable state; no automatic external dispatch |
| `engine.list_sessions().await` | Stored session IDs |
| `engine.rename_session(id, title).await` | Persist a 1–80 character display title; no model or workspace startup |
| `engine.delete_session(id).await` | Delete root + descendants atomically; returns removed IDs; rejects active work and invalidates old handles |
| `session.submit(input, command_id, limits, output_schema).await` | Early `RunHandle`, busy if same session active |
| `session.follow_up(input, command_id, limits).await` | Persist a run in FIFO order; queue limit 16 |
| `session.run(run_id).await` | Address a persisted run |
| `run.events(after_cursor)` | `Stream<Item=Result<WorkerEvent>>` scoped to that run |
| `session.events(after_cursor)` | Session replay/live stream; cursor is session-wide |
| `run.wait().await` | Terminal result after outcomes, local job cleanup and final commit |
| `run.status().await` | Run snapshot, pending requests, attempts, outcomes and metrics |
| `run.steer(input, command_id).await` | Queue input before next model request; current batch finishes |
| `session.reasoning_options(&limits).await` | Query model tiers/default for the active run's effective output reserve, or supplied idle limits |
| `session.set_reasoning_tier(tier, &limits).await` | Validate and save effort for newly planned parent and child requests; `default` restores the server default |
| `run.cancel(reason, command_id).await` | Signal cancellation; use `wait` for cleanup completion |
| `run.respond_to_approval(request_id, decision, command_id).await` | Address one exact durable request |
| `run.respond_to_interaction(request_id, answer, command_id).await` | Supply one durable answer |
| `engine.resume_run(session_id, run_id).await` | Explicitly resume interrupted safe root work; children require new delegation |
| `session.reconcile_invocation(run_id, invocation_id, confirmed_result, command_id).await` | Host records external evidence, never replays the action |
| `session.revoke_tool(name, command_id).await` | Remove grants and hard-deny new starts |
| `session.enable_tool_approvals(command_id).await` | Explicit host opt-in to all registered tools/skills and per-action approvals in this root session; active children must finish first |
| `session.snapshot()/export().await` | Versioned canonical data, no provider/broker credentials |
| `session.fork(explicit_new_policy).await` | Independent identities/history at a completed boundary |
| `engine.execution_status()` / `session.execution_status()` | Capacity source, configured/effective limits and free slots |
| `run.delegate(Vec<agents::DelegateTask>, command_id).await` | Create owned children; same complete command/payload deduplicates |
| `run.subagents().await` | Direct child IDs, goals and optional full run snapshots |
| `run.subagent(child_session_id).await` | Owned child RunHandle; existing steer/cancel/approval/interaction APIs apply |
| `engine.close().await` | Cancel active work, await managed cleanup, flush and close store |

`ApprovalDecision` is `AllowOnce`, `Deny`, `AllowSameArguments` or `AllowForSession`.
`AllowSameArguments` requires `HostPolicy.allow_similar=true`. Its deterministic scope is
the same tool name/version and identical prepared JSON in the same run,
including file base/diff or process sandbox descriptor. It never covers another
run. `FullAccess` is a host-selected approval mode within existing grants.
`HostPolicy.request_approvals=true` instead asks for every non-internal action,
including actions without a static grant. It never bypasses hard denies or
read-only workspaces. `AllowSameArguments` does not skip this mode's confirmation.
The explicit `AllowForSession` decision stores a host-owned remembered grant:
workspace-wide use of the named file tool, or exact prepared arguments for all
other effects, bound to the tool version. Remembering `process.run` binds argv,
stdin and the complete sandbox contract; a different command, backend, workspace
identity, write mode, limit or set of approved network hosts requires a new approval
(`hosts_digest` binds the exact host set, not its number; the approval request lists the
hosts in the display-only `description.reachable_hosts`, see [protocol](protocol.md#approval-requests)).
It never covers
`process.start`. Legacy unscoped process grants are ignored. The decision is available
only on root session requests.
`HostPolicy.tool_permissions` supports per-tool `deny`, `ask` and `allow` rules;
hard denies and workspace writability still take precedence. An explicit deny
also overrides remembered grants. Hosts should clear a tool's remembered grants
when resetting its rule to `ask`, as the CLI editor does.

`session.configure(profile, policy, command_id)` accepts idle sessions and root
sessions waiting for input/approval. Active descendants still block changes;
workspace writability cannot change during an already prepared approval.
SDK/headless defaults remain unchanged.

### Werk native tools: `werk.fetch_output`

`WerkNativeTool::discover` also returns `werk.fetch_output {output_id, path}` when `get_job` is
allowlisted and the server advertises `api.outputs` with `read`. API changes for hosts that build
a `ToolContext` or call the client directly: `ToolContext.native_jobs` is now
`native_receipts: Vec<NativeRef>` (derived from `ToolResult.ww_receipt`, a host-written field
beside `data`). `ToolResult` has the new public field `ww_receipt: Option<..>`, so a struct literal
of `ToolResult` needs `ww_receipt: None` (a source break for SDK hosts; use `ToolResult::ok` or
`..` where possible); `WerkClient::output(id, limit)` takes the byte limit and requires a matching
`Content-Length`; `WerkClient::credential_ref()` names the credential. A client built with an
opaque key has a connection-local credential name: after a restart, or under another origin or
credential, the agent runs `werk.get_job` once more before `werk.fetch_output` (`werk.get_job`
and `werk.cancel_job` accept any job id a result of the session named). The whole download must
finish within the connection's `timeout_ms` (default 120 s, at most 600000 ms = 600 s): for a slow
link to a remote server raise `timeout_ms` (up to 600 s), retrying alone does not help. On a very
slow link a large output cannot be fetched with this tool: 64 MiB at 100 KiB/s needs about 11
minutes. A reverse proxy in front of werk1112 must pass
`/werk/v1/outputs/<id>` through unchanged (keep `Content-Length`, no re-chunking, no
compression), otherwise `output_incomplete` and nothing is written. `HostPolicy::can_request` hides
`werk.fetch_output` when `werk.get_job` is denied. See
[security](security.md#saving-werk-job-outputs-werkfetch_output).

### Native sandbox configuration and migration

`EngineBuilder::sandbox(Sandbox)` and `WorkerEngine::sandbox_doctor()` remain the
shared host integration points. `Sandbox` now has a `native: NativeSandboxConfig`
field; update exhaustive struct literals or use `..Default::default()`. Native
configuration is host-owned and cannot be selected by project/model content.
`WorkerEngine::create_session_in_workspace` accepts an already opened Workspace
when loading host permissions before session admission. It preserves that object
instead of reopening its path. `Project::save_in_workspace` similarly preserves
the selected object while writing preferences.
`Workspace`, `ProcessLimits`, `ProcessOutput` and job-control APIs retain their
import paths. Library-only consumers still use `default-features = false`.

### Network approvals in SDK hosts

The library stays policy-neutral: a host chooses what its sessions may reach. Approved hosts reach the
sandbox through `NativeSandboxConfig`; the CLI sets these fields the same way (see
[Network approvals](sandbox-commands.md#network-approvals) and the design record
[Network approvals: design](network-approvals-design.md)). All of them are `#[serde(skip)]`, so none is
read from or written to JSON configuration.

| Field | Meaning |
|---|---|
| `net_session_hosts: Vec<CapabilityGrant>` | `net.proxy` grants for this process only (what `--net-allow`, `--net-preset` and `--grants` fill); in memory, never stored with a session; they apply to every session the process creates or reopens |
| `net_user_hosts_file: Option<PathBuf>` | The user host list file this process reads for every tool call; `None` (the default) means the list is not used. Use `net_proxy::user_hosts::default_path()` for the file `ww` uses |
| `net_off: bool` | This process uses no approved host from any source (the list, the session hosts and the session policy); process state only, never stored |
| `net_allowlist_origins` | Display only: where each effective host came from (`NetHostOrigin`: `SessionPolicy`, `ThisProcess`, `UserList`) |

`net_proxy::effective_hosts_for_process(net_off, policy, session_hosts, user_file, now_ms)` is the one merge
(`effective_hosts` and `effective_hosts_from_files` are its parts), and
`NativeSandboxConfig::apply_effective_hosts` writes its result into the configuration; the engine does the
same for every tool call. A `net.proxy` deny or hard-deny in the session policy empties the allowlist. An
untrusted or invalid user list is an error of the view and refuses the sandboxed process starts of the
session (`network_hosts_untrusted`, `network_hosts_invalid`).

Behavior changes for SDK hosts:

- `net.proxy` grants are never restored from storage: `open_session` drops them from a restored policy and
  `SavedPolicy` drops them on save and load, so a host supplies network approvals again through
  `configure` or `net_session_hosts` after each start. `net.proxy` grants an SDK caller puts in a session
  policy stay in the stored row until the next reopen strips them.
- `NativeSandboxConfig::net_grants_file` and the per-project grants API (`net_proxy::grants::{NetGrants,
  file_for, is_active, load, active, write_atomic}`) are removed; per-project approvals are not read.
- A sandbox that cannot serve approved hosts fails every process start that carries them, before the
  program starts, with `network_unavailable` or `sandbox_network_ca_missing` (the result is `failed` with
  `executed: false`). `Sandbox::network_support()` answers statically whether the configured sandbox can
  serve hosts at all, and `Sandbox::network_readiness(lease)` also checks what is known at the workspace.
  `execution_description` of such a sandbox still says `network: false` while hosts are approved, because a
  description never reaches an approval or a launch while the hosts cannot be served. The doctor report
  gains `capabilities.network_proxy` (`{available, error?}`; additive).
- `NetworkObservation` no longer has the field `unavailable` and the local note `net_unavailable` is gone
  (old stored results keep the raw note; nothing reads it): code that builds or destructures a
  `NetworkObservation` must drop the field.

The `Preset` type of `net_proxy` has the new fields `summary` and `note`, `cargo_online(&Allowlist)` is the
one shared cargo rule, `Allowlist` gained `add_entry`, `from_policy_with_entries`, `canonical_entries` and
`digest` (`extend_active` now returns the entries it added), and `net_proxy::user_hosts` holds the trusted
list (`load`, `add`, `remove`, `PurgeLock`, `LockFileOutcome`).

The Cargo feature `test-support` is internal and unsupported: it exposes test hooks (for the macOS tree helper and the toolchain directory validation) that weaken protections inside the process, and it may change or disappear at any time. Never enable it in an application or a release build.

Doctor returns schema version 2 with separate `capabilities.files`, `process`,
`browser_check` and `browser_control` entries, even if a process backend is
unavailable. Check `available`, `probe_verified` and `verified` for each entry;
`Ok(report)` alone no longer means processes are usable. Call
`Sandbox::require_process_backend().await` for that gate. Browser probes are
separate from Doctor's process startup probe.
Doctor probes inside a scratch folder `werk_doctor_*` of the OS temporary directory and
always removes it again, also after a failed probe or a dropped future. The report's
`cleanup` entry is `{"removed":true}`, or `{"removed":false,"path":...,"error":...,"hint":...}`
when the folder could not be removed (then `ww tmp purge` lists and deletes it).

Windows hosts explicitly call `Sandbox::create_native_workspace(path).await`
for a new empty directory, then populate it. Its LPAC backend explicitly denies
child creation and enforces a Job process cap of one. After all engines/jobs are closed,
`remove_native_workspace_profiles(&workspace)` removes its AppContainer profiles.
The optional Windows coding profile uses
`NativeSandboxConfig.windows_process_tree = Some(WindowsProcessTreeConfig {
provisioning: manifest_path })` and a separately provisioned dedicated account.
It is disabled by default, requires workspace write authority, and refuses
missing or changed provisioning. See [setup and native acceptance](windows-process-tree-provisioning.md).
macOS's constrained mode requires explicit
`NativeSandboxConfig { macos_path_based_workspace: true,
macos_system_task_access: true, ..Default::default() }`. Both options default to false. Existing hosts
that selected only path-based workspaces must explicitly accept the new
authenticated system task-access exception before processes can launch. The
exception retains a readable, usable `com.apple.taskgated` send right; the
launcher verifies it against a privileged launchd lookup and rejects unknown
or unverifiable endpoints. macOS backend configuration version 9 (7 added the task-access exception, 8 denies process info of other
processes, 9 denies writes to `.werkworker`) invalidates
earlier process approval descriptions. This mode does not support ordinary
multiprocess builds, hostile external workspace renames or complete host IPC
isolation. See
[native contracts and validation](cross-platform-sandbox.md) before enabling it.

Prepared process calls without contract version 2 are rejected; recovery does
not replay an unknown execution. Saved CLI permissions use versioned object
identity keys and do not import legacy path-keyed rights. Linux identity now
includes immutable `statx` birth time; legacy `dev:ino` sessions require a fresh
session. Check `Workspace::supports_persistent_identity()` before retaining
authority across host restarts. macOS currently lacks this durable proof and
rejects persisted session reopen / permission saving; fresh live sessions remain
available. Filesystems without Linux birth time have the same conservative limit.
File grants remain
separate from process grants. No new helper binary or installer dependency is
introduced.

`ModelRequest.reasoning_tier` captures an optional session override before token
counting. `None` inherits the connection; `Some("default")` explicitly follows
the protocol default and suppresses an inherited native effort. Custom context
builders and Rust request literals must include the field (`None` to inherit).
Older serialized requests omit it and continue to deserialize. Provider count
cache keys and request fingerprints distinguish the captured selection.

Steering emits `Diagnostic` codes `steering_queued` and `steering_applied` for
acceptance and inclusion at the next model-request boundary, respectively.
These confirm delivery, not semantic compliance or completed implementation.

`ContextSnapshot.source` is an optional canonical-prefix selection checkpoint;
`planning` contains optional planner count/progress diagnostics. Custom builders
can use `None` for both fields. Older serialized snapshots remain readable.
Neither field is a cached permission, token admission or model-completion claim.

Every event carries schema version, opaque event/session/run IDs, monotonic
session cursor and Unix-millisecond timestamp. `EventKind` is a typed Serde
tagged union (`type`, optional `data`). Families cover session creation/recovery,
commands, run states, steps, model requests/deltas/completion/failure, tool
intents/starts/outcomes, approval and interaction, skills, plans and context.

Model fragments identify an attempt. A failed attempt's visible text remains
in its attempt record; it is not a successful assistant message. Final tool
calls map provider IDs to distinct invocation IDs and assistant message indices.
Repeated provider IDs in different turns are valid. Repeated command IDs are
not new work. Errors and denied calls have terminal tool results in the next
provider request.

SDK event consumers read bounded batches of 128 from durable history and use
watch notifications only to wake up. Slow/paused/dropped subscribers are not
execution dependencies. The JSONL host additionally bounds its output queue
and emits `resync_required` when a subscription cannot keep up.

Host applications, including the planned werkStation wrapper suite, own the
trusted host configuration, render prepared approval details, store the last
session cursor, reconnect with `open_session`, then answer existing request IDs.
A session ID is an identifier, not an
authentication credential. A future remote transport must add authorization
outside this local stdio protocol. Do not turn model text or process stdout
into host commands.

Rust hosts depend on the `werk-worker` package and import `werk_worker`.
Library-only consumers can set `default-features = false` to omit the optional
ratatui/crossterm client dependencies, as the
[separate consumer crate](../examples/sdk-consumer/Cargo.toml) demonstrates.
Default installs include both CLI commands. Hosts that use a separate process
can use `ww rpc` and the [JSONL protocol](protocol.md). The planned werkStation
suite will compose this agent component with werk1112; see
[component boundaries](architecture.md#components-and-planned-werkstation-integration).

For image input, construct `attachments::ImageAttachment::from_bytes(&png_or_jpeg)`
and use `session.submit_with_images`, `session.follow_up_with_images` or
`run.steer_with_images`. Existing text methods keep their signatures. Images
are durable in `Message.images`; old session JSON defaults to an empty array.
Providers receive standard OpenAI text/image content parts. Explicit
`Support::Unsupported` rejects an image before accepting the command; `Unknown`
lets the server validate model support. No model capability is inferred from
successfully importing a clipboard image.

Configure `parallel::ExecutionConfig` on the builder before `build`. Provider
implementations can report `providers::InferenceConcurrency` through the defaulted
`ModelProvider::concurrency()` method. Unknown capacity serializes inference.
The tree shares the root's total `Limits.max_model_requests`; each run retains
its own metrics. `Run.children`, `Run.tree_model_requests`, `SessionData.parent`
and `EventKind::Subagent` expose durable orchestration state. See
[subagent semantics and examples](subagents.md) before implementing a host UI.

New root runs are adaptive by default. `EngineBuilder::harness(harness::HarnessConfig)`
optionally configures completion criteria and explicit host guidance. Legacy mode
values are migrated for new roots; existing run contracts are preserved. Existing struct literals and provider implementations remain
compatible. Run-bound configuration, completion records and generated-message
provenance occupy the reserved `SessionData.metadata._werkworker_harness` object;
old sessions without it remain classic on resume. See [adaptive harness](harness.md)
for exact examples, limits, completion semantics and metadata requirements.
`ModelProvider::input_token_source(&request)` is an optional, non-I/O diagnostic
method; its default reports native cached evidence or an unspecified provider
estimate. It does not replace `count_input_tokens` / `estimate_input_tokens`.
