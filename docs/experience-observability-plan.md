# Plan: Experience, Quality and Observability

The goal is an Experience that is "very good to excellent" in both security **and** usability. Guiding principle: **the secure path is the most convenient path.** A secure system that can only be operated with manual admin work, JSON requests and raw error codes will be bypassed or misconfigured.

This plan builds on the Windows tree profile ([Setup and limits](windows-process-tree-provisioning.md), [Native child process plan](native-child-process-plan.md)). Linux and macOS follow the same Experience once their tree profiles are in place.

## Guidelines

- **Security stays just as strict.** No convenience may soften a boundary. Every convenience feature works through the existing verified paths (provisioning, approval hash, deprovisioning).
- **Plain text instead of codes.** The user never sees only `sandbox_unavailable` or `0xC0000142`, but the cause and the next step. Machine-readable codes remain for scripts.
- **Observability following the werk1112 convention.** Bounded and content-free, missing values are missing (no invented zeros), only a few bounded labels, `n/a` in displays. The repos stay separate: werkWorker exports on its own, Prometheus scrapes both, Grafana shows both.
- **Opt-in and local.** Export only after explicit activation, only on loopback, with its own API key. `docs/security.md` is updated accordingly.

## Findings from the inventory

| Area | Current state | Consequence for the plan |
| --- | --- | --- |
| Session store | One SQLite table `sessions(id, revision, data)`; `data` is the complete `SessionData` JSON with runs, tool results (`Outcome`, `error_code`, `Effect`), approvals, `Metrics`, subagents. WAL mode, app-side owner lock. | Metrics can be derived from durably stored facts, including for short `ww run` invocations. An exporter needs read-only access without the owner lock. |
| Error display | `main` prints `code: message`; `ww run` does not show failed tools at all; the TUI shows `Failed <code>`; `ww sandbox doctor` prints raw JSON. | A central error catalog used by CLI, TUI and Doctor. |
| Sandbox configuration | Only via `--native-sandbox-config` and `--process-limits`, not stored. Provisioning is a separate admin step with a hand-written request. | Guided setup and removal with a stored, trusted host configuration. |
| Provider routing | The choice of local or third-party provider is in `provider.discovery["routing"]`, but not per run. The werk1112 `request_id` is validated, but only used in error texts. | Record the route and `request_id` per model request. This makes the frontier share visible and makes the agent and inference views correlatable. |
| werk1112 | `/metrics` (Prometheus 0.0.4, API key, loopback), `/werk/v1/observability` with envelope and `schema_version`, `werk top`, Grafana dashboard `werk-observability` with `DS_PROMETHEUS`, `validate.py` and `smoke.py`. | These conventions are adopted 1:1. |
| Tests | On Windows around 30 integration tests fail and one hangs; the same failures exist in HEAD. | A green test run is a prerequisite for "very good" and comes first. |

## Work packages

### AP0 – Foundation: red Windows tests

The pre-existing failures in `work_cycle`, `completion`, `isolation`, `output_recovery`, `process_input`, `subagents`, `harness`, `session_management`, `browser_view` and the hang in `read_loop_recovery` are fixed. The causes are Unix assumptions (`/bin/sh`) and tests that use the LPAC backend with ordinary temp directories instead of prepared workspaces.

- Tests that need a real sandbox create their workspace through the intended path or are skipped as appropriate for the platform, with a visible reason.
- No test may hang: every process test gets a time limit.

**Acceptance:** `cargo test --locked` is fully green on Windows and finishes in bounded time. Linux and macOS CI stay green.

### AP1 – Error catalog and plain text (all platforms)

A central catalog maps every `WorkerError` and `ToolResult` code to an entry:

- title, cause in one sentence, next step, pointer to the docs,
- category for the metrics: `sandbox_denied_write`, `sandbox_denied_network`, `limit_process`, `limit_memory`, `limit_time`, `setup_required`, `cleanup_required`, `approval`, `provider`, `internal`.

Windows status codes from payloads are translated. Example: `0xC0000142` becomes "A program could not initialize under the sandbox"; an access denied in the sandbox context becomes "The sandbox blocked writing outside the workspace and temp".

The catalog is used in these places:
- `main` (message plus hint and matching exit code),
- `ww run` (failed tool results are displayed),
- TUI (`tool_result_label`, transcript),
- Setup (`error_message` as the model),
- Doctor.

`--json` and the codes stay unchanged.

**Acceptance:** A test extracts all codes produced in the source code and fails on a code without a catalog entry. Snapshot tests cover the display in CLI and TUI. No user path shows a bare code any more.

### AP2 – Transparency of the boundaries

- **`ww sandbox doctor`** prints a readable summary by default: active profile, files (workspace and temp writable, rest blocked), network, processes and limits, provisioning state, open cleanup receipts. Every defect comes with the next step from AP1. `--json` provides today's format.
- **TUI:** A "Sandbox" tab shows the same information. The approval prompt for process tools names the effective boundary ("runs in the sandbox account, no network, max. 64 processes, 8 GB, 10 min").
- **Receipt per run:** After every `process.run` a short line appears with profile, duration, exit class, blocked accesses by category and confirmed cleanup.

**Acceptance:** Doctor and TUI show the boundaries without jargon. Every receipt matches the metrics from AP4.

### AP3 – Guided setup and removal (Windows)

- **`ww sandbox setup`**:
  - detects the Rust sysroot, MSVC (via vswhere) and the Windows SDK,
  - selects the narrow subtrees,
  - shows beforehand what will be created (account, group, filter, directories, size),
  - obtains a single explicit UAC consent (starts `ww-windows-provision` with `runas`),
  - afterwards verifies itself with Doctor and a small Cargo run.
- **Stored host configuration:** Profile and limits live in a trusted global file (`%APPDATA%\werkworker\native-sandbox.json`, ACL host and admins only, never in the workspace). `--native-sandbox-config` is then no longer needed. The flag remains as an override.
- **Linker without project changes:** The host sets `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER` to the provisioned linker. The environment allowlist is extended for exactly this purpose. No `.cargo/config.toml` needed any more.
- **`ww sandbox remove`**: shows what will be removed, asks about the workspace and calls `--deprovision` with UAC. The report is printed in readable form.
- **`ww sandbox status`**: short summary of the provisioning (account, filter, size, last use).
- **Logon session:** The provisioning is currently bound to the Windows session ID. Check whether it survives logoff and reboot. If not: rework the binding so that it checks the user instead of the session number, without weakening the boundary, or Doctor clearly explains the re-provisioning.
- **Integration into the interactive setup:** After profile and access, `cli_setup.rs` offers an optional "Process sandbox" step that runs Doctor and, if needed, starts `ww sandbox setup`.

**Acceptance:**
- A fresh machine reaches a working Cargo run with one command and one UAC consent, without hand-written JSON.
- `ww sandbox remove` demonstrably leaves no objects behind.
- The provisioning survives logoff and logon, or Doctor says exactly what to do.

### AP4 – Observability (option A: own export, separate repos)

**a) Capture missing facts** (content-free):
- per model request: route (name, transport, `local` for loopback, otherwise `remote`) and the werk1112 `request_id`, stored in `ModelCompleted.metadata` or `AttemptFailed`;
- per `process.run`: backend, exit class (`zero`, `nonzero`, `timeout`, `cancelled`, `start_failed`), duration, category from AP1, peak number of processes in the job (where measurable), cleanup confirmed yes or no.

The fields are produced via an allowlist; paths, arguments and outputs are never taken over.

**b) Telemetry module** modelled on `werk1112/src/observability.rs`: bounded totals, active runs (upper limit), a ring of the most recent runs. It is fed at the central point `SessionData::emit`.

**c) Exporter `ww observe serve`**: a long-running, read-only process.
- It opens the session stores without the owner lock and without write access (SQLite WAL allows parallel readers) and derives the totals from the stored runs. This also captures short `ww run` invocations, and restarts lose nothing.
- Running TUI and RPC sessions additionally provide live gauges such as active runs and open approvals.
- Endpoints:
  - `/metrics` (Prometheus 0.0.4, `text/plain; version=0.0.4; charset=utf-8`, `Cache-Control: no-store`),
  - `/werkworker/v1/observability` (envelope `{protocol, request_id, data{schema_version: 1, …}}`).
- Loopback only, with its own API key (`ww observe key generate`, Bearer or `X-API-Key`), off by default.

**d) Metrics** (prefix `werkworker_`, units in the name, `_total` for counters, only bounded labels; IDs only in the JSON, never as labels):

| Metric | Type | Labels |
| --- | --- | --- |
| `werkworker_runs_total` | counter | `status` |
| `werkworker_runs_active` | gauge | – |
| `werkworker_model_requests_total` | counter | `route` (`local`/`remote`) |
| `werkworker_input_tokens_total`, `werkworker_output_tokens_total` | counter | `route` |
| `werkworker_tool_invocations_total` | counter | `tool`, `outcome` |
| `werkworker_approvals_total` | counter | `decision` |
| `werkworker_approval_wait_seconds_total` | counter | – |
| `werkworker_process_runs_total` | counter | `backend`, `result` |
| `werkworker_process_duration_seconds_total` | counter | `backend` |
| `werkworker_sandbox_denials_total` | counter | `backend`, `kind` |
| `werkworker_sandbox_errors_total` | counter | `backend`, `category` |
| `werkworker_process_last_success_timestamp_seconds` | gauge | `backend` (last run with exit class `zero` and confirmed cleanup; absent if there is no such run) |
| `werkworker_process_last_run_timestamp_seconds` | gauge | `backend` |
| `werkworker_cleanup_pending` | gauge | – |
| `werkworker_subagents_active`, `werkworker_subagents_total` | gauge/counter | – |
| `werkworker_store_sessions`, `werkworker_store_read_errors_total`, `werkworker_uptime_seconds` | gauge/counter/gauge | – |

The frontier usage share is given by `rate(werkworker_model_requests_total{route="remote"})` relative to the total rate.

**e) Grafana and Prometheus** under `utils/observability/`:
- Dashboard "werkWorker · Agent & Sandbox", `uid: werkworker-observability`, `DS_PROMETHEUS`, `job="werkworker"`, `spanNulls: false`, stable panel IDs, colours matching werk1112.
- Panels: runs and status, model requests local versus remote, tokens, tool results, approvals and wait time, sandbox runs by result, blocks by kind, error categories, availability, open cleanup receipts, subagents.
- `prometheus.yml` with job `werkworker`, Bearer `credentials_file`.
- `validate.py` and `smoke.py` analogous to werk1112: isolated exporter, 401 without key, schema check, no model needed.
- `cargo test-observability` alias.

**f) Correlation:** The JSON per run contains the werk1112 `request_id`s. This allows an agent run to be placed next to the matching inference requests in `werk top` and in the werk1112 logs, without IDs as Prometheus labels.

**Acceptance:**
- Prometheus scrapes werk1112 and werkWorker together, both dashboards run side by side.
- All metrics are content-free; a test checks the label allowlist and that no paths or texts end up in the output.
- A short `ww run` shows up afterwards in the counters.
- `validate.py` and `smoke.py` are green.

**Telemetry data model (AP4a/b, implemented):**

Stored fields (all produced via an allowlist, never paths, arguments, outputs, prompts or URLs; missing values are missing, they are never invented as 0):
- `EventKind::ModelCompleted.metadata`: `route` (`local` only for a literal loopback origin, otherwise `remote`), `transport` (`werk_protocol` or `openai_compatible`), `route_name` (name of the chosen candidate, only with routing) and `werk_request_id` (validated `x-werk-request-id`, only with the Werk transport). If a value is missing, the field is missing.
- Failed attempts: the same fields in `Run.attempts[].route`; `werk_request_id` only if the protocol error carries an ID. `EventKind::AttemptFailed` itself stays unchanged (`attempt_id`, `code`).
- `ToolResult.data.sandbox_receipt` for `process.run` (result, also on errors), for `process.start` in the results of `process.status` and `process.wait` once the job has finished: `{"schema":1,"backend":…,"duration_ms":…,"exit_class":"zero|nonzero|timeout|cancelled|start_failed","limit":"process|memory|cpu|output" (only if observed),"total_processes":… (only if measurable),"cleanup_confirmed":true|false}`.
  - `backend` is the ID from the sandbox description (`windows-account-job-tree`, `windows-lpac-job`, `bubblewrap`, `seatbelt-single-process`).
  - `limit` comes from the job notifications (Windows account job tree: process, memory and CPU time limit) or `output` when the output is truncated; the other backends report none otherwise.
  - `total_processes` is provided by the two Windows backends (job accounting); bubblewrap and Seatbelt omit it.
- The error category is not stored; it follows from `error_code` via `werk_worker::error_guide::category(code)`.

Telemetry module `src/observability.rs`: `Telemetry::record` folds every event into bounded totals (runs by status, model requests and tokens by route, tools by name and result, approvals and wait time, process runs by backend and exit class, sandbox errors by backend and category, limit hits, subagents, `cleanup_pending`), active runs (upper limit 128) and a ring of the last 64 runs. It is fed in `SessionData::emit`; `aggregate(&[SessionData])` derives the same totals from stored sessions (for the exporter in phase C). Tool names outside the built-in list appear as `other`.

### AP5 – Measurable security

- **Audit of the Everyone surface:** `ww sandbox doctor --audit` lists host objects (file system roots, registry hives, devices) that the sandbox account can write with its actual token. This makes the deliberate trade-off verifiable.
- **Full native suite on a regular basis:** `tests/windows_process_tree.rs` with timeout, cancellation, host crash, process budget and DNS, on a self-hosted runner. Result as a badge or report.
- **Win32k:** Document the decision. Win32k stays open as long as toolchains need User32; the private desktop and the job UI limits bound the impact.

**Acceptance:** The audit runs on this host and documents the residual surface. The native suite runs automatically and is green.

**Status (implementation):** `ww sandbox doctor --audit [--json] [--out FILE]` is implemented (read-only, without administrator rights, without a process; logon of the sandbox account, user token with the runner's function, from it an AppContainer token via `NtCreateLowBoxToken`; the verdict is made by `AccessCheck`, the DACL only explains which entry grants; objects that cannot be evaluated are listed with their path; limits 4000 objects, 1000 entries per root, 60 s). `scripts/run-native-suite.ps1` runs the native suite non-elevated against an existing provisioning and writes a result JSON without contents; the Win32k decision and self-hosted operation are in `docs/security.md` and `docs/windows-process-tree-provisioning.md`. Open until acceptance: the user runs the audit and the suite on the provisioning host.

### AP6 – Data lifecycle: everything stored is discoverable and deletable

No werkWorker component may accumulate data that cannot be found and removed with one command. The models are `ww tmp` / `ww cache purge` and the counterpart in werk1112: list, `--dry-run`, delete by ID or `--all`, `--json`, age filter, never follow symlinks, protect active data.

| Stored data | Today | Target |
| --- | --- | --- |
| Temporary files | `ww tmp purge` | unchanged |
| Build directories, backups, shared caches | `ww cache purge` | unchanged |
| Session stores (SQLite incl. `-wal`/`-shm`, owner lock, attachments) | individually via `ww sessions` | Retention rule and `ww sessions prune --older-than-days N`, deletion including attachments |
| Configuration (global, connections per workspace, project preferences, stored workspace permissions) | not covered | `ww data list --kind config` / `purge`, only with explicit selection |
| LPAC AppContainer profiles | `ww sandbox remove-workspace-profiles` | included in the overview |
| Windows tree provisioning | `ww-windows-provision --deprovision` | `ww sandbox remove` (AP3) |
| Private temp and Cargo home of the sandbox account | grows without limit | `ww sandbox prune` empties them without deprovisioning and without admin rights |
| Stored sandbox configuration (AP3) | new | removed along with `ww sandbox remove` |
| Observability: exporter key (AP4) | new | `ww observe key remove`; telemetry itself stays purely in memory |
| Browser runtime, per-user Bubblewrap | install scripts | included in the overview, with removal |

**Inventory of 22 November 2026 – gaps without a deletion path (status 22 November 2026: gaps 1–5 and 7 closed, 6 except for two parts, see "Closed" in each):**

1. Session store with `-wal`, `-shm`, `.owner.lock` and `artifacts/`: only individual sessions can be deleted. Artifacts expire after 7 days only on read and are never physically removed. **Closed:** `ww data purge --kind store|artifacts` (store always together with `-wal`/`-shm`/owner lock, refused while a host is running), `ww data purge --kind artifacts --expired` and `ww sessions prune --older-than-days N` also remove the artifacts that no remaining session references.
2. Configuration: `config.json`, `connections/<hash>.json` (not attributable for the user), `workspace-access/v2-*.json` (orphaned entries of deleted workspaces) and leftover `*.tmp` after a failed save. **Closed:** `ww data list` lists `config`, `connections` (with workspace, as far as a stored session determines it), `access` (orphaned marked) and `stray`; `ww data purge --kind config|connections|access|stray`, `config` and `access` only with `--include-config`, `--orphaned` for orphaned entries.
3. Browser runtime and per-user Bubblewrap under `~/.local/share/werk-worker/tools`. **Closed:** kind `tools` in `ww data list`, `ww data purge --kind tools`.
4. Installed binaries and the PATH entry set by the Windows installer: no uninstall. **Closed:** `ww uninstall [--dry-run] [--remove-path] [--keep-data]` (Windows: deferred deletion of the running `ww.exe` via a helper script in `%TEMP%`, refusal when a provisioning exists, in Git repositories and under `target/`).
5. macOS: `werk_process_*` temp folders after crashes; the prefix is missing in `ww tmp`. **Closed:** `ww tmp` recognises the prefix.
6. Windows: no list and no `--dry-run` for AppContainer profiles and provisionings. ACL and Low label from `create-workspace` are not reverted. The crash receipt `incomplete-run.json` cannot be inspected. **Closed:** `ww sandbox list` (LPAC profiles and provisioning, read-only), `ww data list` lists `lpac-profiles` and `windows-tree`, `ww sandbox remove-workspace-profiles` reverts ACL and Low label if they are exactly those set by `create-workspace`. `ww-windows-provision --list` and `--deprovision --dry-run` as well as the display of the crash receipt in `ww sandbox status` and `ww sandbox doctor` came with AP3.
7. Backups: reader exists, writer not found; clarify whether the data kind is still produced. **Clarified and closed:** Nothing in `src/` and `scripts/` writes to `werk-worker/backups` or `binary-backups`; the data kind now arises only from legacy data. It remains visible as kind `backups` in `ww data list` (removal: `ww cache purge --all --kind backup`).

**Planned commands:**

- `ww data list [--json]` as a complete, read-only overview with location, size and state.
- `ww data purge --kind store|artifacts|config|connections|access|tools [--dry-run] [--all]`. An active host (owner lock) protects the store, and `-wal`/`-shm` are always removed together with the database.
- `ww sessions prune --older-than-days N` and `ww data purge --kind artifacts --expired` for expired artifacts.
- `ww tmp` additionally recognises `werk_process_`.
- `ww uninstall [--dry-run] [--remove-path]` with deferred self-deletion on Windows.
- `ww sandbox list` (LPAC profiles and provisionings), `ww sandbox remove-workspace-profiles` also reverts ACL and label, `ww-windows-provision --list` and `--deprovision --dry-run`, `ww sandbox status` shows crash receipts.

`ww data list` shows all kinds with location and size, `ww data purge` deletes selectively. A complete removal ("uninstall") is `ww sandbox remove` plus `ww data purge --all --include-config`. Repos and their `target` experiments are outside this management and are never touched.

**Acceptance:** Every new feature of this plan lists its data locations in the inventory. A test creates all data kinds and checks that nothing is left after `purge --all`. A run of the test suite itself leaves no data behind.

## Order and division of labour

Opus plans, writes the assignments and accepts. Sonnet implements and writes the tests. Haiku runs builds and tests and summarises. Failures go back to the responsible Sonnet agent.

| Phase | Packages running in parallel | Dependency |
| --- | --- | --- |
| A | AP0 (tests) ∥ AP1 (error catalog) ∥ AP6 inventory (survey only) | – |
| B | AP2 (transparency) ∥ AP4a+b (facts, telemetry module) | AP1 |
| C | AP3 (setup and removal) ∥ AP4c–f (exporter, dashboard) ∥ AP6 commands | AP2, AP4a+b |
| D | AP5, overall acceptance, docs | all |

Per phase: Sonnet agents with clearly separated file areas, then a Haiku run (build, Clippy, rustfmt, tests, E2E), then review by Opus, rework goes back to Sonnet. Admin steps (UAC) are performed by the user. Cleanup is demonstrably done at the end of each phase.

## Yardstick "very good to excellent"

| Criterion | Target |
| --- | --- |
| Setup | One command, one UAC consent, no JSON; self-check at the end |
| Removal | One command, demonstrably without leftovers; all stored data discoverable and deletable |
| Errors | No bare code in the user path; every block with cause and next step |
| Transparency | Boundaries visible before approval, receipt after every run |
| Observability | Agent, sandbox and frontier share in Grafana; correlation with werk1112; content-free |
| Reliability | Full test suite green on Windows, native suite automated |
| Security | Boundaries unchanged; residual surface evidenced by the audit |

## Decisions (22 November 2026)

1. **Exporter data source:** derived read-only from the session store; running sessions additionally provide live gauges.
2. **Exporter API key:** its own key, separate from werk1112.
3. **Stored sandbox configuration:** global under `%APPDATA%\werkworker`, ACL host and administrators only.
4. **Language of messages:** English like the rest of the CLI and TUI; translation later.
5. **Network proxy with allowlist and work in the real checkout:** next expansion stage with its own plan.
6. **Data lifecycle:** All stored data must be discoverable and deletable (AP6).
