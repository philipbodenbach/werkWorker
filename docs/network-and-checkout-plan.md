# Plan: Network with allowlist and working in the real checkout

Two extensions for the process sandbox, both security-critical and both strictly opt-in:

1. **Network with allowlist:** Process tools (e.g. `cargo fetch`, `git clone` over HTTPS, `pip install`) reach only approved hosts, through a proxy on the host. The default stays "no network".
2. **Real checkout:** Process tools work directly in the existing project folder instead of a workspace of their own, with hard blocks for sensitive paths and a complete, verifiable rollback.

The basis is the [plan for experience and observability](experience-observability-plan.md) and the [provisioning of the tree profile](windows-process-tree-provisioning.md). The guidelines apply unchanged: the boundary does not get softer, the safe path is the most convenient one, everything stored can be found and deleted, telemetry stays content-free.

## Inventory

| Area | Status |
| --- | --- |
| Network in the tree profile | Seven WFP block filters for the sandbox account (connect, accept and resource assignment for IPv4/IPv6, plus RPC because of brokered DNS), sublayer weight `u16::MAX`, filter weight 15. The payload is an AppContainer without capabilities and therefore does not reach loopback either. |
| Network in the host | `http.fetch` is a broker in the host: GET/HEAD only, no redirects, DNS pinning, public IPs only (SSRF protection), bounded response size. The browser uses a parallel broker pattern with approvals per origin. There is no CONNECT proxy. |
| Approvals | `CapabilityGrant` with `resource` (today an exact origin), expiry time and `remembered_grants`. This fits per-host approvals. |
| Environment in the payload | The runner lets only approved variables through; `HTTP_PROXY` and similar are rejected today. |
| Workspace | The LPAC profile (`create-workspace`) and provisioning always create a **new** folder with a protected DACL and low label. `load()` binds the manifest to exactly that folder. Restoring a kept workspace during deprovisioning already removes exactly the three sandbox SIDs and takes the label back. |
| File tools | `files.read/write/edit` run in the host with the rights of the user and already work in any folder today. The sandbox rights affect process tools only. |
| Linux / macOS | Bubblewrap binds the workspace in directly (`--bind-fd`), without a network namespace. Seatbelt works with path rules. Both can be extended without changes on disk. |

## Central risk: TLS under the restricted token

According to the documentation of Anthropic's `sandbox-runtime`, Windows gives a restricted token no TLS credentials. Clients that use the operating system TLS stack (Schannel) then fail at the HTTPS handshake: `curl.exe` from System32, PowerShell, .NET, winget and Git with Schannel. The default `cargo` uses libcurl with Schannel on Windows and is probably affected. Clients with their own TLS stack work: Python/pip, Node, Go, Java, Git for Windows with the OpenSSL backend.

Our payload additionally has an AppContainer; whether that changes the situation is open. The network part therefore begins with a time-boxed feasibility test (N0) before anything is built out.

## Part A – Network with allowlist

### N0 – Feasibility test (first, time-boxed)

On a test provisioning with a port range (see N2) and a minimal CONNECT proxy, the following is checked in the sandbox account:

| Client | Check |
| --- | --- |
| `cargo fetch` (default build, Schannel) | with `CARGO_HTTP_PROXY`, `CARGO_HTTP_CHECK_REVOKE=false` |
| `cargo` with rustls/OpenSSL backend (if available) | same procedure |
| `git clone https://…` (Git for Windows, OpenSSL backend) | with `GIT_SSL_CAINFO` |
| `python -m pip download` | with `HTTPS_PROXY` |
| Negative control | A connection to an external IP, to a loopback port that is not approved, and DNS resolution in the payload must fail |

The result decides the architecture for Windows:

- **TLS works:** Proxy path as in N1–N3.
- **Only Schannel fails:** Proxy path for clients with their own TLS. For Cargo, preferably a Cargo with its own TLS backend in the provisioned toolchain, otherwise a hardened pre-fetch brokered by the host (see Decision 3).
- **Everything fails because of the AppContainer:** Decision by you (Decision 1).

**Acceptance:** Result table with raw output. The test provisioning is afterwards verifiably removed completely.

### N1 – Proxy module in the host (all platforms)

- CONNECT-only, no TLS interception. The target `host:port` must be on the allowlist; by default only port 443.
- The proxy resolves the name once on the host, checks it with the existing `public_ip` logic and connects to exactly that address. IP literals are rejected unless they are explicitly approved.
- Optional second safeguard: compare the SNI in the ClientHello with the CONNECT target.
- Access token per run (`Proxy-Authorization`), constant-time comparison. The proxy listens only on loopback (Windows, macOS) or a Unix socket (Linux).
- Limits for connections, bytes and idle time. It runs only while a run needs it.
- New error code in the catalog (e.g. `proxy_host_denied`, category `sandbox_denied_network`).
- Content-free counters for observability: connections allowed/denied, bytes. No host names in metrics (Decision 5).

**Acceptance:** Unit tests for parser, allowlist, public IPs, token, limits and content-freeness; a local end-to-end test without sandbox.

### N2 – Windows integration

- **Provisioning:** new option for a fixed port range (e.g. 60080–60089). It installs additional WFP PERMIT filters for the account, only for `127.0.0.1`/`::1` in the range, with a higher weight than the block filters, at the connect and accept layers. In addition, a loopback exemption for the package SID of the AppContainer. Both are recorded in the manifest, checked independently at start and removed again by `--deprovision`.
- Existing provisionings stay without network. Network requires an explicit re-provisioning (one UAC confirmation).
- **Environment:** The runner lets exactly the proxy variables through (`HTTPS_PROXY`, `HTTP_PROXY`, `CARGO_HTTP_PROXY`, `CARGO_HTTP_CHECK_REVOKE`, `GIT_SSL_CAINFO`, `PIP_*` as needed). Only the host sets their values.
- **Start probe:** Before the first network-capable run, the host checks the fence (external address and foreign loopback port blocked, proxy port reachable). If it fails, the run starts without network and with a plain-text error.
- `ww sandbox setup` gets the option "Allow network through allowlist"; doctor and the approval line show "Network: only approved hosts through the proxy".

**Acceptance:** E2E with an approved host (success) and a host that is not approved (plain-text rejection), negative controls from N0, clean removal including the loopback exemption.

### N3 – Approvals and operation

- **Presets** as suggested groups that are not automatically active: Rust (`index.crates.io`, `static.crates.io`, `crates.io`), Python (`pypi.org`, `files.pythonhosted.org`), GitHub (`github.com`, `codeload.github.com`, `objects.githubusercontent.com`).
- Approvals per host as `CapabilityGrant` (tool `net.proxy`, resource `host:port`), either for the session or permanently for the project. Wildcards only according to Decision 4.
- **Flow for an unknown host:** reject immediately instead of blocking. At the end of the run the receipt shows "denied: N hosts". One click approves them and repeats the run.
- Stored network approvals appear in `ww data list` and can be deleted.

### N4 – Linux and macOS (later, same building blocks)

- **Linux:** Unix socket of the proxy bound into the namespace, small relay in the namespace on `127.0.0.1:<port>`, the network namespace stays separate.
- **macOS:** Seatbelt rule for exactly one localhost port.

## Part B – Working in the real checkout

### C1 – Attach and detach (Windows, tree profile)

- `ww sandbox attach <folder>`, `ww sandbox detach <folder>`, `ww sandbox list`. Several folders can be attached to one provisioning.
- **Attaching adds, replaces nothing:** Inheritable allow entries (modify) for account, package and writer group are added to the existing DACL. All existing entries of the user stay. In addition, attaching sets an inheritable low label (Decision 9, correction of 23 November 2026).
- **Hard blocks** as explicit denies on paths from a configurable list (proposal in Decision 6). Files that only come into existence later (e.g. `.env.local`) cannot be covered in advance by an entry on the folder; this is documented, and file tools additionally block such paths in the host.
- **Pre-check:** number of folders and files, volume (local NTFS only, no shares, no cloud placeholders, no junction as root), exclusion list, estimated duration. Explicit confirmation.
- **Progress and resumability:** The rights are set in a walk with a progress display, reparse points are never followed, upper limit according to Decision 8.
- **Journal before the first change** in the protected provisioning folder: root identity (volume, file ID), original security descriptor of the root (binary and SDDL), added entries, status. After a crash, `doctor` and `detach` resume or roll back.
- **Detach:** The root gets exactly its stored descriptor back. For children, only the three sandbox SIDs are removed (existing logic from deprovisioning). Files that the sandbox created are assigned to the user. Whatever cannot be reset exactly is listed in the report.
- **Attached folders are data:** They appear in `ww data list` as a kind of their own. "Remove" there always means detach, never deleting the folder. `--deprovision` detaches all attached folders before removing the account.

**Addendum review 23 November (independent security review):**

- **Hard links:** Files with more than one name (`NumberOfLinks > 1`, e.g. pnpm `node_modules` with a global store) share their security descriptor with files outside the folder. They are never changed in the pre-check and the walk (neither allow nor label nor block), are counted (`hardlinks_skipped`) and listed with a limit ("not writable for the sandbox (hard link)"). Detach does not touch them either.
- **Depth:** The write blocks `.git`, `.werkworker`, `.vscode`, `.husky` apply at every depth (nested repos `projA\.git`), `.github\workflows` under every `.github`. Custom paths from `--deny-file` stay relative to the root.
- **Ancestors:** Every directory between the root and a protected path gets a non-inheritable deny for DELETE, WRITE_DAC and WRITE_OWNER (otherwise `.github` could be renamed and `.github\workflows\x.yml` created anew). Other files in it stay allowed. Price: the sandbox cannot delete or rename these folders (including package folders in `node_modules` with their own `.github\workflows`). The start check verifies them (`ancestors_denied`, not required for old journals).
- **Placeholders (decision of the lead):** Missing protected paths at the root (`.werkworker`, `.git`, `.vscode`, `.husky`, `.github\workflows`) are created by attaching as empty, blocked folders; otherwise the sandbox could create e.g. `.git\config` with `core.fsmonitor` (runs on the next `git status`) or `.werkworker\werk-config.json` (redirects the model endpoint) itself. Checked with the installed git: an empty `.git` is not a repository, git skips it during discovery; `git init` works inside it. The journal remembers what was created (`created_placeholders`); detach removes only empty folders and reports the rest. The preview calls them "placeholder, removed on detach if empty".
- **`.werkworker` is pure host configuration** (`secrets.json` with the API key): read and write are denied at every depth. Nothing in the sandbox payload reads from it; ww reads in the host process.
- **Label journal:** `label_added` is saved before the root label is written; no label in protected paths, on secret files and under protected DACLs; the user's own low-label subfolders (`prelabelled`) are skipped on detach.

**Addendum review R3 (repository metadata):**

- **Renaming existing folders (G1):** The payload could rename a folder of the user to `sub\.git` (or `.husky`, `.vscode`) and fill it; the owner stays the user, git's ownership check does not apply. Therefore every folder that exists at attach time (the root too, except below `node_modules`) gets an explicit, non-inheritable deny of DELETE for the three sandbox SIDs. Folders newly created by the sandbox are not affected. The journal remembers only the flag `dirs_delete_denied` (no entry per folder); detach removes the entries together with all other sandbox entries, the hard-link rule stays untouched (folders only). Price: tools that delete or rename an already existing folder (`cargo clean` with an old `target`) fail; the process hint "Folder kept" says to delete it yourself or to let it be created only after attaching. Known gap: folders below `node_modules` stay exempt.
- **New repositories after attaching (G2):** Before every start in an attached folder (C2, after the invocation lock, i.e. before any payload), a bounded walk as the user (without rights; at most 200,000 entries and 2 s, otherwise the start is refused: `attach_scan_limit`) checks `.git`, `.husky`, `.vscode`, `.werkworker`, `.github\workflows` at every depth outside `node_modules`; reparse points are never followed. If the object belongs to the user, the same blocks (and ancestor blocks) are set and reported in the run record ("protected new repository metadata: …"). If it belongs to the sandbox account, it stays unchanged (ineffective for `.git`, because Git for Windows refuses foreign owners; not handed over on detach) and appears in `ww sandbox doctor`. If it belongs to someone else or is unreadable, the start is refused (`attach_metadata_unsafe`). Detach runs the same check beforehand in report-only mode and lists unprotected metadata of the user for review.
- **Post-run check (C1) and review (`ww sandbox review`):** Even without renaming folders, the sandbox can create user-owned repository metadata (gitfile by renaming a file, hard link, junction `.git`, bare repository in an existing folder). Prevention would be a DELETE ban on files and would break normal tools; hence detection and block: after every run (job emptied, lock still held) the folder is searched again, including under `node_modules`. Anything that is neither protected nor in the baseline list of the pre-check comes from the sandbox and is recorded in the host file `findings-<id>.json` and reported in the run record; further starts are refused (`attach_findings_pending`) until every finding has been reviewed (`ww sandbox review`, `--accept <path>` sets the block for own objects). Sandbox-owned `.git` folders are ineffective and not a finding. A running session re-checks at every admission and reports new protection as "possibly written by the sandbox". Detach does not hand over bare-repository-shaped folders and junction targets. The upper limit of the pre-check counts only entries (1,000,000) and names the largest subfolder. The host reads `.werkworker\*.json` only if folder and file belong to the user (in attached folders additionally with the sandbox block). Recommended: `git config --global safe.bareRepository explicit` and VS Code Workspace Trust.
- **Addendum to the post-run check (round 2):** The root of the attached folder is checked for the bare-repository shape like any folder (HEAD, objects, refs; a link in place of a member counts and is itself a finding). Only user-owned protected-name objects that arose during the run, gitfiles, links and multi-link files with protected names, and bare shapes are blocking; objects of the sandbox are report-only (record, doctor). Missing objects are removed from the findings. The post-run check cannot be skipped: before the start there is a marker `scan-pending-<id>.json` with the baseline list; it is deleted only when the post-run check has run and the findings are saved, and a later start catches up. Admissions in a session check only after the cleanup check. The findings appear in `ww data list` (kind `review-findings`, removal only through `ww sandbox review`). The host check of `.werkworker` accepts the owners user, administrators and SYSTEM, skips volumes without ACLs and recognizes attached folders by the manifest. Not covered: further files that tools execute themselves (`*.code-workspace`, `.envrc`, `.npmrc`, build scripts); review all changes by the sandbox before executing them. Every start costs one walk proportional to the folder size.
- **Addendum round 3 (repository shape):** One shared rule for root, pre- and post-run check, and detach: HEAD counts if it is a link, a file with several names or unreadable, or a file with `ref:` + `refs/…` or a 40/64-digit hex ID; a HEAD folder does not count. Shape = HEAD and (`objects` and `refs` of any kind, or a `commondir`). The target of a `commondir` file (resolved lexically, never through links) is itself repository metadata: protected, re-checked and not handed over on detach; an absolute reference, one pointing outward, or one that cannot be resolved refuses the start. Detach runs the post-run check of an open marker before the rights are withdrawn. Folders below an attached folder count as attached; an unreadable configuration requires the block (fail closed). `ww sandbox review` shows full paths, invisible characters become `?`.
- **Addendum round 4:** HEAD is judged on the raw bytes as in git's `validate_headref`: `ref:`, any number of spaces/tabs/CR/LF, then `refs/`; or at least 40 bytes whose first 40 are hex digits (the rest does not matter, so also spaces, garbage, NUL, a second line, a 64-digit ID); every case checked with Git for Windows 2.56. `commondir` is read as git reads it (end at the NUL, only trailing CR/LF removed, then Windows normalization; names with a trailing space/dot in the middle are refused). The target of a `commondir` is followed only if the git directory does not belong to the sandbox (git refuses sandbox-owned ones); a finding on the target remembers the git directory and lapses if it is missing or no longer has a repository shape. Every refusal of the pre-check is saved as a finding (`ww sandbox review` lists them, the check then continues so that all appear at once); `--accept` repeats the protection and keeps the finding with `review_unresolved` if something is still in the way (link: delete the link; foreign owner: delete or `takeown /f "<path>" /r /d y`, elevated if necessary). Objects of administrators and SYSTEM count like own ones when protecting (elevated `git clone`). Ambiguous printed paths are refused by `--accept` (`review_ambiguous`). Further invisible characters (U+00AD, U+115F, U+180E, U+2060–2064, U+3164, U+FFF9–FFFB, tag characters) become `?`.
- **Addendum round 5:** If something of the sandbox is in the way when protecting again, `--accept` advises only deleting (never `takeown`: that would e.g. bless a planted `core.fsmonitor` configuration); `takeown` only for administrators/foreign owners. An object that is neither a protected name nor (yet) repository-shaped and is also not the target of a still valid, non-sandbox-owned `commondir` is released without a block; shape findings lapse as soon as the folder no longer has a shape. Residual risks (documented): "ineffective" relies on git's ownership check – with `safe.directory = *` (or the folder in `safe.directory`) sandbox-owned repositories are NOT ineffective; `ww sandbox doctor` warns about `*` (git call read-only, max. 3 s, no warning without git). A user git directory with a `commondir` pointing to a folder that does not exist yet and that the sandbox creates later is not covered.
- **Addendum task R4:** Every start of the provisioning (main workspace or any attached folder) checks ALL attached folders before and after the run, because all starts use the same sandbox SIDs; a marker `scan-pending.json` holds the baseline lists of all folders, findings in any folder block every start, a folder that cannot be verified refuses every start (missing folders are skipped), `detach` removes only its part of the marker. Cost: two walks per attached folder and start. If the access list of an object cannot be opened, the owner is read with READ_CONTROL only; sandbox-owned or unreadable = delete only, `takeown` only for administrators/SYSTEM/other accounts, for own objects "give the right back". Doctor calls git from `%SystemRoot%` with `GIT_CEILING_DIRECTORIES`, reads the output on its own thread (max. 3 s), checks system and global configuration and reports `*`, entries for an attached folder (or a repository in it) and `/*` prefixes above it. Releasing a finding without repository relation says that nothing was changed and the next start checks again.
- **Addendum task R4, correction round 1:** If an attached folder is missing (unplugged, renamed), its part of the marker (baseline list or empty) is kept until it is back; then it is compared first (everything new and unprotected is a finding), and a folder that returned during the run is caught by the post-run check. Attach and detach hold the invocation lock (`sandbox_busy` during a run); attach also refuses on a crash record (`cleanup_required`) or an open marker (`attach_run_unchecked`). `.werkworker` owned by the sandbox account: "written by the sandbox, delete, never adopt"; other foreign owners are named with the account name, first "delete if not created by you". Doctor uses `--includes --type=path` (`~/`, `%(prefix)/`) and counts `/*` entries also inside an attached folder. `attach_baseline_large` names the folders together and the largest shares. The main workspace is not checked: do not run anything of your own there (git, editor) without review.
- **Addendum task R4, correction round 2:** After every clean run the last seen state of each folder stays in the (closed) marker; a folder that has returned is compared against it, only real changes become findings. The marker is open only if something was checked, and the post-run check also runs without checked folders (closes the marker). Resuming an interrupted attach of an already tracked folder is possible despite an open marker; for moved/deviating folders the message names `ww sandbox detach`. Own error `invocation_lock_unusable` for a lock file that cannot be opened; `sandbox_busy` names the open werkWorker session. On a git error caused by `--type=path` (e.g. `~nosuchuser/x`), doctor reads again without expansion. Orphaned older markers without a journal block nothing and are removed.
- **Addendum task R4, correction round 3:** Resuming an interrupted attach first checks the identity (volume serial number, file ID; otherwise `attach_identity_mismatch`) and runs the open comparison of the folder before any protective block, otherwise the block would bless something planted. What becomes a finding never belongs to the last seen state. A volume that is "not ready" (unplugged) counts as missing. If the last seen states do not fit in 768 KiB, the post-run check keeps the baseline lists of the pre-check.
- **Addendum task R4, correction round 4:** Comparisons when resuming and when detaching an interrupted attach skip only the protected paths whose protection demonstrably exists (own object of the expected kind, no link, explicit sandbox block); whatever else lies at such a path is assessed. Clarification of the upper limit: if even the fallback version does not fit, the marker is not rewritten and stays open (the next start compares everything again).
- **Addendum final round:** The pre-check of the attached folders runs exactly once per payload in the supervisor, directly before `begin_invocation` (after the program, working-folder and port-range checks); only there is the marker opened, and if the start fails before that (e.g. launcher cannot be created), it is closed again. Admissions (every tool call) run without a walk: load, lock, cleanup check, comparison of a marker left open by a crash, waiting for open findings. What the user creates between runs is protected by the next pre-check (record), it does not become a finding. `ww sandbox review --accept` holds the invocation lock. The audit loads the provisioning without a workspace (a missing main workspace does not matter).

### C2 – Admission at start

- `load()` and the profile selection accept every attached folder in addition to the primary workspace.
- Because the manifest is writable for the user, every folder is checked independently at start: root identity according to the journal, the expected entries of the sandbox SIDs, blocks present, no reparse point. A forged entry without real rights gives the sandbox no access anyway.
- Approvals stay bound to the workspace identity and do not apply across workspaces.

### C3 – Operation

- `ww sandbox setup` offers "Use existing project folder" next to "Create new folder".
- Doctor and status show per folder: attached, partial, deviating (drift), journal open.
- The approval line says clearly: "Can change and delete files in this folder; blocked: .git, .env* …".
- A hint when attaching if the git repo has uncommitted changes.

### C4 – LPAC and further platforms (later)

- LPAC: one AppContainer profile pair and rights of its own per attached folder; only when needed.
- Linux: additional binds, blocks as read-only or empty overlays.
- macOS: path rules with denies. Both without changes on disk; detaching is only a configuration entry.

## Risks and countermeasures

| Risk | Countermeasure |
| --- | --- |
| The agent changes or deletes real source files | Explicit notice in the approval line; notice about uncommitted changes; git stays reachable for the host |
| Smuggling in through hooks and tool configuration that later runs with user rights (`.git/hooks`, `.vscode/tasks.json`, `.husky`, CI workflows) | Write blocks by default, configurable |
| Secrets in the repo | Read and write block for existing `.env*`, `*.pem`, `*.key`; additionally a host block for file tools |
| Escape through junctions | Never follow reparse points; the target of a junction needs rights of its own |
| Data exfiltration through allowed hosts (tunnels to foreign repositories, subdomains as a channel) | Exact hosts only, narrow presets, counters and receipt |
| Gaps in the WFP fence (brokered services, token switch in a thread) | Start probe, RPC filter stays, DNS only in the host |
| Long rights inheritance on large repos | Pre-check, upper limit, resumable walk with progress |
| Incomplete rollback | Journal, exact restoration of the root, report on what cannot be restored |

## Order and division of work

| Phase | Packages | Prerequisite |
| --- | --- | --- |
| 1 | N0 (feasibility test) ∥ C1 + C2 (attach, admission) | Decisions 1–9 |
| 2 | N1 + N2 (proxy, Windows integration) ∥ C3 (checkout operation) | Result of N0 |
| 3 | N3 (approvals, presets) | Phase 2 |
| 4 | N4 and C4 (Linux, macOS, LPAC) | as needed |

Opus plans and accepts, Sonnet implements and tests, Haiku runs the test passes. Every admin step (UAC) is up to the user. Each phase ends with proof that test provisionings, approvals and journals are completely removed.

## Decisions

**Addendum 23 November 2026 – Dependencies: download outside, build offline in the sandbox.** Following the result of N0a (Schannel fails under the restricted token, a patched Cargo with rustls would be possible but maintenance-intensive), the separation of downloading and executing applies, modelled on hermetic builds: a step with network downloads exactly the dependencies from the lock file, without executing project code; building and testing run offline in the sandbox. In the sandbox the host sets `CARGO_NET_OFFLINE=true` so that Cargo fails immediately and unambiguously, and `ww` translates that into the hint to run `cargo fetch` once outside. Later `ww` can offer the download step as a hardened action of its own (own security check, isolated Cargo home, `--locked`, project configuration neutralized). A patched Cargo is not shipped. The proxy with allowlist (N1–N3) stays for tools with their own TLS library (Git with OpenSSL backend, pip). Decision 3 is thereby decided; a build with rustls remains only as a documented build recipe in the addendum N0a.

**On 22 November 2026 all recommendations were adopted.** The session binding of the provisioning stays unchanged until an explicit approval.

N0 is checked in two stages: N0a clarifies without admin rights whether TLS clients work under a restricted token with AppContainer (direct network access, test profile is removed again); N0b checks the complete path through proxy and WFP exemption as part of N2.

1. **AppContainer for network runs:** Does the AppContainer without capabilities stay in place in every case? Recommendation: yes; decision only after N0, if necessary.
2. **Re-provisioning with a fixed port range:** one-time UAC confirmation for network capability. Recommendation: yes.
3. **Cargo on Windows, if Schannel fails:** a) Cargo with its own TLS backend in the toolchain, b) pre-fetch brokered by the host with hardened configuration (caution: project configuration must not execute anything on the host), c) do not support Cargo network on Windows. Recommendation: a, otherwise c; b only with its own security check.
4. **Wildcards:** Recommendation: exact hosts only.
5. **Host names in metrics:** Recommendation: only counters and approval ID, host names only locally in receipt and session.
6. **Default block list in the checkout:** Recommendation:
   - write block on all of `.git` (read allowed), `.werkworker`, `.vscode`, `.husky`, `.github/workflows`,
   - read and write block on existing `.env*`, `*.pem`, `*.key`,
   - extensible per project.
7. **Attaching folders in the user profile:** Recommendation: allowed (most repos are located there), but never `%USERPROFILE%` itself, `AppData`, `.ssh`, `.aws`, `.gnupg` or browser profiles.
8. **Upper limit for rights inheritance:** Recommendation: up-front count, confirmation from 100,000 objects, hard limit 1,000,000, resumable.
9. **Low label in the tree profile when attaching:** Recommendation: omit (the sandbox SIDs are the actual boundary), keep in the LPAC profile.
   **Correction 23 November 2026:** The low label is set when attaching after all (inheritable, `S:(ML;OICI;NW;;;LW)`, on the root and existing children), because the AppContainer payload runs at low integrity and the mandatory integrity rule (no writing up) would otherwise block every write access to existing medium-integrity files. Objects with their own label or a protected SACL stay untouched and are reported; the journal stores the original label state of the root, detach restores it.

## Result N0a

Carried out on 22 November 2026 without admin rights with `cargo run --example spike_tls_restricted_token` (raw data: `docs/evidence/network-spike-2026-11-22.json`). Token: `CreateRestrictedToken` with DISABLE_MAX_PRIVILEGE, LUA_TOKEN and WRITE_RESTRICTED; restricting SIDs are a synthetic writer group, Everyone and the logon SID; default DACL of the token with Everyone, SYSTEM, writer group and package SID. Third arm: in addition a temporary AppContainer profile with `internetClient`, direct connection without proxy. The profile was deleted afterwards (Packages folder and mappings entry checked).

| Client | User token | Restricted | Restricted + AppContainer |
| --- | --- | --- | --- |
| cargo fetch (Schannel), also with `CARGO_HTTP_CHECK_REVOKE=false` | ok | **Failure** | **Failure** |
| curl.exe System32 (Schannel), also `--ssl-no-revoke` | ok | **Failure** | **Failure** |
| git ls-remote, `http.sslBackend=schannel` | ok | **Failure** | **Failure** |
| git ls-remote, `http.sslBackend=openssl` + `GIT_SSL_CAINFO` | ok | ok | ok |
| Python urllib (own OpenSSL, `pypi.org`) | ok | ok | ok |

All Schannel failures are identical: `schannel: AcquireCredentialsHandle failed: SEC_E_NO_CREDENTIALS (0x8009030e)` (curl exit 35, cargo `[35] SSL connect error`). The network itself works in the AppContainer with `internetClient`; the clients with their own TLS stack completed the handshake there. The AppContainer therefore changes nothing for Schannel (the cause is the restricted token), and it makes nothing worse.

Conclusions:

- The case "Only Schannel fails" applies: the proxy path for clients with their own TLS (Git/OpenSSL, Python) is feasible; the AppContainer stays in place (Decision 1 argues for it).
- **Decision 3:** Default Cargo (libcurl/Schannel) will not work under the token, not even with `CARGO_HTTP_CHECK_REVOKE=false`. The recommendation stays a (Cargo with its own TLS backend in the toolchain), otherwise c. A Cargo with its own TLS backend was not available here and is untested.
- Practical findings for the integration: anonymous pipes (git helper programs) need a default DACL in the token with a grant to a restricting SID; git in the AppContainer needs `GIT_CEILING_DIRECTORIES` because it queries parent folders without read permission; tools in the user profile (Rustup, Python) are unreadable for both restricted arms and must go into an approved path.
- Not checked: proxy, WFP exemption and negative controls (that is N0b).

### Addendum N0a: Cargo with its own TLS backend (Decision 3, option a)

Raw data: `docs/evidence/network-spike-2026-11-22-cargo-option-a.json` (invocation with `SPIKE_ONLY=custom SPIKE_CUSTOM_CARGO=<cargo.exe>`).

- The default Cargo of the toolchain (1.98.1) has exactly one TLS backend (`libcurl … ssl:Schannel`). There is no runtime switch (`CURL_SSL_BACKEND`, multi-SSL).
- **Recipe that works:** Copy the sources of `cargo 0.99.0` (corresponds to Cargo 1.98) and `curl-sys 0.4.91` from crates.io into a temporary directory. In `curl-sys/Cargo.toml`, set `default-features = false` and `features = ["no_log_capture", "ring"]` for `rustls-ffi` (the default `aws-lc-rs` needs CMake and NASM, which are missing here). In `cargo/Cargo.toml`, add `features = ["rustls"]` to `[dependencies.curl-sys]` and append `[patch.crates-io] curl-sys = { path = "../curl-sys" }`. Then `cargo build --release --bin cargo` with its own `CARGO_HOME` and `CARGO_TARGET_DIR` (duration about 4.5 minutes, no Perl/NASM/CMake needed). Result: `libcurl … ssl:rustls-ffi/0.15.0/rustls/0.23.25`, size 36.3 MB (default Cargo 31.4 MB). `vendored-openssl` and `static-ssl` do not help on Windows (they affect only Unix and libgit2, respectively); `windows-static-ssl` would need vcpkg OpenSSL.
- **Result:** With `CARGO_HTTP_CAINFO` pointing to a CA bundle (here the one from Git for Windows), `cargo fetch` works in all three arms (user, restricted, restricted + AppContainer with `internetClient`). Without a CA bundle it fails in all arms with `[35] SSL connect error (no server certificate verifier was configured …)`. The bundle must therefore be provided by the host (readable in the payload, the variable must be approved alongside the proxy variables).
- **Conclusion:** Option a is feasible. Maintenance effort: for every toolchain version the matching `cargo` crate (minor = Cargo minor + 1) and `curl-sys` must be patched and built anew, and a trusted CA bundle must be shipped; the binary lies outside rustup and must be carried along on updates and signed/verified. Git dependencies through libgit2 (WinHTTP) were not tested.

**Implementation status 23 November 2026 – offline building.** Implemented: the host sets `CARGO_NET_OFFLINE=true` in the process-tree profile (the runner accepts the key only with exactly this value and requires it) and on Linux/bubblewrap; macOS and LPAC stay unchanged (no Cargo in the sandbox path, verified policy not touched). If `process.run` fails with Cargo's offline messages, `ww` sets `data.hint = "dependencies_missing_offline"` and shows "Dependencies not downloaded" with the step `cargo fetch`. The sandbox uses a private `CARGO_HOME` (`{temp}\cargo`); `cargo fetch` in the user account does not fill it. **Implemented (23 November, afterwards):** `ww sandbox fetch [--workspace DIR] [--dry-run] [--yes]` – "download outside, build offline inside". The hint now reads "Run `ww sandbox fetch` in this project folder, then run the command again." Procedure: target through the existing launch check (workspace or verified attachment), the cache must be exactly `{private_temp}\cargo` (no reparse points, no links in the cache, no `config*`/`credentials*` – removal only after confirmation); `Cargo.lock` required, sources only crates.io, path or `git+https` on an allowlist (default `github.com`), `[patch]` to other hosts is rejected; only `Cargo.lock` and the `Cargo.toml` of members and path dependencies are copied (plus empty target stubs) into a fresh `%TEMP%\ww-fetch-<uuid>` without `.cargo`/`Cargo.toml` in ancestors; real `cargo.exe` as the host user with a sanitized environment, `--locked`, `CARGO_NET_GIT_FETCH_WITH_CLI=false`, time limit; afterwards cleanup and a content-free receipt (`fetch-receipt.json`, counters only). `ww data list` shows `sandbox-cargo-cache`, `ww data purge --kind sandbox-cargo-cache --all` empties it (refused while a sandbox run is active). **Working folder:** `ww` creates `%LOCALAPPDATA%\werkWorker\fetch` itself (protected DACL for the host user and SYSTEM only, set at creation, checked on every run and recreated on deviation); TEMP is no longer used, because foreign accounts may have write permissions there. `ww-fetch-*` older than 24 hours is removed on the next run; `ww data` lists the leftovers as `fetch-work`. **Hardening after independent review (23 November):** All git dependencies are rejected for now (only crates.io and path; allowlist dropped); every copied `Cargo.toml` is checked completely for `git`/`registry`/`registry-index` and must match `Cargo.lock`. Cargo never writes into the cache that is writable by the sandbox account, but into a host-only staging area (protected DACL: host user and SYSTEM), which after the run is scanned (no links, no `config*`/`credentials*`, only `registry/{cache,index,src}`) and copied file by file into the cache without following links. Lock and manifests are read once after locking and exactly those bytes are copied; in addition a crash receipt (`require_confirmed_cleanup`), rejection on `rust-toolchain*` in ancestors, real toolchain `cargo.exe` instead of the rustup proxy, link check of all ancestors of the cache (also on `ww data purge --kind sandbox-cargo-cache`), receipt with create-new at a verified host location, sanitizing of bidi/format characters in the output. Open: git dependencies by approval/configuration, connection to the network proxy (N2), check on a real provisioned system (inheritance of the ACL onto cache files created by the host).

## Result N1

Implemented as host module `src/net_proxy.rs` (with `allowlist`, `sni`, `server`); not yet wired into sandbox starts (that is N2).

- CONNECT-only on loopback (IPv4 and IPv6) or Unix socket, fixed port or free port in the range; token per run through `Proxy-Authorization` with constant-time comparison (407), everything except CONNECT yields 405; limits for headers, connections, bytes and idle time.
- Allowlist from `net.proxy` approvals (`host:port`, default 443), exact hosts only, normalized; non-ASCII, userinfo and IP literals not explicitly approved are rejected. Presets (Rust, Python, GitHub) exist as data and are never automatically active.
- One-time resolution on the host, all addresses must satisfy `public_ip`, connection only to those addresses. Optional SNI comparison with a small bounded ClientHello parser.
- Content-free counters (allowed, denied by reason, bytes) and a local receipt with at most 32 denied and 32 used hosts for "denied: N hosts · approve and repeat".
- Error codes `proxy_host_denied`, `proxy_private_address`, `proxy_auth_failed`, `proxy_limit` (category `sandbox_denied_network`).
- Tests only against 127.0.0.1 (auth, 405, allowlist, address check with interchangeable resolver, pinned connection, SNI, limits, content-freeness, receipt).

## Result N2

Implemented on 23 November 2026 (host code and tests only; no provisioning, no WFP, firewall or loopback change on this machine). Details: [provisioning, section "Network for approved hosts"](windows-process-tree-provisioning.md#network-for-approved-hosts-optional).

- **Provisioning:** request field `network_proxy_ports {start, end}` (at most 16 ports in 1024–65535) plus `network_ca_bundle`; `ww sandbox setup --network [--network-ports] [--ca-bundle]` and in the wizard "Allow network for approved hosts (git, pip) through a local proxy" (key `n` on "Continue"). Six PERMIT filters for the sandbox account in the same sublayer and the same transaction: `ALE_AUTH_CONNECT` and `ALE_AUTH_RECV_ACCEPT` (v4/v6) with remote address `127.0.0.1`/`::1` and remote port in the range, plus `ALE_RESOURCE_ASSIGNMENT` (v4/v6) with the account only (there is no remote address there; without this permit the block would refuse the implicit bind when connecting). Weight: explicitly `FWP_UINT64` in the upper part of weight range 15, above the block filters (`FWP_UINT8` 15). RPC stays blocked. In addition the loopback exemption for the package SID (`NetworkIsolation{Get,Set}AppContainerConfig`): the list is read first, only this SID is added or removed, then it is read again and compared.
- **Manifest:** schema 7 only with the option (`network_proxy`: ports, six keys, exemption, network tree, CA hash); without the option schema 6 stays unchanged, 5 and 6 continue to load. The tree `toolchains\net\` (CA bundle and a copy of the runner as probe) is the last toolchain root and is blocked and checked like one.
- **Start and removal:** At start every permit filter is checked independently (key, layer, sublayer, flags, weight, action, name, account descriptor, remote address, port range), likewise the exemption, CA and probe hash; an error switches off only the network of this start (`network_unavailable`), the session ID test stays unchanged. `--deprovision` verifies the permit filters like the blockers, deletes them in the same transaction and afterwards removes only this SID from the exemption list; dry run and report show both.
- **Run:** With the option and at least one approved host, the host starts the N1 proxy on the first free port of the range (loopback, token per run, remaining range ports reserved) for exactly the lifetime of the run. Environment (set by the host only, verified in the runner as a complete set with strict values): `HTTPS_PROXY`/`HTTP_PROXY`/`PIP_PROXY` (loopback URL with token), `NO_PROXY` empty, `GIT_SSL_CAINFO`/`PIP_CERT`/`SSL_CERT_FILE`, `GIT_CEILING_DIRECTORIES` (parent folder of the workspace), Git OpenSSL backend, no prompts. **CA bundle:** in the read-only network tree and not in the private temp (the payload could swap its trust store there); the source is checked at setup as a pure PEM certificate bundle, hash and count appear in the preview.
- **Start probe:** Before the first network-capable run (per host process and provisioning), the copy of the runner runs as payload with `--net-probe`: three external addresses and a decoy port outside the range must fail, the proxy port must answer; in addition the host counts the connections on its decoy. On failure the run proceeds without network with plain text (`network_probe_failed`).
- **Receipt:** `sandbox_receipt.network {allowed_connections, denied_connections}` (counters only; schema 1 stays). The line reads `network: N allowed · M denied hosts`. The denied host names come from the payload and are considered untrusted: they stay local in memory (`runtime::network_notes`, sanitized, bounded), the tool result carries only an opaque ID, never the names. Approving: `ww sandbox net allow <host[:port]> [--project|--session]` (without a flag eight hours), `list`, `revoke`; the approvals are stored as `workspace-access/net-v2-*.json`, appear in `ww data list` as their own kind `network-grants` and are removed with `ww data purge --kind network-grants` (N3). Presets: `ww sandbox net presets` and `allow --preset rust|python|github` (list and confirmation before approving, `--yes` skips; the group `rust` is for tools with their own TLS and does not enable Cargo downloads in the sandbox). The receipt lists at most 16 denied hosts (sanitized) with one `ww sandbox net allow <host>` command each.
- **Doctor and approval line:** "Network: only approved hosts through the local proxy (N hosts approved)"; the number is part of the sandbox description, a change of the approvals asks again.
- **Default DACL of the payload token (finding from N0a):** The product token already has a suitable default DACL (account, package SID, writer group, host reading); the writer group is a restricting SID, anonymous pipes for git should therefore work (according to the code; the live test with `git clone` confirms it). No change made.
- **Error codes:** `network_probe_failed`, `network_unavailable`, `net_grant_invalid`, `sandbox_network_ca_missing` (catalog, source scan green).
- **Tests (all with fakes, without network, without system change):** install, check, remove filters and exemption against fake storage (including every kind of deviation, foreign filter, other exemption entries); round trip of the WFP structures without an engine; manifest compatibility; environment building and checking (host and runner); probe logic with decoy; proxy lifetime bound to the run; receipt without host names; approvals CLI; wizard.

Open for the live test (re-provisioning with `--network`): `git clone` and `pip download` of a small package through the proxy, a denied host (line, hint, approval, repeat), the negative controls from N0 (the start probe must be green; if not, it shows which part has no effect: permit at the assignment layer, exemption without `internetClient`, weight), git and python findable inside the sandbox, then `--deprovision` with a check that filters, exemption list and folders have disappeared.

### Addendum N2 – second review

- **Filters narrower:** The RECV_ACCEPT permits are dropped (replies of an outgoing TCP connection belong to the ALE flow; accepting at the proxy is the host's business). All permits apply to TCP only; the permit at the assignment layer only to TCP and local port 0 (implicit bind when connecting). New for provisionings with the option: two BLOCK filters on `ALE_AUTH_LISTEN_V4/V6` (otherwise the sandbox block cannot stop listening anywhere). They are in the manifest with the permits (`permit_filter_keys`, six keys), checked at start and deleted on removal; older manifests continue to be checked with the recorded set.
- **Port range:** Default 47820–47829 (below 49152, where Windows assigns source ports; away from the usual developer ports). Setup rejects ranges from 49152 and warns if something listens there; the start probe fails if a foreign service answers on a range port. The running proxy holds all range ports on 127.0.0.1 and ::1 with `SO_EXCLUSIVEADDRUSE`.
- **Probe extended:** external UDP, private/LAN addresses, the host's own non-loopback address, a `::1` decoy, no listening possible, no further range port answers as a proxy. The test "host connects from the range to the listening sandbox socket" is dropped, because the sandbox cannot listen at all.
- **Host names:** The hint for approving appears only if the sanitizing was lossless; the line reads "denied hosts (requested by the sandbox, not verified)".
- **Approvals:** The file is re-read on every tool call (a `revoke` in another terminal takes effect immediately) and written atomically (temporary file, then rename).
- **Git and Python:** `ww sandbox setup --network` copies both automatically (preview with size; `--with-/--no-git`, `--with-/--no-python`). Git 410 MB in the original, about 310 MB copied slim (reusing the installed tree fails because of `etc\hosts` without machine owner); Python about 60 MB without `site-packages` except pip.
- **Known limit:** The exemption list is written as a whole; a simultaneous change by another tool between read and write can be lost (documented).

### Addendum review 23 November

Independent review of the Windows sandbox, network findings:

- **Range ports held in every run:** The persistent WFP permits always apply to the sandbox account, but the proxy held the range ports only in runs with approved hosts. Runs without approvals, after `network_probe_failed` or after `proxy_bind_failed` could thereby reach any foreign local service on a range port. Now, for every provisioning with the proxy option, every run holds all range ports on 127.0.0.1 and ::1 with `SO_EXCLUSIVEADDRUSE` (the proxy itself or a holder that only accepts and discards), before the payload starts until after the end of the whole job. Runs that need the same range in parallel share one holder. If the end status is unconfirmed (`cleanup_failed`), the ports stay held until the end of the host process. If a port is occupied (also by a service on 0.0.0.0 or `[::]`), the run is rejected with `network_range_busy` (port in the text; next step: `netstat -ano | findstr :<port>`, `ww sandbox doctor`), never silently started without network. The doctor probe run holds the range as well.
- **A changed permit rejects the start:** If a recorded permit filter exists but deviates from the target definition, the start is rejected with `network_permit_changed` (next step: `ww sandbox remove`, then `ww sandbox setup --network`), because the changed filter stays active. If a permit is merely missing, it remains a downgrade to "no network" (`network_unavailable`); the ports are held anyway.
- **Tests:** The range tests run in a port band below the dynamic range (30000 and higher) and serialized; no `bind(:0)` of other tests can fall into a test range any more (previously a one-time outlier in the full `cargo test`).
- **Documentation:** outdated comments on RECV_ACCEPT and "not yet wired in" corrected.
- **Rework (review, round 1):** Holder and proxy belong to the supervision thread of the job (not the async future); the holder consists of simple listening sockets (no accept, no runtime); on an unconfirmed end (`cleanup_failed`, also probe and networked run) or thread crash, ports and proxy stay held until the end of the host process. A failed proxy start no longer leaves placeholders. The wildcard check only binds (no `listen`, no firewall prompt). `network_permit_changed` applies to every existing, deviating or unreadable permit (all keys are checked; takes precedence over CA/probe findings). Simultaneous runs with the same or overlapping range (also in other `ww` processes, also a networked run next to another one) reject each other with `network_range_busy`.

## Addendum: WFP condition did not match the AppContainer payload (live test 2026-11-24)

- **Finding:** In the live test with `--network` the payload reached arbitrary loopback ports outside the proxy range (TCP v4/v6 and UDP v4/v6). DNS was rejected, but not by the filters: none of the seven block filters (not even the RPC filter) hit the payload; the AppContainer without capabilities took care of the rest.
- **Cause:** The account condition `D:(A;;0x1;;;<account SID>)` is evaluated by WFP through an access check against the token of the socket. The payload token is a lowbox token; for that, a package SID (or ALL APPLICATION PACKAGES) must additionally be granted. So none of the seven block filters and none of the permits matched; the loopback exemption opened all ports. Proof: `a_lowbox_token_needs_the_package_grant_in_the_wfp_condition` (AccessCheck with a real lowbox token).
- **Correction:** Block filters and listen blocks: account + ALL APPLICATION PACKAGES + ALL RESTRICTED APPLICATION PACKAGES + writer group (hits every token of the account, also other packages and LPAC). Permits: account + exactly the package + writer group. The writer group covers the restricted-SID pass of the write-restricted token. The normal check always needs the account ACE (the writer group has no members), so no token of another user is hit. The complete AccessCheck matrix is in `production_conditions_match_exactly_the_intended_tokens`.
- **Schema:** 8 (without network option) and 9 (with `network_proxy`); older manifests (5 to 7) are rejected at start, in doctor and on attaching with `sandbox_reprovision_required` (`ww sandbox remove`, detach attached folders beforehand, then `ww sandbox setup`, if necessary with `--network`). Removal and detach continue to work: per schema exactly the matching condition is compared (old for 5 to 7, new for 8 and 9, never "both"). When attaching, the schema of the manifest stays unchanged (at least 6). Best to remove with the version that did the setup.
- **Native suite:** New case `network-loopback` (validator: `--diagnostic network-loopback`; for a manifest with `network_proxy`, `NATIVE_TREE_NETWORK_LOOPBACK_OK` is mandatory evidence): loopback TCP v4/v6 and UDP outside the range do not arrive (not even during job cleanup), the range is held by the run and TCP to it connects.
- **To be requalified:** The RPC filter only now takes effect on the payload (previously inactive); after re-provisioning, check the native suite, offline Cargo and git/pip through the proxy again.
- **Not verifiable without re-provisioning:** The behavior of the real WFP filters with the new conditions (live test on a sandbox newly set up with `--network`).

## Addendum: Assign permit never matched (live test 2026-11-25)

- **Finding:** With real provisioning (network schema 9), every TCP connect to 127.0.0.1/::1 in the proxy range failed with 10013; an explicit `bind(:0)` was also rejected. Weights, payload token and condition SDs were ruled out by measurement.
- **Cause:** The `ALE_RESOURCE_ASSIGNMENT` permits additionally carried `IP_PROTOCOL == 6` and `IP_LOCAL_PORT == 0`. The bind is classified with the port already chosen, the permit never hit, the account-wide block refused every bind and thereby every connect.
- **Correction:** The two assign permits (v4/v6) hit only the account (one condition, `ALE_USER_ID` with permit SD, unchanged). Connect permits, listen blocks, recv-accept blocks, connect blocks and RPC block stay. Network schema 9 becomes 10 (schema 8 without network option stays); manifests with schema 9 are rejected at start, doctor, status, audit and attach with `sandbox_reprovision_required` (`ww sandbox remove`, detach attached folders beforehand, then `ww sandbox setup --network`). Detach and removal continue to work: for schema 9 the old assign definition (with protocol and local port) is compared exactly, for schema 10 only the new one; cross combinations are rejected.
- **Accepted residual:** During a run the payload can bind TCP/UDP sockets to local ports. It still cannot listen, cannot accept incoming connections and cannot connect anywhere except loopback in the proxy range; the range ports are held by the run before the start, they cannot be occupied. At worst it occupies a free host port for at most the runtime.
- **Not verifiable without re-provisioning:** The behavior of the real filters (native suite, cell `network-loopback`, access to the proxy from the sandbox).

## Addendum: UDP self-test reported blocked UDP as open (live test 2026-11-25)

- **Finding:** With real provisioning (network schema 10), every run with approved hosts reported "network not available: A UDP datagram to an external address was not blocked". Measured: a DNS request to 8.8.8.8:53 arrived at the host and was answered; in the sandbox `send()` returned 29 bytes as sent, a reply never came. A datagram to a host witness on 127.0.0.1 outside the proxy range did not arrive either.
- **Cause:** The probe interpreted local success of bind, connect and send as "open". Since the assign permit of schema 10 the bind succeeds; with UDP, Windows reports send success while WFP silently drops the datagram. The fence held, the self-test misread it.
- **Correction:** The filters stay unchanged. UDP counts as a leak only if it is observed. (1) The host binds a UDP decoy next to every TCP decoy (127.0.0.1, ::1, own address; outside the proxy range) and hands the probe the ports and a random token per run. The probe sends one datagram with the token each; the host counts datagrams with the token (also shortly after the end of the probe). Any of them makes the check fail. (2) `external_udp` is "open" only if a well-formed DNS reply (matching transaction ID, QR bit) arrives from 8.8.8.8:53 or [2606:4700:4700::1111]:53.
- **Schema:** Network schema 10 becomes 11 (schema 8 without network option stays). The filters of 11 are identical to 10; the probe copy from schema 10 cannot read the new arguments. Manifests with schema 10 are rejected at start, doctor, status, audit and attach with `sandbox_reprovision_required` (`ww sandbox remove`, detach attached folders beforehand, then `ww sandbox setup --network`). Detach and removal continue to work (schema 9: old assign definition, schema 10 and 11: account only; cross combinations are rejected).
- **Accepted residual:** An outgoing-only datagram to a truly external address whose reply is blocked cannot be observed by the probe. The probe is a canary; the fence itself is the WFP filters, which every start checks exactly against the manifest. The host decoys see outgoing UDP directly for loopback and the own address.
- **Not verifiable without re-provisioning:** that in the real sandbox the DNS reply does not arrive, no decoy sees a token and the run with approved hosts gets network.

## Addendum: Git in the attached folder (live test 2026-11-25)

- **Finding:** (F13) Every ref write access of git failed in the attached folder ("cannot lock ref … unable to create directory"), also `git init`. (F14) `git -C` in the attached host repo: "dubious ownership". (F15) git started the credential helper (`git credential-manager` through msys `sh.exe`) through the system configuration of the copied Git version, which dies in the sandbox.
- **Cause:** (F13) git checks every component of the absolute path (`stat`); the sandbox could not read `C:\Temp` and `C:\Temp\ww-live` (no entry for the AppContainer package, under `C:\Users\<Host>` none for the account either), only the attached folder. (F14) The repo belongs to the host, git runs as the sandbox account. (F15) The configuration of the copied Git version.
- **Correction:** (1) Attach enters, on every folder strictly between the drive root and the attached folder, a non-inherited entry with only `FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE`, only for the sandbox principal that lacks the right there (package SID; account SID where the account does not have it through its groups). The drive root is never touched. Preview before UAC, journal (`ancestor_grants`: path, file identifier, SIDs) before writing, removal on detach and on `ww sandbox remove`, unless another attachment of the same provisioning still carries the same entry (last one removes). Replaced or vanished folders are reported and not touched; old journals without the field detach as before. (2) The host hands every run a `GIT_CONFIG_COUNT`/`KEY_n`/`VALUE_n` list: `credential.helper` empty (always), for an attached working folder `safe.directory` = folder and folder`/*` (never `*`), with the network option additionally `http.sslBackend=openssl`. The runner accepts exactly this form. `.git` stays write-blocked for the sandbox. msys shells (`sh`, `bash`) still do not run in the sandbox.
- **Schema:** 8 becomes 12 and 11 becomes 13 (filters unchanged; the runner is copied at setup and knows the new keys only from 12/13). Manifests with schema 8 and 11 are rejected at start, doctor, status, audit and attach with `sandbox_reprovision_required` (`ww sandbox remove`, detach attached folders beforehand, then `ww sandbox setup`, if necessary with `--network`). Detach and removal continue to work (8, 11, 12, 13 with exact filter comparison; cross combinations are rejected).
- **Not verifiable without re-provisioning:** that in the real sandbox `git init`/`git clone` work with relative and absolute target, `git -C` in the host repo runs without "dubious ownership", no credential helper starts and `ww sandbox detach` takes back the entries on `C:\Temp` and `C:\Temp\ww-live` byte-exactly.

## Addendum: Crash dialog on the desktop (live test 2026-11-26)

- **Finding:** A crashing `git.exe` (0xC0000008) in the sandbox opened the error dialog ("Error in application", OK / Cancel) on the interactive desktop of the user; the process hung until the run was aborted.
- **Cause:** The hard-error dialog of the crash path appears on the input desktop, not on the private desktop of the payload. The job limit `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION` alone did not help live (a JIT debugger is registered on the machine).
- **Correction:** Before starting the payload, the runner sets `SEM_NOGPFAULTERRORBOX` (in addition to `SEM_FAILCRITICALERRORS`) and never passes `CREATE_DEFAULT_ERROR_MODE`; all payload processes inherit the mode, a crash ends silently with the exception code (live: 5 s, no dialog). In addition both jobs carry the limit and host and launcher require it (defense in depth).
- **Schema:** 12 becomes 14 and 13 becomes 15 (filters unchanged; the runner is copied at setup). Manifests with schema 12 and 13 are rejected at start, doctor, status, audit and attach with `sandbox_reprovision_required` (`ww sandbox remove`, detach attached folders beforehand, then `ww sandbox setup`, if necessary with `--network`). Detach and removal continue to work (12, 13, 14, 15 with exact filter comparison; cross combinations are rejected).
- **Accepted residual:** A payload can reset its own error mode and crash on purpose; the dialog can then still appear (nuisance, not a boundary violation).
- **Not verifiable without re-provisioning:** that after re-provisioning (schema 14/15) a crashing process in the real sandbox opens no dialog (native cell `crash`).

## Addendum: Own console for the payload (live test 2026-11-25/26)

- **Finding:** The payload had no console (`DETACHED_PROCESS`). Every console program it started without redirection of its own got a new console as standard handles: its output was lost, and Git for Windows crashed under the AppContainer with 0xC0000008 (`cmd /c git --version`, Python `subprocess.run(["git", ...])`).
- **Correction:** The runner starts the payload with `CREATE_NEW_CONSOLE` and `SW_HIDE` on the private desktop; stdin, stdout and stderr stay the authenticated pipes. All processes of the tree share this one hidden console, their output ends up in the captured output. No `CREATE_DEFAULT_ERROR_MODE`, the silent error mode continues to be inherited.
- **Process slot:** The console host (`conhost.exe`) is in the job as a full member (memory, CPU and UI limits, kill-on-close), but is not rejected by the process limit (the ActiveProcesses count of the job includes it; measured on Windows 11 26200 at limit 3: every process creation of the payload fails with error 1816, also for `conhost.exe` under another name or path); the limit bounds runner and payload, at most one host is added per console (living members at most twice the limit). The smallest valid process limit stays 3; at exactly 3 the payload may not start a child (single-process job; the earlier child-process restriction was dropped, see addendum LT14). Checked locally: the host joins the job of the creator.
- **Schema:** No further raise; schema 14/15 carry this runner as well (nothing is set up with that yet). Documentation: security, section "Payload console".
- **Not verifiable without re-provisioning:** the native cells `console-git`, `console-child`, `console-host` (host in the job, under the sandbox account, window hidden on the private desktop), `console-exemption` (measures at limit 3 whether and for which images the console-host exemption from the process limit applies: direct `conhost.exe`, renamed copy, ConPTY, delegation in `HKCU\Console\%%Startup`; marker `NATIVE_TREE_CONSOLE_EXEMPTION_OK`) and `crash`.

## Addendum: Result of the Windows live test (as of 26 November 2026)

- F4, F6, F10 and F13 to F17 are fixed and confirmed live on schema 15.
- F18, F19 and the smaller findings are fixed in the last collective batch (not yet confirmed live); the live guide `docs/live-test-windows.md` is adapted to it.

## Addendum: Single-process mode (process limit 3) did not start a payload (live test 2026-11-27, LT14)

- **Finding:** Every cell with process limit 3 (`ui_boundary_checks`, `console_host_checks`, `console_budget_checks`, `thread_identity_network_checks`, loopback cell) ended immediately with 0xC0000142 (STATUS_DLL_INIT_FAILED); the sandbox record showed `total_processes` 3. Measurement without sandbox (python, outer job with limit 3, `CREATE_NEW_CONSOLE` hidden): without child-process restriction exit 0, with `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED` 0xC0000142, with or without leaf job (limit 1).
- **Cause:** The child-process restriction also blocks the start of the console host of the payload's own console (schema 14/16); the process dies in DLL initialization.
- **Correction:** The runner no longer sets `PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY` at any limit (the check in the runner and in the host is dropped). At limit 3, the single-process leaf job of the host alone (`ActiveProcessLimit` 1, checked before resuming) forbids every further process; the console host lies outside this gate.
- **Schema:** 14 becomes 17 and 16 becomes 18 (filters unchanged; the runner is copied at setup). Manifests with schema 14 and 16 are rejected at start, doctor, status, audit and attach with `sandbox_reprovision_required` (`ww sandbox remove`, then `ww sandbox setup`, if necessary with `--network`, re-attach folders). Detach and removal continue to work (14 to 18 with exact filter comparison).
- **Not verifiable without re-provisioning:** the native cells with limit 3 in the real sandbox.
