# Dedicated-account Windows process-tree provisioning

The Windows process-tree profile runs `process.run` and `process.start` commands
with real child processes: Cargo can start rustc, the linker and the test
binary, and those may start further programs. All of them stay inside one
sandbox boundary that is established before the first payload instruction and
holds until the last descendant has exited.

The profile is an explicit host choice. Without `windows_process_tree` in the
trusted native sandbox configuration, the existing single-process LPAC mode
remains the default. `ww sandbox setup` and `ww sandbox remove` guide the one-time
administrator steps and ask for UAC exactly once; the administrator helper itself
never requests UAC, installs a service or starts a sandbox workload.

## Boundary

Each payload process runs with:

| Layer | Effect |
| --- | --- |
| Dedicated local account `wwbox_…` | The principal is not the host user. Files of the host profile are not readable or writable. |
| Write-restricted token | `DISABLE_MAX_PRIVILEGE`, `LUA_TOKEN` and `WRITE_RESTRICTED`. Only the traversal privilege remains; logon SIDs are deny-only. Restricting SIDs are the private writer group and Everyone (see below). |
| Zero-capability AppContainer | Low integrity, no capabilities and therefore no network capability. Access checks ignore Everyone ACEs: an object must grant the package or ALL APPLICATION PACKAGES. |
| Private window station and desktop | No access to the interactive desktop, its windows, clipboard or input. |
| Host-owned Job Object | Kill-on-close, aggregate memory and CPU limits, an active-process ceiling and UI restrictions. No breakaway; the Job handle is never inherited. |
| Account-scoped WFP filters | Persistent block filters for connect, accept and resource assignment (IPv4/IPv6) plus RPC calls by the account, which covers brokered DNS. |

Children inherit the token, the AppContainer, the desktop and the Job. A write
therefore needs a grant to the package (or ALL APPLICATION PACKAGES), the
account check and a grant to the private writer group or Everyone. In practice
the payload can write to the provisioned workspace and its private temp
directory, plus system objects that grant both ALL APPLICATION PACKAGES and
Everyone, such as the CNG device that every crypto-using program opens.

### Why Everyone is a restricting SID

`bcrypt.dll` opens `\Device\KsecDD` with `FILE_WRITE_DATA` while it initializes,
before the program's first instruction runs. That device grants write access to
Everyone, ALL APPLICATION PACKAGES and ALL RESTRICTED APPLICATION PACKAGES, but
never to a private group. With the writer group as the only restricting SID,
every program that imports `bcrypt.dll` (Cargo, `ww.exe` and most Rust
binaries) ended with `0xC0000142` (`STATUS_DLL_INIT_FAILED`). The unit test
`native_bcrypt_import_requires_everyone_restricting_sid` reproduces this without
provisioning. OpenAI Codex uses the same restricted SID list (Everyone, logon,
synthetic writer). Here logon SIDs stay deny-only, because the private desktop
grants the writer group instead.

## Guided setup

On Windows one command sets everything up, as the normal user, with exactly one
administrator (UAC) approval:

```powershell
ww sandbox setup
```

It detects the Rust toolchain (`rustc --print sysroot`, the real toolchain folder),
the newest Visual Studio C++ tools through vswhere and the newest Windows SDK, and
selects the narrow subsets (`<sysroot>`, `<msvc>\bin\Hostx64\x64`, `<msvc>\lib\x64`,
`<sdk>\um\x64`, `<sdk>\ucrt\x64`). Before anything changes it shows the plan:

```text
werkWorker process sandbox setup

Detected toolchain (read-only copies are made; the originals stay untouched)
  Rust          C:\Users\me\.rustup\toolchains\stable-x86_64-pc-windows-msvc
  MSVC 14.51.36231 C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.51.36231\bin\Hostx64\x64
                C:\Program Files\Microsoft Visual Studio\18\Community\VC\Tools\MSVC\14.51.36231\lib\x64
  Windows SDK   10.0.26100.0 (um\x64, ucrt\x64)
  Copy size     2 GiB in 4690 files

Will be created (one administrator prompt, UAC)
  Local account    wwbox_<random>, no interactive sign-in, random password kept encrypted
  Local group      wwrite_<same random>, empty
  User profile     C:\Users\wwbox_<random> (private temp and cargo home)
  Network filters  7 persistent Windows Filtering Platform blocks, for that account only
  Runtime folder   C:\Users\me\AppData\Local\werkWorker\sandbox\runtime-1
  Workspace        C:\Users\me\werkworker-workspace (new; the only place programs can write besides their temp)
  Settings file    C:\Users\me\AppData\Roaming\werkworker\native-sandbox.json

Not changed: your own folders, the firewall profile, services, other users.
Limits: 64 processes, 8 GiB memory, 10 min CPU time, 5 min per command.
Remove everything again with: ww sandbox remove
```

After you type `yes` (or pass `--yes`) the elevated step shows live progress ("Creating
the sandbox account...", "Copying toolchain 1/5 ...", "Installing network filters...")
with an elapsed-time indicator; Ctrl-C only stops waiting, the step continues and
`ww sandbox status` shows the result. It writes the request to a protected temporary
file, launches `ww-windows-provision.exe --request <file>` (found next to `ww.exe`)
once through `ShellExecuteExW` with the `runas` verb, waits for it, reads its exit code
and the text it reports through a private pipe, and deletes the request file. The
runtime folder and the workspace must be new; `--workspace DIR` chooses another
workspace. `--dry-run` prints the preview and the request and changes nothing.

On success it saves the trusted host configuration (below) and runs the doctor for the
new profile as a self-check. `ww sandbox status` then reports the state at any time
without elevation (provisioned, account, folders and sizes, last workspace change,
unfinished-run receipt). If the administrator step fails, the message names the
leftovers and the exact command to remove them.

The request sets `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER` to the provisioned
`link.exe`, so Cargo links without a `.cargo/config.toml`; the runner accepts this one
additional key and the host validates its value (see "Advanced").

### Full-screen wizard

At a terminal, `ww sandbox setup`, `ww sandbox remove` and `ww sandbox status` open a
full-screen wizard in the same style as the other werkWorker screens (title bar, list with
a selected row, details panel, progress gauge, live output, two hint lines). `--plain`
(global flag), `--dry-run`, `--yes`, `--json` or a non-terminal keep the text flow described
here. `NO_COLOR` or `--plain` removes all colour; the selected row stays visible in reverse
video. Below 60 x 16 a short "Enlarge the terminal" message replaces the layout.

Setup steps: 1 Detect (Rust, MSVC and SDK rows with version and size; the runtime and
workspace folders are editable and validated while typing), 2 Review (scrollable list of
everything that will be created; Enter opens the confirm pop-up `[y] Execute / [n/Esc] Back`),
3 Administrator (one row per step with spinner, bar and elapsed time, fed live from the report
pipe), 4 Self-check (doctor summary, green ready or amber attention), 5 Done (next steps,
`ww --workspace "<ws>"`). Removal has Review (workspace deletion is a checkbox that starts
unticked and shows the size; Space toggles it), Administrator and Report.

Keys: Up/Down/PgUp/PgDn/Home/End select, Tab or Up/Down move between the folder fields,
Space toggles, Enter confirms, q or Esc goes back (quits on the first screen), Ctrl-C quits.
During the administrator step Esc or Ctrl-C only stops waiting; the step keeps running and
`ww sandbox status` shows the result. In the main TUI, F5 then the Sandbox tab offers `S`
(Set up...) and `R` (Remove...): the main screen is suspended, the wizard runs and the main
screen returns.

### Saved host configuration

`%APPDATA%\werkworker\native-sandbox.json` holds what the host selected:

```json
{
  "windows_process_tree": { "provisioning": "C:\\...\\runtime-1\\provisioning.json" },
  "process_limits": { "timeout_ms": 300000, "memory_bytes": 8589934592, "cpu_seconds": 600, "processes": 64 }
}
```

`ww` uses it whenever `--native-sandbox-config` / `--process-limits` are not given and
the current `--workspace` is the provisioned workspace (same canonical directory). In any
other workspace the default single-process profile is used, never a weaker one; doctor,
the Sandbox tab and the approval line then name the active profile and the provisioned
workspace. The flags still override it. It is trusted host input and never read from a workspace. The
file is created with a protected DACL (SYSTEM, Administrators, the current user). On
every load the file is rejected if it is a reparse point, is owned by anyone else, or if
the file or its folder grants write, delete or ACL-change access to any other
principal. A rejected file is an error, not a silent fallback.

### Removal

```powershell
ww sandbox remove [--remove-workspace | --keep-workspace] [--yes] [--dry-run]
```

reads the saved configuration, lists what will be removed (account and group, profile,
filters, runtime folder; the workspace only on request), asks for confirmation, then asks
separately "Also delete the workspace ...? [y/N]" (default No; `--remove-workspace` answers
yes, `--yes` alone keeps it), launches `ww-windows-provision.exe --deprovision <root>
[--remove-workspace]` once with `runas`, prints the report in plain words and deletes
the configuration entry (the file itself when empty). The elevated tool re-verifies
every object itself (see "Removing a provisioning").

### User binding: logoff, reboot and user switching

A provisioned sandbox is bound to the Windows user who set it up, not to one sign-in
session. Every launch requires the manifest `host_sid` to equal the launching user's SID,
and the provisioning directory, manifest, credential blob and lock must be owned by that
user, Administrators or SYSTEM and grant nobody else access. Any interactive sign-in
session of that user (console, remote desktop, fast user switching, after sign-out or
reboot) may use the sandbox; session numbers do not matter. No other Windows user can
use it. A launch still needs an interactive (non-zero) session, because the payload's
private window station and desktop are created in the caller's session. The `session_id`
in the manifest is informational only. When another user tries, the doctor and
`ww sandbox status` say that the sandbox belongs to a different Windows user and what to
do: sign in as the user who ran setup, or `ww sandbox remove` followed by
`ww sandbox setup` as the current user.

## Advanced: manual setup request

`ww sandbox setup` builds this request for you. Use the manual route to choose other
toolchain subsets or locations. Install the Windows ZIP, which includes `ww-windows-provision.exe` and
`ww-windows-runner.exe` alongside both host commands, or build these helpers with
the native MSVC Rust toolchain. Run setup from an elevated PowerShell in the
same interactive session as the normal host user:

```powershell
ww-windows-provision.exe --request C:\Reviewed\process-tree-setup.json
```

Without an elevated administrator token it returns `admin_required` before
reading the request or changing host state. The host account remains the
ordinary user; record its SID in `host_sid`, even when a different administrator
performs setup.

Example request (replace paths, versions and the host SID with local values):

```json
{
  "provisioning_root": "C:\\werkWorker\\coding-runtime",
  "workspace": "C:\\werkWorker\\coding-workspace",
  "runner_source": "C:\\Reviewed\\ww-windows-runner.exe",
  "host_sid": "S-1-5-21-REPLACE-WITH-HOST-USER-SID",
  "toolchain_sources": [
    "C:\\Users\\me\\.rustup\\toolchains\\stable-x86_64-pc-windows-msvc",
    "C:\\Program Files\\Microsoft Visual Studio\\18\\Community\\VC\\Tools\\MSVC\\14.51.36231\\bin\\Hostx64\\x64",
    "C:\\Program Files\\Microsoft Visual Studio\\18\\Community\\VC\\Tools\\MSVC\\14.51.36231\\lib\\x64",
    "C:\\Program Files (x86)\\Windows Kits\\10\\Lib\\10.0.26100.0\\um\\x64",
    "C:\\Program Files (x86)\\Windows Kits\\10\\Lib\\10.0.26100.0\\ucrt\\x64"
  ],
  "toolchain_environment": {
    "PATH": "{toolchain0}\\bin;{toolchain1}",
    "RUSTC": "{toolchain0}\\bin\\rustc.exe",
    "CARGO_HOME": "{temp}\\cargo",
    "LIB": "{toolchain2};{toolchain3};{toolchain4}"
  }
}
```

Setup copies each named tree into a new numbered root below
`provisioning_root\toolchains` and grants the account and package read/execute.
Source directories and their ACLs are never changed, and a developer's entire
profile is never exposed. Scope each source to the components the workload
needs; the five roots above (about 2 GB) are enough for pure Rust crates.
Reparse points are rejected. Both output roots must be new, with existing local
parents.

Environment entries are limited to PATH, LIB, INCLUDE, LIBPATH, CARGO_HOME,
RUSTUP_HOME, RUSTC and `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER`. Compiler and
search paths must resolve inside the read-only toolchain roots. An explicit
CARGO_HOME must be `{temp}\cargo`. Cargo does not find MSVC on its own inside the
sandbox, so the linker key points it at the provisioned linker without any project
file: its value must be one absolute path to a file named `link.exe` inside a
toolchain root, for example `"CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER":
"{toolchain1}\\link.exe"` (add it to the request above). No `.cargo/config.toml` is
needed.

`installed_toolchain_indices` can reuse a machine-installed tree in place
instead of copying it. Before setup, run
`ww-windows-provision.exe --inspect-installed-toolchain DIRECTORY` as the normal
host user. It requires machine-trusted owners, immutable effective ACLs and
existing read/execute access for Users and both application-package groups.
Every launch re-walks and re-hashes such a tree and holds its handles for the
lease, so large trees such as a complete Windows Kits directory make each
`process.run` slow. Prefer narrow copies.

## Created state

Setup creates a generated `wwbox_…` local account, initially disabled, with a
cryptographically generated password, and adds it to the built-in Users group
(`S-1-5-32-545`). The password is stored as a DPAPI LocalMachine ciphertext in
`credential.dpapi`; its ACL allows only SYSTEM, Administrators and the host SID.
The plaintext is never written to a log, command line or JSON manifest.
Protected `provisioning.json` and `invocation.lock` have the same trusted
principals. Existing user directories, host firewall profiles and services are
not modified.

| Object | Name or location |
| --- | --- |
| Local account | `wwbox_<12 hex>` |
| Empty writer group | `wwrite_<same 12 hex>` |
| User profile with AppContainer registration | `C:\Users\wwbox_…`; the private temp is the package's `AC\Temp` |
| WFP sublayer and seven filters | Keys recorded in `provisioning.json` |
| Optional: four proxy permit filters, two listen blocks, loopback exemption, network tree | Only with `--network` (see "Network for approved hosts"); keys and tree recorded in `provisioning.json` (schema 18) |
| Provisioning root | Runner copy, toolchain copies, credential, manifest, lock |
| Workspace | Modify access for account, package and writer; inheritable Low label |
| Attached project folders | Optional; Modify entries added to the existing DACL, hard denies, journal (see "Attaching an existing project folder") |

A transaction adds the persistent WFP sublayer and seven account-scoped block
filters: ALE_AUTH_CONNECT, ALE_AUTH_RECV_ACCEPT and ALE_RESOURCE_ASSIGNMENT for
IPv4 and IPv6, and RPC calls by the dedicated account at RPC_UM. Other users'
networking is unchanged. Setup records the effective sublayer weight and every
filter identity. On failure the helper disables the account and rolls back the
new profile and writer group; the retained root keeps `provisioning.pending`
so `--deprovision` can remove the rest.

### What the filters match

Every filter (the seven blocks and, with the network option, the permits and the two listen
blocks) carries an account condition: a security descriptor that WFP evaluates with an access
check against the token of the socket's process. The connect permits carry further conditions
(protocol, address, port) next to it; the resource-assignment permits (schema 10 and later) carry none. The descriptor grants `0x1` to the account and to more SIDs, because
the payload token is a lowbox (AppContainer) token and write-restricted:

| Filters | Descriptor |
| --- | --- |
| the seven blocks and the two listen blocks | `D:(A;;0x1;;;<account>)(A;;0x1;;;AC)(A;;0x1;;;S-1-15-2-2)(A;;0x1;;;<writer group>)` |
| the four proxy permits | `D:(A;;0x1;;;<account>)(A;;0x1;;;<package>)(A;;0x1;;;<writer group>)` |

A lowbox token passes an access check only when a package SID (or ALL APPLICATION PACKAGES) is
granted too; with the account SID alone the condition never matches the payload, so all filters
are inert for it and only the zero-capability AppContainer stands between the payload and the
network. That alone blocked the network without the option, but the option's loopback exemption
then opened every loopback port, TCP and UDP (live test 2026-11-24: the payload reached host
listeners outside the proxy range over TCP v4/v6 and UDP v4/v6; DNS was refused by something
other than these filters, since none of them matched). The blocks therefore grant ALL
APPLICATION PACKAGES and ALL RESTRICTED APPLICATION PACKAGES, so every token of the account
matches them whatever its package (also an LPAC token). The permits stay bound to exactly the
manifest's package: another package of the account matches the blocks but no permit. The writer
group ACE covers the restricted-SID pass of the write-restricted token, in case WFP's generic
mapping counts `0x1` as a write right (it does in `FWPM_GENERIC_WRITE`).

Scope: the normal access-check pass always needs the account ACE. The writer group has no members;
it only appears as a restricting SID in sandbox tokens, so a token of another user matches
neither descriptor. The unit test `production_conditions_match_exactly_the_intended_tokens`
records the full AccessCheck matrix (plain, lowbox, other package, production payload shape,
other-package payload; zero and WFP generic mapping; old, deny and permit descriptor; plus
descriptors naming another user): the old account-only descriptor matches only the plain token,
the deny descriptor every token of the account, the permit descriptor the plain, lowbox and
payload tokens of the manifest's package only, and nothing matches a descriptor of another user.
`a_lowbox_token_needs_the_package_grant_in_the_wfp_condition` is the original proof.

The manifest schema carries the condition: schemas 8 and later (17 without, 18 with the network
option; 8 to 16 are the older spellings and are refused, see below) use the descriptors above; schemas 5 to
7 carry the old account-only descriptor. A provisioning of an
older schema installed filters that did not match the payload: a launch and `ww sandbox doctor`
refuse it with `sandbox_reprovision_required`, `ww sandbox attach` refuses it too, and the next
step is `ww sandbox remove` (it detaches attached folders itself), then `ww sandbox setup` (with
`--network` if used) and attach the folders again. Such a provisioning must be re-created; it is never upgraded in place.
Removal (`ww sandbox remove`, `--deprovision`) and detaching keep working for old manifests: each
schema is compared with exactly its own condition bytes, never "either".

The RPC block (`RPC_UM`) now applies to the payload for the first time (it was inert before, like
the others): every RPC call the payload makes to an RPC-filtered service is refused. Qualify a
re-provisioned sandbox again with the native suite, an offline cargo build and, with the network
option, a git/pip run through the proxy.

## Removing a provisioning

`ww sandbox remove` (see above) is the normal way. Manually, stop every werkWorker host
that uses the provision, then run from an elevated PowerShell:

```powershell
ww-windows-provision.exe --deprovision C:\werkWorker\coding-runtime
ww-windows-provision.exe --deprovision C:\werkWorker\coding-runtime --remove-workspace
ww-windows-provision.exe --deprovision C:\werkWorker\coding-runtime --dry-run
ww-windows-provision.exe --list
```

`--dry-run` runs the complete verification phase (it needs administrator rights because
it queries the WFP policy) and prints what would be removed, changing nothing. `--list`
enumerates local accounts named `wwbox_<12 hex>` with the werkWorker comment, their
SID, whether the writer group and profile exist, and says that the provisioning root is
unknown, because only the manifest records it.

Remove a provisioning with the version of werkWorker that set it up (or a newer one): an older
`ww-windows-provision` rewrites the manifest's schema number when attaching or detaching and
would make newer filters look foreign, so removal stops with "not ours; nothing removed".

The command reads `provisioning.json` (or `provisioning.pending`, which setup
writes as soon as the account and writer group exist, so even a setup that failed
or died early can be removed). The manifest and root are writable by the host
user, so nothing in them is taken on trust. Before anything is changed it checks:

- the account and writer group still resolve to the manifest SIDs (only
  "not mapped" counts as absent; other lookup errors abort);
- every WFP filter and the sublayer is fetched and matched by display name
  (`werkWorker {account} network deny`), sublayer key and, for filters, the single
  account condition, compared as exact bytes of the manifest's schema (schemas 5 to 7:
  the account SID only; schemas 8 and later: the deny descriptor for the seven blocks and the two
  listen blocks, the permit descriptor for the four proxy permits, see "What the filters
  match"; a filter carrying the other kind's descriptor is a mismatch). The resource-assignment
  permits are compared in the shape of the schema too: with protocol and local-port conditions for
  every networked schema below 10 (7, and 9), with the account condition alone for 10 and later
  (a permit of the other shape is a mismatch); a mismatch aborts before any deletion;
- the root and (with `--remove-workspace`) the workspace have no reparse point in
  the path or at the target, are owned by Administrators or SYSTEM, are not a
  system location or a user profile folder, and the workspace ACL names the
  account while the root contains the manifest just read.

Then the account is disabled, and only afterwards are its processes looked for:
if any run, the command stops with `cleanup_required` (the account stays
disabled; rerun after stopping them). Removal follows in this order: WFP filters
and sublayer, the user profile (only for the verified SID; with the account
already gone, only if its registered profile folder is named after the account;
otherwise it is reported under `warnings` and left), the account, the writer
group, the workspace (only on request) and the provisioning root. The root's
other entries are deleted first and the manifest last, and already absent
objects count as removed, so an interrupted run can simply be repeated. The
workspace holds user data and is deleted only with `--remove-workspace`. A kept workspace
gets normal user permissions back: owner, label and every entry of any kind naming the three
sandbox SIDs are removed from it and from every object below it; links are opened as
themselves (`FILE_FLAG_OPEN_REPARSE_POINT`), never followed, lose their own sandbox entries and
are handed back to the user. An object with an entry that cannot be read, or a link that
cannot be opened as itself, is named in `warnings`, and `workspace_permissions_restored` is then
false. A JSON report of every step is printed.

## Attaching an existing project folder

Setup creates a fresh, empty workspace. Most people work in a checkout they already have, so
`ww sandbox attach <folder>` (Windows, process-tree profile) lets the same provisioning use an
existing folder. Several folders can be attached to one provisioning. Each attach and each
detach is one administrator (UAC) step of `ww-windows-provision.exe`:

```powershell
ww-windows-provision.exe --attach  ROOT FOLDER [--deny-file LIST] [--accept-large]
ww-windows-provision.exe --detach  ROOT FOLDER
ww-windows-provision.exe --deprovision ROOT [--keep-unrestorable-attachments]
```

### What it changes

- **Adds, never replaces.** Explicit, inheritable Modify entries (`0x1301bf`, object and
  container inherit) for the sandbox account, its package and the writer group are *merged*
  into the existing DACL of the root. Every entry the folder already has stays; the DACL is
  never protected, and inheritance from the parent is untouched. A progress walk then gives
  every descendant the inherited entries, opening each object without following a reparse
  point (junctions and links are counted and skipped). An object that blocks inheritance stays
  closed to the sandbox and is reported.
- **Trees that are not auto-inherited.** Descriptors created below a legacy parent (the user's
  Temp tree on the GitHub windows-2022 runner) inherit their entries but lack the
  `SE_DACL_AUTO_INHERITED` control bit. NTFS turns every such direct child of a folder into a
  *protected* DACL with explicit copies as soon as that folder's inheritable entries change,
  whatever flags the write carries; the walk would then skip it and its subtree, and detach
  would leave the copies behind. Before its first write, attach (and detach, for objects
  created meanwhile) sets that bit on every object below the folder that has inherited entries,
  as a control-only write that changes no entry (links are marked as themselves, hard-linked
  files are left alone). The bit stays set afterwards; the root keeps its own control bits and
  is restored byte for byte.
- **Hard-linked files are never modified.** A file with more than one name
  (`FILE_STANDARD_INFO.NumberOfLinks > 1`, for example a pnpm `node_modules` entry linked into
  the user's global store) shares its security descriptor with the other names, so changing
  it would change files outside the folder. Preflight and the walk read the link count of every
  file: such files get no allow entry, no label and no deny entry, are counted
  (`hardlinks_skipped`), and are listed (bounded) as "not writable by the sandbox (hard link)".
  Attach never adds anything to them. Detach only takes access away: it strips the three
  sandbox SIDs' ALLOW entries from them (never deny entries: the descriptor may be shared with another attached folder; the payload can give a file a second name, so an entry may
  appear later), leaves their label and owner alone and lists only the files where something was removed
  in `problems` ("has several names; sandbox entries removed, label left", bounded, plus
  `hardlinks_stripped`).
- **Low integrity label.** An inheritable Low mandatory label (`S:(ML;OICI;NW;;;LW)`) is
  added to the root and to every existing descendant in the same walk. The payload runs at
  Low integrity, so without it the mandatory no-write-up rule would block every write to
  existing Medium files. Objects with an explicit label of their own, or a protected SACL,
  are left alone and listed in the report (the children of such a directory keep inheriting
  its label); a root that already carries another label is refused. The journal stores the
  root's original label state (`original_label`) and whether attach added it
  (`label_added`); detach restores the root's label entries as saved and removes only the
  inherited Low labels it applied below it. Launch verification requires the label on the
  root. (The primary workspace keeps its own Low label and strict checks.) The intent
  (`label_added = true`) is journalled BEFORE the root label is written, so a crash in between
  cannot leave Low labels that detach would not remove. No label is written inside protected
  paths, on secret files or on objects behind a protected DACL (the sandbox cannot write them
  anyway). A sub-folder that already carries the user's own inheritable Low label is recorded
  in `prelabelled` (bounded); attach adds nothing below it and detach leaves every label
  below it alone.
- **Hard denies.** Explicit deny entries for the three SIDs, written after the allows:
  write access (`FILE_WRITE_DATA`, `FILE_APPEND_DATA`, `FILE_WRITE_EA`, `FILE_WRITE_ATTRIBUTES`,
  `DELETE`, `WRITE_DAC`, `WRITE_OWNER`, plus add-file, add-subdirectory and delete-child on
  directories, inheritable) on every entry of the
  [protected-path table](security.md#the-protected-path-table) that exists: `.git`, `.vscode`,
  `.husky`, `.github\workflows`, `.idea`, `.devcontainer`, `.pre-commit-config.yaml`,
  `.cargo\config.toml`, `.cargo\config`, `rust-toolchain.toml`, `rust-toolchain`, `.npmrc`,
  `.yarnrc.yml`, `.yarnrc` and `.pnpmfile.cjs` (reading stays possible), and read plus write
  on `.werkworker` and on existing secret files at any depth (`.env*` without the three
  templates `.env.example`, `.env.sample` and `.env.template`, `*.pem` and `*.key`). The list
  is derived from the table, not typed here (`DenyList::default`,
  `src/runtime/windows_attach.rs:306-322`); a change of the table changes it. File entries
  (`.npmrc`, `.cargo\config.toml` and the others) are protected when they exist. A file made
  *later* cannot be covered by an entry on the folder. The host file tools refuse such paths. A new
  table-named object that the sandbox made (a new `.npmrc`, say) is found by the check after the
  run and blocks the next start. A new secret file (for example a `.env.local` that you made) is
  not a finding: the next start protects it with the same deny as at attach, also below
  dependency trees and inside protected folders (not inside a protected folder that the sandbox
  owns), and the receipt names it (see "The receipt"). A secret file that the sandbox made stays
  open to it (see "Risks that remain"). `--deny-file` extends the
  defaults with lines `write <relative path>` or `secret <file name with at most one *>`. A
  project's own `secret .env*` line is a raw pattern: it hides the three templates too. Only
  the built-in `.env*` pattern leaves them out (`windows_attach.rs:364-366`). The journal records
  the project's patterns (`secret_patterns`, `raw_env_secret`), so that the scan at a later start
  protects a new secret file by the same names.
  - **Every depth.** The built-in names match at every depth (nested repositories such as
    `projA\.git`, `projA\.github\workflows`, `tools\x\.vscode`); a nested match inside an
    already protected folder is not listed again. Paths added with `--deny-file` stay relative
    to the root.
  - **Ancestors.** Every directory between the root and a protected path gets an explicit,
    non-inheritable deny for `DELETE`, `WRITE_DAC` and `WRITE_OWNER`, so `.github` cannot be
    renamed and `.github\workflows\x.yml` recreated under the old name. Creating other files
    in such a directory stays allowed. The protected path itself denies the same three rights.
    Detach removes them with all other sandbox entries; launch verification checks them
    (`ancestors_denied` in the journal; older journals are not required to have them). Cost: the
    sandbox cannot delete or rename those directories. Everything below a dependency folder
    (`node_modules`, `site-packages` or `dist-packages`, compared with the same fold as the
    table) is exempt from the nested matching of repository and auto-run names and from ancestor
    denies, so `npm ci`, `pip install` and package updates work. Secret patterns still apply
    there, and so does `.werkworker`: it stays protected at any depth, also below a dependency
    folder.
  - **`.werkworker` is host-only.** The folder (ww's API key file `secrets.json`, endpoint
    `werk-config.json`) at any depth is read AND write denied for the sandbox. Nothing in the
    sandbox payload path reads it: ww reads it in the host process.
  - **Placeholders.** Missing protected FOLDERS of the table at the root (`.werkworker`, `.git`,
    `.vscode`, `.husky`, `.github\workflows`, `.idea`, `.devcontainer`) are created empty at
    attach time and protected, so the sandbox cannot create them itself: a `.git\config` with `core.fsmonitor` would run on
    the user's next `git status`, a `.werkworker\werk-config.json` would redirect ww's model
    endpoint. An empty `.git` directory is not a valid repository (git skips it during
    discovery; `git init` still works in it). The preview lists them ("placeholder, removed on
    detach if empty"); the journal records the ones attach created (`created_placeholders`);
    detach removes them only while they are still empty and reports the others (with the real
    error, or "no longer a plain folder"). Placeholders are created FIRST, before the sandbox
    has any right on the folder, with the user as owner set at creation (an elevated creator
    would own it and git would report "dubious ownership") and with their denies already in
    place. A resumed attach accepts an existing placeholder only if it is a plain, empty folder
    owned by the user; otherwise it stops with `attach_placeholder` naming it (never re-owned);
    a protected path with a file in the way (for example a file named `.github`) is reported as
    NOT protected in the preview. File entries of the table (`.npmrc`, `.cargo\config.toml` and the others)
    get no placeholder: they are protected when they exist, and a sandbox-made one is a blocking
    finding after the run (`DenyList::folder_entry`, `src/runtime/windows_attach.rs:422-441`).
    A folder that was attached before the table grew has no `.idea` and `.devcontainer`
    placeholders until you detach it and attach it again.
  - **Sandbox-created arming names.** The payload can create `sub\.git\config`
    (`core.fsmonitor`), `.husky`, `.vscode`, `.npmrc` or `.werkworker` in a folder that has none.
    A repository folder `.git` that the sandbox made is inert while attached (the owner is the
    sandbox account, git's ownership check refuses). Every other object with a table name that
    the sandbox made is not inert, and outside dependency trees it blocks the next start (see
    "Protected configuration that the sandbox wrote" below). Detach does NOT hand such objects
    (or anything below them, at any depth) to the user: they stay owned by the sandbox account
    and are listed in `problems` ("created by the sandbox, left owned by the sandbox account;
    review before use", `left_sandbox_owned`).
  - **Sandbox-created objects with permissions only for the sandbox.** A program in the sandbox
    can create a file or folder whose permission list names only the sandbox principals. Detach
    removes those entries and hands the object to the user, but no allow entry that applies to
    the object itself is left (denies, inherit-only entries, entries without access and CREATOR
    OWNER / CREATOR GROUP placeholders do not count), so it cannot be opened (it can still be
    deleted). Detach does not guess new permissions (it never re-inherits from a parent that may
    still carry sandbox entries); it succeeds and lists each such object in `problems` (after 20
    paths one "N more objects" line). The path is shown only as sanitized data, because the name
    is chosen by the sandbox: no note contains a command with a path the sandbox chose (a command in
    a text uses the literal `"<path>"`). The advice is generic (give
    the object the folder's normal permissions: Explorer, Properties, Security, Advanced, Enable
    inheritance, or `icacls` with `/reset` on that file). A hard-linked file or a link with
    several names keeps its owner (the descriptor is shared). When the sandbox account still owns
    it, there are two notes (`emptied_note`, `windows_attach.rs:3896-3917`):
    - a file with a table name is protected configuration the sandbox wrote. The note gives the
      way out of "Protected configuration that the sandbox wrote" (delete it) and says "Recreate it
      yourself if you need it". It does not advise taking it over;
    - any other file keeps the note that taking ownership needs an elevated terminal: `takeown`
      on that file without `/r`, then `icacls` with `/reset` on that file.

    A junction or symbolic link, whoever owns it, gets no reset advice at all
    (permission tools would act on its target): the note says to review it and delete the link if
    it is not needed. A name that ends with a dot or a space (which most Windows tools ignore) is
    flagged in the note. Links inside a kept workspace on removal get the same link note.
  - **Size limits.** The protected-path list is refused above 4000 entries or 512 KiB of journal
    JSON; the manifest keeps only the first 20 paths plus "... and N more" (the journal is the
    authority).
  - **Existing folders cannot be renamed or deleted (review R3, G1).** The payload could rename
    a user-owned folder to `sub\.git` (or `.husky`, `.vscode`) and fill it: the owner stays the
    user, so git's ownership check passes and VS Code reads it while still attached. The walk
    therefore adds an explicit, NON-inheritable deny of `DELETE` for the three sandbox SIDs to
    every folder that exists at attach time, the root included, except everything below a
    dependency folder (`node_modules`, `site-packages` or `dist-packages`; a folder with such a
    name itself is covered). Rename and delete
    both need `DELETE` on the folder (the grant has no `FILE_DELETE_CHILD`). The root is
    covered although its parent grants the sandbox nothing: the Modify grant includes `DELETE`
    on the root, and a rename inside the parent needs no right on the parent, so it could be
    renamed to `.git` next to the user's other folders (the entry goes with the restored
    descriptor at detach; launch verification checks it).
    Known gap: a folder below a dependency folder (user-owned, written by the package manager)
    can still be renamed into a protected name elsewhere; the exemption keeps `npm ci` working. Folders the sandbox creates are unaffected
    (they only inherit the allow); files inside protected folders keep their inherited denies.
    Where a folder also needs the ancestor deny, the two are one widened entry. The entries are
    applied by the walk like the inherited grant, not recorded one by one: the journal holds
    only the flag `dirs_delete_denied`. Detach strips every sandbox-SID entry, explicit denies
    included; the multi-link rule (remove ALLOW entries only) is unaffected because the denies
    are on folders only. Cost: tools that remove or rename a folder that existed before the
    attach fail (`cargo clean` with a `target` folder from before, `rm -rf dist`); the process
    result then carries a hint ("Folder kept") that says to delete the folder yourself or let
    the sandbox create it after attaching. The files inside such a folder can still be
    changed and deleted.
  - **Repository metadata created after the attach (review R3, G2).** A repository the user
    clones into the folder, or a `.vscode` or `.husky` folder the user creates, is user-owned,
    inherits the sandbox's Modify grant and has no deny. Before EVERY launch of the
    provisioning - in the primary workspace or in any attached folder, because all launches
    share the three sandbox SIDs and a run anywhere can write into every attached folder (Task
    R4) - and for EVERY attached folder of it (after the invocation lock is taken, so no
    payload of this provisioning can be running; `Provisioning::scan_attachment`) a bounded
    scan runs as the launching user,
    with no privilege (the owner may always change the DACL of its own objects). It finds every
    name of the [protected-path table](security.md#the-protected-path-table) at any depth
    outside dependency folders (`node_modules`, `site-packages`, `dist-packages`; `.werkworker`
    also below them), never follows reparse points and never enters `.git`, dependency folders
    or the protected paths the journal knows (it does list below dependency folders to record a baseline,
    see the post-run scan). The bound is an entry count only (1,000,000, plus a 60 s safety
    net against a stuck disk), so the result does not depend on disk speed. Above it the
    scan REFUSES the launch (`attach_scan_limit`, naming the largest subfolder; sandbox build
    output such as `target` counts, nothing is exempted): an unfinished scan verifies
    nothing. A folder shaped like a bare repository (HEAD, objects, refs) is treated like
    `.git`. A junction, symbolic link or multi-link file with a protected name, a link named
    like the first part of a multi-part entry (`.github`, `.cargo`; the names are folded, so
    `.v\u{17F}code` counts as `.vscode`), and any link inside a new `.git`, is never followed
    and never blessed: the launch is refused (`attach_metadata_unsafe`) until you remove the
    link (`src/runtime/windows_attach_scan.rs:885-900`). Per object without the sandbox deny:
    - owned by the user, BUILTIN\Administrators (what an elevated shell of the user makes
      objects owned by, for example an elevated `git clone`) or SYSTEM: the same denies attach
      would have applied (and the ancestor guard on the folders above) are written, below first
      and the object last, so an interrupted scan is finished by the next one; an object inside
      it that none of them owns, or that cannot be changed, stops the launch. The run receipt lists it ("protected new configuration (repository, editor or tool settings): <path>"; the path
      is shown locally only, like denied hosts). Detach removes these entries with all other
      sandbox entries;
    - owned by the sandbox account: a `.git` FOLDER is left as it is and listed by
      `ww sandbox doctor`. It is inert while attached (Git for Windows refuses a repository, a
      gitdir or a gitfile not owned by the current user, "dubious ownership"; this is the
      documented behaviour of git and is relied on, not tested here, because a sandbox-owned
      object cannot be created without elevation); detach never hands such objects over. Any
      other object with a table name outside dependency folders (a `.vscode`, a `.husky`, an
      `.npmrc`, a gitfile, `.werkworker`) REFUSES the start with `attach_metadata_unsafe`
      (the "written by the sandbox account" text, below). Only deleting it helps
      (`sandbox_object_must_be_deleted`, `windows_attach_scan.rs:136-148`);
    - owned by anyone else, or unreadable: the launch is refused (`attach_metadata_unsafe`)
      naming the path.
    Every refusal of this scan is also recorded as a finding ("could not be protected: N
    object(s) inside owned by X could not be changed", "... link inside", "... its commondir
    points outside the attached folder", a link named like repository metadata, and so on),
    so `ww sandbox review` lists it and `--accept` can retry; the scan goes on after a refusal
    so every such object is listed at once.
    Detach runs the same scan in report mode before it strips anything and lists host-owned
    metadata that was never protected (`unprotected_metadata`, and a line in `problems`): review
    it before using git or the editor in the folder again. Detach also never re-owns
    sandbox-created folders that are bare-repository-shaped or that a protected-name junction
    points to (and everything below them); it lists them.
  - **Post-run scan and review (review R3, C1).** The rename ban cannot stop the sandbox from
    producing USER-owned repository metadata without renaming a folder: overwrite a user file
    with `gitdir: ../src`, rename it to `sub\.git` (files keep DELETE) and fill a user-owned
    folder with HEAD/objects/refs/config; hard-link a user file as `sub\.git`; make a junction
    named `.git`; build a bare repository inside any user-owned folder (git's
    `safe.bareRepository` defaults to `all`). A file DELETE deny would break ordinary tools,
    so this is detected and blocked instead. After every run, once the payload's job has
    drained and while the invocation lock is still held, the folder is scanned again,
    below `node_modules` too. Anything that is a protected-name object, a gitfile, a link or
    multi-link file with a protected name, or a user-owned bare-repository-shaped folder, and
    that is neither protected by the host nor in the baseline the pre-run scan recorded, did
    not exist when the run began and is sandbox-made by elimination. The attached ROOT is
    judged like any folder (HEAD, objects and refs at the root make git open it as a bare
    repository and skip the empty `.git` placeholder; a pre-run scan that finds the root
    shaped refuses the launch), and a junction or symbolic link in the place of HEAD, objects
    or refs counts as a member of the shape AND is a finding itself. BLOCKING findings are:
    objects with a table name that appeared during the run, whoever owns them, outside
    dependency folders (a sandbox-owned `.git` FOLDER is the one exception); gitfiles; links
    and multi-link files with protected names, also links named like the first part of a
    multi-part entry (`.github`, `.cargo`); bare-repository shapes (root and link members
    included); and anything unreadable. Objects owned by the SANDBOX account are blocking too
    when they have a table name outside dependency folders: the sandbox, as the owner, keeps
    the right to change their permissions, so no deny entry could hold them, and your editor or
    tools would run what they contain. Only deleting such an object resolves the finding
    (`windows_attach_scan.rs:1653-1672`; see "Protected configuration that the sandbox wrote"
    below). Report-only (receipt and `doctor`, never blocking) are a sandbox-made `.git` FOLDER
    (inert by git's ownership check, see "Git in an attached folder") and sandbox-owned objects
    with repository or auto-run names below dependency folders; `.werkworker` is not exempt
    there. So a sandboxed `npm install` that installs `.github` folders below `node_modules` does not block
    every launch, and a `git clone` or `cargo vendor` that brings `.vscode` or
    `.github\workflows` folders outside dependency folders does, until you delete them. Findings whose
    object no longer exists are dropped automatically, and `--accept` of a missing path just
    clears it. Findings go to the host-only file
    `findings-<id>.json` in the provisioning area (removed by `detach`), the run receipt prints
    them ("the sandbox created repository/config metadata that your own git or editor could
    run: <path> ... review it"), and every further launch is refused
    (`attach_findings_pending`) until each finding is reviewed. `ww sandbox review` lists them;
    `ww sandbox review --accept-id <id>` retries what the pre-run scan would do for that one
    object (`--accept <path>` does the same by path, see "Ids, paths and the warning line"): for an object the user, Administrators or SYSTEM own it writes the protection deny
    and clears the finding; a sandbox-owned `.git` FOLDER (inert for git) is cleared and left as
    it is; below a dependency folder (never protected, except `.werkworker`) it only clears.
    Any other sandbox-owned object with a table name is NOT cleared: `--accept` refuses it with
    `review_unresolved` and the way out below, because accepting would hold nothing
    (`windows_attach.rs:6866-6872`). On Windows both `--accept-id <id>` and `--accept <path>` exist
    (`cli_sandbox_setup.rs:152-160`); dropping a pending check with `--accept-id` is macOS and
    Linux only, because on Windows a check that cannot finish counts as a finding. When something is still in the
    way the finding STAYS and `review_unresolved` names it with the next step: a link (delete
    the link itself; the text names the kind, see "Links" below), objects owned by the sandbox
    account inside it (the sandbox wrote them, so the only step offered is deleting them, or
    moving them out - never taking them over, which would bless, say, a planted
    `core.fsmonitor` config), objects of another owner or objects whose permissions cannot be
    changed (delete them, or `takeown /f "<path>" /r /d y`, elevated if needed, then accept
    again; this advice is for other owners only), a link member or an unresolvable `commondir` in a
    repository-shaped folder, or - for `.`, the folder itself, which is never write-denied - a
    root that still looks like a repository. Accepting therefore never clears something the
    next launch would only refuse again. An object that is neither a protected name nor
    repository-shaped any more (the planted HEAD was deleted, or the git dir whose commondir
    led there no longer opens) is cleared WITHOUT writing any deny, so no deny is ever spread
    over an ordinary folder of the user; findings that exist only because of a shape are
    dropped by themselves once the folder no longer has it. The path may be passed as `review` printed it
    (invisible characters shown as `?`) only when exactly one finding prints like that;
    otherwise `review_ambiguous` refuses and nothing is accepted.
    A check that cannot finish counts as a finding. The post-run check cannot be skipped: before
    the payload starts, the pre-run scan persists its baseline in the host-only marker
    `scan-pending.json` (one marker for all attached folders; older per-folder
    `scan-pending-<id>.json` files are migrated into it); the marker is closed only after the
    post-run check ran AND its findings are on disk. A launch that finds the marker (the host was killed during the check,
    the findings could not be written, a panic unwound) first runs that comparison against the
    persisted baseline, so everything new is a finding and nothing is blessed; an unwinding
    panic never clears it. The error shown to the model (`attach_findings_pending`) carries no
    paths (the sandbox chose them); `ww sandbox review`, `doctor` and the receipt strip control
    and bidirectional characters. `ww data list` shows the findings as the kind
    `review-findings`; `ww data purge` refuses to clear them and points to
    `ww sandbox review`. `detach` lists findings that were never reviewed before it deletes
    the file. The pre-run scan runs EXACTLY ONCE per payload: in the supervisor, after the
    program, the working directory and the proxy port range are settled and right before the
    payload can exist (`begin_invocation`); only there is the marker opened, and a refusal
    after it that prevents the payload (the launcher cannot be created, say) closes it again.
    Admissions - every tool call of a session, host-side file tools included - walk nothing:
    they run the load, lock and cleanup checks, compare a marker a crash left open first, and
    wait while any attached folder has unreviewed findings. So what the user creates between
    runs (a clone, `.vscode`) is protected by the next payload's scan and named in its receipt
    ("protected new configuration ..."), never a finding.
  - **Ids, paths and the warning line.** Every finding has an id: 12 hex characters of SHA-256
    over the attached folder, the path and the kind, each followed by a NUL
    (`attach_notes.rs:58-72`). The listing of `ww sandbox review` ends each line with `id <12 hex>`
    and leads with `ww sandbox review --accept-id <id>`. The id holds no name that the sandbox
    chose, so it is the way to prefer. An id that matches no finding gives `review_not_found`
    ("List the findings again with `ww sandbox review`"), and an id that matches more than one gives
    `review_ambiguous`. `--accept <path>` stays as the second way, for scripts or a path you type
    yourself. The listing says: never paste a listed path into a command line, because the sandbox
    chose these names and a shell can run parts of a name as code. A finding whose shown path holds
    a shell-active character gets one more line under it: "this name holds characters that a shell
    can run as code: accept it by its id and never paste it into a command line". The characters
    are `$`, the backtick, `'`, `"`, `%`, `!`, `;`, `&`, `|`, `(`, `)`, `<`, `>` and the seven
    typographic quotes U+2018 to U+201E (`attach_notes.rs:79-107`; `cli_sandbox_setup.rs:3625-3660`).
  - **Links.** No text of werkWorker holds a command with a path that the sandbox chose. A command
    uses the literal `"<path>"`, and the message names the path once, as data. The text of a link
    inside protected configuration names its kind (`link_way_out`, `windows_attach_scan.rs:414-425`):
    "Delete the link itself: in Command Prompt run `rmdir "<path>"` with the path named here (this
    removes only the link, not what it points to). Never use `rmdir /s`, `del` on a folder link, or
    PowerShell `Remove-Item` on a link: these can delete what the link points to." A file link, or a
    file with several names, gets `del "<path>"` instead of `rmdir "<path>"`. The kind comes from the
    attributes of the object. Attach uses this text when it refuses, and `--accept` uses it for a
    link, ending with "Then accept again" (`windows_attach.rs:6851-6852`).
  - **The receipt.** The receipt keeps a limited number of lines, so the order puts what blocks
    first (`ScanLines::receipt`, `windows_attach.rs:5414-5430`):
    1. the findings (they block the next start), and the line that a check "could not be
       recorded";
    2. the table-name notes of the pre-run scan ("protected new configuration (repository, editor
       or tool settings): <path>");
    3. the repository notes (notes on a repository folder the sandbox made, such as the warning
       never to add it to `safe.directory`);
    4. the report-only notes;
    5. the secret lines of the pre-run scan.

    The secret lines come last and are capped, so they cannot push a warning out of the receipt.
    There are at most 10, then one summary line. Their order is "NOT checked", then "NOT protected",
    then the protected ones. The texts (`windows_attach.rs:6270-6296`, `attach_notes.rs:107-140`;
    the path is shown as data):
    - `protected new secret file (the sandbox can neither read nor change it): <path>`
    - `secret file NOT protected (has several names (hard link)): <path>`, and the same with
      `is owned by another account`, `its permissions could not be changed` and
      `it could not be checked`
    - `secret files below this folder were NOT checked (<reason>): <path>`, with the reasons
      `the folder cannot be listed`, `an entry cannot be read` and `an entry's metadata cannot be read`
    - `secret files were NOT all checked (the check reached its limit); <n> folder(s) left, the first: <path>`
    - `... and <n> more secret file notes (<p> protected, <q> NOT protected or NOT checked)`

    The secret part of the scan never refuses a start and never makes a finding. It walks after the
    table scan and uses the rest of the same entry budget. It enters dependency trees, `.git`,
    other known folders and protected folders, but not a folder that the sandbox owns. A file that
    the sandbox owns gets no line. A file with several names gets no line below a dependency tree.
  - **What counts as a repository shape (review R3, round 3).** One shared rule (root, pre-run,
    post-run and detach): a folder is repository-shaped when it has a HEAD that git opens AND
    (an `objects` and a `refs` entry of any kind, or a `commondir` entry of any kind). A HEAD
    counts when it is a link, a multi-link file or unreadable (fail closed), or a plain file
    whose raw bytes (no text decoding, nothing trimmed in front) start with `ref:`, any run of
    space, tab, CR and LF, and `refs/`, or are at least 40 bytes long with 40 hex digits first
    (git's `validate_headref` ignores whatever follows the id: trailing spaces, garbage, a NUL,
    a second line, a 64-digit id; review R3 round 4, every case checked against Git for
    Windows 2.56). A HEAD folder, a leading space or byte order mark, `ref: heads/...` or a
    shorter id do not count, so ordinary folders that merely contain entries named head,
    objects or refs are neither protected nor refused. A git directory can borrow
    objects AND configuration through `commondir` (tested with Git for Windows: an alias in
    the borrowed directory's config ran), so the TARGET of a `commondir` file is repository
    metadata too: protected by the pre-run scan, judged by the post-run scan, never re-owned at
    detach; a commondir that is absolute, points outside the attached folder or cannot be
    resolved refuses the launch (pre-run) or is a finding (post-run). The file is read like git
    reads it: the text ends at a NUL and only trailing CR/LF are dropped; Windows then resolves
    `.`, `..` and a trailing space or dot of the last name (GetFullPathNameW); a name with a
    trailing space or dot elsewhere is refused, and the result is never followed through a
    link. Only a git dir that is NOT owned by the sandbox is followed: git refuses a
    sandbox-owned one, and following it would let the sandbox get any user folder protected
    (or reported) through a `commondir` it wrote. A finding on a commondir target remembers its
    git dir and is dropped when that git dir is gone or no longer repository-shaped. When
    protecting a folder is refused the message names what was in the way and points to
    `ww sandbox review`, which lists it. `detach` runs the post-run
    comparison of a pending marker BEFORE it strips anything (the denies the comparison relies
    on are still there) and lists the result. `ww sandbox review` prints whole paths (control,
    bidi, zero-width, invisible-operator, soft-hyphen, filler, interlinear-annotation, tag,
    line-separator and BOM characters become `?`, and the printed form is accepted by
    `--accept` when it is unambiguous); receipts truncate.
  - **Project settings are not read from sandbox-made folders (review R3, I4).** On Windows the
    host reads `.werkworker\config.json`, `werk-config.json` and `secrets.json` only when the
    `.werkworker` folder and the file are not links and are owned by the current user,
    BUILTIN\Administrators (an elevated shell) or SYSTEM; volumes without persistent access
    lists (FAT, exFAT, shares) cannot be attached and are not checked. A folder counts as
    attached when the trusted manifest named in `native-sandbox.json` lists it or a folder above it
    (not guessed from its permissions; a configuration or manifest that cannot be read fails
    closed: some explicit sandbox deny is then required); then `.werkworker` must also carry the explicit sandbox deny
    (`project_untrusted`). The message names the file and its owner. For an object that the
    sandbox account owns it gives the way out below (delete it, or move it out; the settings
    could send your API key elsewhere). For another foreign owner it says to delete it unless
    you made it yourself, and only then to give it back to your account.
  - **Older attachments.** A journal without `ancestors_denied`, `dirs_delete_denied` or
    `owners_checked` (attached before these protections) does not verify at launch (`Partial`:
    "attached by an older version; run detach and attach again"); detach still works
    (`src/runtime/windows_attach.rs:5216-5223`). So every folder that was attached before the
    owner check needs one detach and one attach after the upgrade. That attach also creates the
    `.idea` and `.devcontainer` placeholders. The reverse does not work: every journal that this
    version writes carries `owners_checked`, and a werkWorker from before that field refuses such a
    journal (the field list is closed: `deny_unknown_fields`, `windows_attach.rs:176-183`). **Detach with this version before a downgrade.**
- **Before the first change** the elevated tool writes the journal (see below). Detach reads
  it; so do `doctor` and the launch check.

### What it refuses

Not a local fixed NTFS drive (network, mapped, removable, ReFS); a UNC path; a drive root; a
root or file that is a reparse point or a cloud placeholder (OneDrive and similar); the user
profile folder itself, anything below its `AppData`, `.ssh`, `.aws` or `.gnupg` (or any folder
of those names), browser profile folders; Windows, Program Files, ProgramData and anything
containing them; the provisioning root, the sandbox profile, private temp and toolchains; the
primary workspace and other attached folders (either way round); a folder owned by someone
else. Profile folders other than the above are allowed (most repositories live there).
The attach also refuses (nothing is changed, nothing is recorded):

- a folder inside protected data (werkWorker's `.werkworker` or settings, data, state or
  store folders, or any other protected folder), with the way out "detach it if it is attached
  (`ww sandbox detach "<folder>"`), then attach the project folder instead"
  (`windows_attach.rs:692-707`, `protected_paths.rs:480-510`);
- a folder that holds werkWorker's own folders (a configured `--store` inside it, say), with
  `sandbox_workspace_holds_ww_state`. The same check runs at every start of an attached
  folder, and for the primary workspace (`windows_attach.rs:713-716`,
  `windows_provision.rs:1295-1310`);
- a folder that holds protected configuration the sandbox wrote, or a link inside protected
  configuration, with `attach_sandbox_object` (see "Protected configuration that the sandbox
  wrote").
Before the administrator prompt the host counts the objects (with progress) and shows the
plan; above 100,000 files and folders it asks for explicit confirmation (`--accept-large`
for the elevated tool), above 1,000,000 it refuses.

### Protected configuration that the sandbox wrote

An object with a table name that the sandbox account owns can only be deleted. The sandbox is
its owner, so it keeps the right to change its permissions and can rewrite the object in
place, whatever deny entry or identity check werkWorker puts on it. werkWorker never takes
ownership of it. File tools write as you, so a file written after "Allow once" is yours and
stays protected. The rule applies outside dependency folders (`.werkworker` also below them),
to every table name except a `.git` folder, which is inert (see "Risks that remain").

- **At attach** (`attach_sandbox_object`, guide title "Attach refused: protected configuration needs attention", `error_guide.rs:240`; `windows_attach_scan.rs:229-370`). Before it changes
  anything, attach reads the owner of every protected object that exists and of everything
  inside the protected folders. It refuses when the sandbox owns an object it must delete, when
  a link is inside protected configuration (also inside folders of other owners; delete the
  link itself: `rmdir "<path>"` in Command Prompt for a folder link, `del "<path>"` for a file link or
  a file with several names, with the path the message names; this removes only the link; never
  `rmdir /s`, `del` on a folder link or PowerShell `Remove-Item` on a link; then attach again), or when an owner cannot be read ("fix its permissions or
  delete it, then attach again"). The message names the first object and how many more there
  are. Nothing is attached or recorded, and `ww sandbox review` lists nothing. A sandbox-made
  `.git` folder is not entered and does not refuse, but it gets the `safe.directory` warning.
- **The dry run shows the refusal in advance** (`windows_attach.rs:7217-7260`): `ww sandbox
  attach --dry-run` runs the same check. An owner it cannot read without administrator rights
  becomes a warning "the owner cannot be read here; checked again by the administrator step".
  It runs only for a folder that is not attached yet.
- **At every start** the pre-run scan refuses such an object too, and **after every run** it is
  a blocking finding. `ww sandbox review --accept-id <id>` (or `--accept <path>`) refuses it with `review_unresolved`.
- **The way out.** The text in the messages is one sentence everywhere (`WAY_OUT`,
  `windows_attach_scan.rs:369-374`): delete it (`del "<path>"` for a file, `rmdir /s /q
  "<path>"` for a folder). If deleting is refused, move it, or the folder that holds it, out of
  the project folder to a folder of yours on the same drive (`move "<path>" "<that folder>"`).
  A move needs no ownership: it needs only the right to delete the object, which the folder
  that holds it gives you, and it opens neither the content nor any link inside it. Never
  take ownership of it or of anything inside it (links inside it can point anywhere else), and
  never use its content. Afterwards the path is gone, the finding disappears and the next
  start works. This route is unverified on Windows: it follows from the way NTFS renames
  work, and no test ran it on a real locked folder.
- **After you recreated an object yourself** (for example a `.vscode` you want to keep), accept
  it first: `ww sandbox review --accept-id <id>` (the id the listing shows; `--accept <path>` also works, but never paste a listed path into a command line). That protects your own copy. Then start again.
- **For administrators: removing a locked folder by hand.** Use this only when `rmdir /s /q`
  and `move` are both refused. The recipe is careful because the sandbox controls the folder
  and can plant a junction in it that points to system files. It is unverified on Windows.
  1. In an elevated prompt, take the folder itself and one level at a time. Run
     `takeown /f "<folder>"` and `icacls "<folder>" /grant "%USERNAME%:F"`. Never add `/r`
     (takeown) or `/t` (icacls) and never use `/d y`.
  2. List it with `dir /a "<folder>"`. A link shows as `<JUNCTION>` or `<SYMLINKD>`. Remove
     a link with `rmdir "<link>"` (folder link) or `del "<link>"` (file link). That removes only
     the link. Never take over a link or look inside it.
  3. Delete the files in it. For each subfolder that is not a link, repeat steps 1 to 3
     inside it. Delete the empty folder with `rmdir`.
  Why not `takeown /r`: it walks the whole tree, and a junction the sandbox planted inside
  can lead out of the project folder. An elevated recursive takeover would then change the
  owner of objects anywhere on the drive.
- **A secret file that the sandbox made** stays readable for the sandbox (see "Risks that
  remain"): delete it and create it yourself before you fill in secrets. The scan leaves such a
  file alone and says nothing about it.

### Journal format

`attachment-<12 hex>.json` next to `provisioning.json`, written with the same host-only ACL
(SYSTEM, Administrators, the host SID), by temporary file and atomic rename, flushed before
the first ACL change:

| Field | Meaning |
| --- | --- |
| `schema`, `id`, `path` | Version 1, the 12-hex id, the folder |
| `status` | `attaching`, `attached` or `detaching` |
| `volume_serial`, `file_id` | Identity of the root (`FILE_ID_INFO`) |
| `host_sid`, `account_sid`, `package_sid`, `writer_sid` | Principals involved |
| `original_owner`, `original_descriptor`, `original_sddl` | Owner, group and DACL as read before the first change (self-relative binary in Base64, and SDDL) |
| `added_aces` | The three explicit entries added to the root |
| `deny_targets` | Relative paths with `dir` and `secret` flags (`secret` = read denied too: secret files and `.werkworker`) |
| `created_placeholders` | Empty protected directories attach created (parents first); detach removes them while empty. Default empty |
| `prelabelled` | Sub-folders that already had the user's own inheritable Low label; detach keeps labels below them. Default empty |
| `ancestors_denied` | The directories above protected paths carry the delete/DAC/owner deny. Default `false` (older journals; they do not verify at launch) |
| `owners_checked` | The attach ran the owner check of the protected configuration before it changed anything (see "Protected configuration that the sandbox wrote"). Default `false` (older journals; they do not verify at launch). Every journal that this version writes carries it, so a werkWorker from before the field refuses every such journal (`deny_unknown_fields`): detach with this version before a downgrade (`windows_attach.rs:176-183`) |
| `secret_patterns` | The secret file-name patterns of the attachment when they differ from the built-in ones (the project's own `secret` lines included). The scan at a later start protects secret files that appear after the attach by them. Not written when empty (`windows_attach.rs:184-191`) |
| `raw_env_secret` | A project's own `secret .env*` line was recorded, so the three templates are hidden too. Written only when `true` (`windows_attach.rs:192-194`) |
| `dirs_delete_denied` | Every pre-existing folder (the root included, except below `node_modules`) carries the non-inheritable delete deny. A flag only, never one entry per folder. Default `false` (older journals; they do not verify at launch) |
| `ancestor_grants` | Per parent folder that got the metadata-only entry git needs (`path`, `volume_serial`, `file_id`, `sids`); detach removes exactly these (see "Git in an attached folder"). Default empty and not written when empty (older journals detach as before) |
| `phase`, `objects_total`, `objects_done` | Progress |

The manifest (schema 6 introduced attachments; the current schemas are 17 and 18) lists `attachments: [{id,
path, volume_serial, file_id, deny_paths, state}]`. Both files are writable by the host user,
so neither is trusted by itself.

### Resuming and detaching

Every step is idempotent. A crash leaves the journal in `attaching` (or `detaching`); running
`attach` (or `detach`) again continues from it, and the original descriptor in the journal is
never replaced by an already changed one. `detach` verifies the root first (same identity, owned
by the host, journal SIDs equal to the manifest's), strips only the three sandbox SIDs from
every descendant (entries of any other principal stay), removes the deny entries it added,
hands objects owned by a sandbox SID back to the host, restores the root's saved descriptor
(byte-identical when nothing else changed it; the report says so) and deletes the journal
last. A replaced or moved folder is refused (the message says where the attached folder is now,
when it can be found by its identity). When the recorded path no longer exists, the folder is
looked up by its (volume serial, file id) on the volume of the nearest parent that can be opened
(`OpenFileById`, read-only, also before the administrator prompt): only a folder that no longer
exists anywhere on that volume loses its journal and record. A folder that was moved, renamed or
deleted to the Recycle Bin keeps them (`attach_identity_mismatch`, naming its current path: move
it back, then detach or attach there), and so does one whose volume is not there or cannot be
checked (`detach_failed`: connect the drive and repeat; `ww sandbox remove
--keep-unrestorable-attachments` is the way out for a folder lost for good). The journal-less
route and `--deprovision` apply the same check.
Without a readable journal (missing, or present but unreadable; also a folder that carries sandbox entries but has no record) `detach` cannot restore the root: it checks the same preconditions (identity from the manifest record, owned by the host), runs the repository-metadata report and the pending run comparison with no known deny targets (so everything is judged), removes every ACE of any kind (allow and deny, also object, conditional and compound entries) that names one of the three verified sandbox SIDs from the root and every descendant (links never followed but stripped as themselves, sandbox-owned objects handed back, hard-linked files lose only grants, never deny entries), removes the parent-folder entries of the account and package unless another attachment's journal records that parent (all are left when another journal cannot be read), lists unreviewed findings, and only then drops the record, the pending marker part and the findings file; an unreadable journal (a parse, schema or size failure) is moved to `attachment-<id>.unreadable-<time>` in the provisioning root, never deleted (a transient read error makes detach refuse), and `ww sandbox remove` deletes it with the root. Any failure, including a parent entry that cannot be removed, keeps the record, so launches stay blocked. The no-record variant needs sandbox entries of the folder's own: an explicit one, or inherited ones that no parent passes on any more (a folder moved out of an attached one keeps them); the parents are read (read-only, links never followed) and when the nearest parent with an explicit inheritable allow entry of the sandbox passes them on, that parent is named instead (`detach` of the parent removes them; a parent whose permissions cannot be read is named and nothing is changed). It also needs the full location rules (workspace and attached folders included; a folder inside one gets the overlap reason) and an identity that no record or journal owns. The Low label and the placeholder folders are not undone, and the report says so. A fresh `attach` of a folder that still carries entries of the sandbox is refused (`attach_sandbox_entries`, in the unelevated preview as well) so they are never saved as "original"; the message names the folder whose `detach` removes them (the folder itself, or the parent that passes them on), the same one `detach` accepts. `attach` on a recorded folder: `attached` retries the parent entries only; `attaching` resumes after the normal count and confirmation; `detaching` and a missing journal are refused before the administrator prompt.
Entries are judged by their trustee SIDs whatever their kind: a sandbox that creates an object
chooses its first descriptor itself (no `WRITE_DAC` is needed for that), so it can give it
conditional (callback), object or compound entries as well as plain allow and deny entries.
Both routes remove every entry of any kind that names one of the three verified sandbox SIDs;
an entry whose layout is not known cannot be judged, and the object is reported as a failure
instead of being handed back (delete it, or reset its permissions from an elevated terminal with
`icacls "<path>" /reset /L`, and repeat; `--keep-unrestorable-attachments` is the way out when
neither is possible). Links (junctions, symbolic links and other reparse points) inside
the folder are opened as themselves (`FILE_FLAG_OPEN_REPARSE_POINT`), never followed: their own
entries for the sandbox SIDs are removed and a sandbox-owned link is handed back like any other
object the sandbox created (one inside repository metadata stays sandbox-owned and is listed);
the link target is never opened or changed, and nothing below a link is walked.
`--deprovision` detaches every attachment first, each by the route its journal allows, with the
parent folders in scope exactly as for `detach` (a journal-less record loses its parent-folder
entries too), and refuses when one cannot be detached unless `--keep-unrestorable-attachments`
is passed. A refusal removes nothing: the account it disabled first is enabled again (the
folders that were detached stay detached). With the flag, the warning names each kept folder
with its original SDDL when its journal saved one, or says that none exists.

### Launch check

`load()` and the host's profile choice accept the primary workspace *or* an attachment. The
manifest is not trusted: for an attachment the host re-reads the journal (host-only ACL,
status `attached`, same SIDs as the manifest) and the real folder: identity equal to the
journal, not a reparse point, the three explicit inheritable allow entries on the root, the
deny entries on every recorded target that still exists, no link on the way to a target. A
forged manifest entry for a folder without real permissions never verifies (and gives the
sandbox no access anyway). Once the invocation lock is held, the launch scan described above
runs (new repository metadata is protected, an unfinishable or unsafe folder refuses the run). The primary workspace always takes its own strict path first.
Approvals stay bound to the workspace identity: the backend description carries the admitted
folder (and, for an attachment, its denied paths), so an approval for one folder does not
apply to another.

### Risks that remain

- The agent can change and delete real source files in the folder (the approval line says
  so: "Can modify and delete files in this folder; denied: .git, .env* ..."), and the attach
  step warns when the git working tree is dirty. Git itself stays reachable for the host.
- Hooks and tool configuration that later run with your rights are write-denied by default;
  paths added later are not covered.
- The Low label lets the sandbox write to existing files, so the boundary is the account, the
  package, the writer group and the deny entries; the first live run must confirm that
  writes inside the folder work.
- Attached folders cannot be made fully safe against a sandbox that can write files: it can
  produce user-owned repository or editor configuration that the user's own git, VS Code or
  other tools run later. The defence is detection after the fact (the post-run scan above), not
  prevention, and it covers the names and shapes it knows. Folders below a dependency folder
  (`node_modules`, `site-packages`, `dist-packages`) stay exempt from the rename ban (a package folder can be renamed into a protected name; the
  post-run scan then reports it). A sandbox-owned `.vscode`, `.husky`, `.npmrc` or `.werkworker`
  is not inert (nothing checks its owner), so outside dependency folders it blocks the next
  start until you delete it; only a `.git` folder relies on Git for Windows refusing a
  repository the user does not own. The table now covers `.npmrc`, `.yarnrc`, `.pnpmfile.cjs`,
  `.cargo\config.toml`, `rust-toolchain`, `.idea`, `.devcontainer` and
  `.pre-commit-config.yaml` too. Other files that tools run on their own (`*.code-workspace`,
  `.envrc`, build scripts, `package.json` scripts, test configs) are NOT covered at
  all: review every change the sandbox made before you run or open it. Both scans walk the
  folder on every launch (the pre-run scan also lists dependency folders, the post-run scan walks
  everything again after the run), so a launch costs time proportional to the folder size.
  Recommended: `git config --global safe.bareRepository
  explicit`, VS Code Workspace Trust (keep the attached folder untrusted), and run
  `ww sandbox review` when a run says it found something.
- "Inert" for sandbox-owned repositories rests entirely on Git's ownership check ("dubious
  ownership"). With `safe.directory = *` in your git config, or with the attached folder (or
  a folder above it) listed in `safe.directory`, Git opens repositories the sandbox owns and
  runs their configuration: they are NOT inert, and the scans do not block them.
  `ww sandbox doctor` reads `git config --system/--global --get-all safe.directory` (as you,
  read-only, from `%SystemRoot%` with `GIT_CEILING_DIRECTORIES` set, output read on its own
  thread, at most 3 s; no git installed means no warning) and warns for `*`, for an entry
  naming an attached folder or a repository inside it, and for a `/*` prefix entry (git
  2.46+) above one.
- Every payload checks every attached folder: the cost is one pre-run walk and one post-run
  walk per attached folder per payload (tool calls that start no payload walk nothing) (each with its own 1,000,000-entry bound), and one
  attached folder that cannot be verified (drift, a pending journal) refuses every launch
  until it is repaired (`ww sandbox attach`) or detached; a folder that no longer exists is
  skipped. One marker, `scan-pending.json`, holds the baseline of every folder; `detach`
  takes only its own folder's part out of it (older per-folder markers
  `scan-pending-<id>.json` are still read and removed). A folder that is missing (unplugged,
  renamed) keeps its part, with its baseline or an empty one, until it is back: then it is
  compared first against its last known state, so only what changed while it was away
  becomes a finding (nothing is protected silently; a folder with no recorded state at all
  has everything new and unprotected as findings), and a folder that comes back during a run
  is compared by that run's post-run check. After every clean run the marker keeps what the
  post-run check saw in each folder as its last known state (closed marker; a launch only
  compares against it when the folder was away or the run never finished); the 768 KiB bound
  covers all folders together and the refusal names the largest. Should the last known states
  not fit, the post-run check writes the baselines its pre-run scan took instead for the
  folders it scanned (a folder that came back during the run has only what the check saw);
  if even that does not fit, the marker is not rewritten and stays open, so the next launch
  compares every folder again (fail-safe) and attaching waits until then. What becomes a finding is never part of a last known state. A folder whose volume is
  not ready (unplugged, removable media) counts as missing, not as invalid. A launch that finds every
  attached folder missing leaves the marker closed.
- Attach and detach (elevated) take the provisioning's invocation lock and refuse with
  `sandbox_busy` while a sandbox run is active (`ww sandbox status` and `doctor` show this as
  `run_active`; the `--dry-run` preview of attach, detach and remove says that the real command
  would be refused right now); attach also refuses while a crash receipt
  (`incomplete-run.json`, `cleanup_required`) or an open scan marker (`attach_run_unchecked`:
  the check after the last run has not run) exists, because that run's checks would not cover
  the new folder. Completing an interrupted attach of an already journalled folder is not
  held back by an open check; it first re-checks that the folder is the one that was started
  (volume serial and file id, else `attach_identity_mismatch`) and runs the comparison the
  folder owes (it was away, or a run never finished) BEFORE it protects anything, so its
  protection cannot bless what the sandbox planted meanwhile. That comparison, and detach's,
  skip only those recorded protected paths whose protection is verifiably in place (the
  user's object of the recorded kind, not a link, with the explicit sandbox deny); an object
  put at a protected path the interrupted attach had not denied yet is judged like any
  other. Detach goes ahead and runs the pending comparison of its folder
  first. A lock file that cannot be opened at all is `invocation_lock_unusable`, not "busy".
  Older per-folder markers of folders without a journal are ignored and removed.
- The PRIMARY workspace is sandbox output and is not scanned at all: do not run your own git,
  editor or build tools there without reviewing what the sandbox wrote. It gets no deny list.
  It is refused at every start only when it holds werkWorker's own folders (a configured
  `--store` inside it, say).
- **A repository folder that the sandbox made stays inert, and only git's ownership check
  makes it so.** A `git clone` or `git init` in a subfolder can make one. Git then says "dubious ownership" when you use that folder, and suggests
  `git config --global --add safe.directory`. Never do that for such a folder: the sandbox
  owns it and can still change its configuration at any later run. Delete it, or clone it
  yourself. werkWorker names each such folder with this warning in three places: the receipt
  of the run that made it, the warnings of the next attach, and `ww sandbox doctor` / status
  (`windows_attach.rs:5470-5478`, `:6720-6735`, `cli_sandbox.rs:126` and `:405`).
- A `.werkworker` folder or settings file owned by the sandbox account is reported as written
  by the sandbox (the way out below; never take it over); for any other foreign owner (named by
  account, not by SID) the advice leads with deleting it unless you made it yourself.
- When werkWorker cannot change the permissions of an object while protecting, it reads the
  owner with READ_CONTROL alone (never through a link): an object owned by the sandbox, or
  whose owner cannot be read at all, counts as written by the sandbox and only the way out
  below is offered (delete it, or move it out; never `takeown`); `takeown` is offered only for
  Administrators, SYSTEM or another known account; for an object you own the advice is to give
  yourself back the right to change it.
- **A secret file that the sandbox made stays readable for it.** Secret patterns are no table
  entries, so a sandbox-owned `.env` does not refuse an attach and is not a finding. As the
  owner, the sandbox can lift the read deny on it and read it. If a sandboxed setup created a
  `.env` (for example by copying `.env.example`), delete it and create it yourself before you
  put secrets into it. This is a documented limit; a later round may add an OWNER RIGHTS entry
  or make secrets delete-only.
- **A secret file with several names, or of another account, is not protected.** The scan notes
  it in the receipt ("secret file NOT protected (...)") at every start while it stays true, and
  the start goes on. A file with several names below a dependency tree is skipped without a note.
  A folder that the scan could not list, or a scan that reached its limit, gives a "NOT checked"
  note. Delete such a file and create it yourself, or give it one name. The file tools refuse
  every file with several names on Windows.
- A user-owned git dir whose `commondir` points at a folder that does not exist yet is not
  covered: when the sandbox later creates that folder, it supplies the objects and the
  configuration git reads through the user's git dir, and no scan protected or judged the
  target beforehand (the post-run scan only notices it if the git dir itself is new).

## Launch checks

The host loads the exact configured manifest for the exact workspace, pins
trusted files and ancestor directories, verifies their owner/ACL and the runner
hash, checks the account SID and nonprivileged group membership, and queries
each WFP filter. A copied manifest, missing filter, different SID, unexpected
filter shape, denied WFP query or changed runner is a launch error. There is no
fallback to another profile.

A trusted launcher uses the provisioned credentials for a local logon, starts
the account runner suspended in the host-owned Job and briefly impersonates the
account only to open that child's token with `TOKEN_QUERY`. The host verifies
the runner's identity, primary-token type and non-elevated state before
resuming it. The runner creates the private window station and desktop; the
host takes ownership of both, applies protected ACLs and the Job UI
restrictions. The runner then derives the payload token, seals its own process,
threads and token against the account, and creates the payload suspended with
exactly three inherited stdio handles. The host verifies Job membership,
effective limits, the restricting SIDs and the AppContainer identity, grants the
writer access to the package's named-object directory (Rustc's jobserver
semaphore lives there) and resumes the payload.

Both trusted startup stages use System32 as their working directory and a
minimal system environment. TEMP, TMP, HOME and USERPROFILE identify the
package temp; LOCALAPPDATA comes from the account's profile.

## Host selection

Store the host-selected configuration outside the workspace:

```json
{
  "windows_process_tree": {
    "provisioning": "C:\\werkWorker\\coding-runtime\\provisioning.json"
  }
}
```

`ww sandbox setup` writes this to the saved host configuration automatically (see
"Saved host configuration"). To pass it explicitly, use `ww.exe --native-sandbox-config C:\Reviewed\native.json --workspace
C:\werkWorker\coding-workspace`. The SDK equivalent is
`NativeSandboxConfig { windows_process_tree: Some(WindowsProcessTreeConfig {
provisioning: manifest_path }), ..Default::default() }`. Only the trusted host
chooses this field. The profile requires workspace write authority; there is no
read-only downgrade.

`--process-limits C:\Reviewed\process-limits.json` selects the finite limits:

```json
{
  "timeout_ms": 300000,
  "output_bytes": 1048576,
  "memory_bytes": 8589934592,
  "cpu_seconds": 600,
  "processes": 64,
  "browser_processes": 512
}
```

The process ceiling gates the trusted runner and the payload's own processes.
The limit does not refuse the console hosts (`conhost.exe`, including those the system starts
for console children and the payload tree's own hidden console), which are still included in
the Job's `ActiveProcesses` accounting; they are full Job members: they are under the memory, CPU-time and UI limits and
die with the Job (kill-on-close). Each console adds at most one host, so the live
members are at most twice the limit. The smallest valid limit is three (the runner
and the payload root). Leave headroom for Cargo, which runs rustc and the linker
in parallel; 64 is a reasonable start. At exactly three the host binds the
payload root, while it is still suspended, to a one-process leaf Job (verified before the
payload is resumed), which refuses further programs. This is a resource limit, not a
confinement boundary: the system-started console host is exempt from the creation gate, not from the
accounting. Measured by the live cell `console-exemption` (Windows 11 26200, limit 3): every process
creation the payload attempted (`conhost.exe` directly, copies and renamed images, ConPTY) failed
with error 1816, so the exemption is not granted by image name, bytes or path to a process the
payload creates itself; larger limits and the kernel's internal criterion were not measured (details
in [security](security.md)). Any process that did escape the gate would still run with the same token,
AppContainer, Job (memory, CPU time, UI limits, kill-on-close) and WFP filters. The one-process
Job is created, bound and verified by the host; the runner cannot observe it. The runner sets no child-process restriction
at any limit, because that restriction also blocks the start of the payload's own console host
(the payload died with `0xC0000142`).
Memory and user CPU time are aggregate Job limits. The full backend descriptor,
manifest digest, account, runtime roots, environment and effective limits are
part of the approval hash and are rechecked before dispatch. `process.run`,
`process.start`, `process.status` and `process.cancel` use the same profile.

`ww sandbox doctor` with the same configuration validates the provisioned state
and starts `cmd.exe /c exit 0` through the complete path.

By default the doctor prints a short summary (`--verbose` adds the account and
container identifiers; `--json` prints the full report). It also reports whether
an unfinished-run receipt `incomplete-run.json` exists next to the manifest. The
receipt exists for the whole duration of every run (it is written before the first
process starts and removed only when cleanup is confirmed), so the doctor and
`ww sandbox status` tell the two cases apart by asking whether a run is active right
now: with an active run the receipt is reported as expected ("present (a sandbox run
is active right now; it is removed when the run ends)") and no recovery is suggested;
without one it blocks new runs until the provisioning is removed with
`ww-windows-provision --deprovision <root>` and created again; when that cannot be
told, the receipt is reported with the advice to wait for a possibly active run
first. The probe is read-only: it never takes the invocation lock (it tries to read the
first byte of `invocation.lock`, which Windows refuses while a launch or session holds
its exclusive range lock), so it cannot make a launch, attach or detach fail or wait.
The JSON reports (`ww sandbox status --json`, and `ww sandbox doctor --json`
as an added top-level key) carry `run_active`: `true`, `false` or `null` (cannot be told,
or no provisioning). The summary exits with status 3 when process tools are
unavailable.

## Verification

Unit tests cover token construction, the bcrypt root cause, Job nesting and
deprovision safety; they need no provisioning:

```powershell
cargo test --lib -- restricted_token_tests windows_process_tree windows_provision
```

The end-to-end check needs a provision and runs as the normal host user. It
generates a crate in the workspace and runs `cargo test --offline` through the
real CLI. The crate's tests start a `cmd.exe` grandchild, write inside the
workspace, and must fail to write outside it or open TCP connections. Everything
it creates is removed afterwards:

```powershell
cargo build --bins
python scripts/windows-tree-e2e.py
python scripts/windows-tree-e2e.py --manifest C:\werkWorker\coding-runtime\provisioning.json
```

Without `--manifest` the script uses the saved host configuration and starts `ww`
without sandbox flags. It also asserts the run receipt of the Cargo run: backend
`windows-account-job-tree`, exit class `zero`, at least three processes, cleanup
confirmed.

The native integration suite `tests/windows_process_tree.rs` and
`scripts/validate-windows-process-tree.py` exercise further cases (timeout,
cancellation, dropped caller, abrupt host death, DNS and network witnesses).
`scripts/test-windows-process-tree.ps1` automates package build, fresh install,
provisioning and both stages; it requires an elevated token in the intended
interactive session and runs the tests as the same user's Medium token.

### Continuous integration

A hosted runner is an elevated Windows Server image without a provisioned sandbox, so it can
never run the native acceptance. Pull requests and pushes instead run these checks in the
`native (windows-2022, ...)` job: the helper binaries `ww-windows-provision` and
`ww-windows-runner` link; `cargo test --test windows_process_tree` links the acceptance target
with all its ignored cells and runs the cells that need no provisioning (a missing or malformed
manifest never falls back to single-process mode, the loopback-only DNS control, the registry
control; the acceptance test itself reports `NOT RUN` without a manifest); and
`python -m unittest discover -s scripts/tests` covers the validator and parses the PowerShell
scripts. The full native acceptance is the `windows-process-tree` job, which runs only through
`workflow_dispatch` with `windows11_acceptance` enabled, on the dedicated runner labelled
`werkworker-windows11-psec-x64` (Windows 11 x64, an ordinary unelevated interactive user, a
sandbox set up with `ww sandbox setup`). It runs `scripts/run-native-suite.ps1` against the
`provisioning.json` named by the repository variable `WINDOWS_TREE_SUITE_MANIFEST` and uploads
the result file. Because the suite ends with the host-death cell, that sandbox needs
`ww sandbox remove` and `ww sandbox setup` before the next run.

### Running the native suite on a self-hosted runner

`scripts/run-native-suite.ps1` runs the same suite (timeout, cancellation, abort,
host crash and restart, process and console budget, resource limits, DNS and
network witnesses, offline Cargo) against an **existing** provisioning, from a
normal non-elevated terminal, with no UAC prompt, no provisioning and no push:

```powershell
pwsh scripts\run-native-suite.ps1 -Manifest C:\werkWorker\runtime\provisioning.json `
    -ResultFile D:\runner\results\native-suite.json
```

The runner machine needs the Rust toolchain (cargo on `PATH`), Python, a Windows 11
x64 host and an assigned non-loopback IPv4 address (`-BindAddress`, default: the
first adapter address). Provision the sandbox once, as the runner's user, with
`ww sandbox setup`; schedule the command with the runner's own scheduler or job. The
sandbox needs an interactive session of that user: a Task Scheduler task must use
"Run only when user is logged on" (session 0, "run whether user is logged on or not",
is refused). Preconditions: no werkWorker session of that user is open (it holds the
sandbox), `ww sandbox review` lists nothing, and ideally the provisioning has no attached
folders. The script is not read-only towards the host: like every launch it scans every
attached folder, protects new repository metadata the user created there and writes the
scan marker and findings in the provisioning folder. The script exits with 1 unless every
test and every acceptance check passed.

The result file (never overwritten) is JSON with `schema`, `ww_version`,
`started_utc`, `status` (`PASS`, `FAIL`, `INFRASTRUCTURE_BLOCKED`, `ERROR`),
`passed`, `exit_codes`, `duration_seconds`, `tests` (name and `ok`/`FAILED`/`ignored`
for each libtest case, including cases that print output), `totals` (passed, failed,
ignored), `missing_acceptance_evidence` (the validator's own list of acceptance
markers that did not appear) and `temp_removed`. It holds no command output and no
content, so it is safe to publish as a badge or report.
Per-test durations are not available on stable libtest; the total is. Evidence and
the private Cargo target directory live in one directory under `%TEMP%` that the
script removes at the end, also after a failure.

The write-surface audit (`ww sandbox doctor --audit`, see
[security](security.md#measured-write-surface)) can be run on the same machine and
saved next to the result with `--out`.

## Cleanup and interrupted-host recovery

The trusted supervisor owns the Job, its handles, the workspace lease and the
provisioning lock until every process in its retained ledger is signaled, the
Job is empty, and the private desktop and window station are closed. A
host-only completion-port monitor retains each discovered process object.
`ActiveProcesses == 0` alone is not treated as completion. Kill-on-close handles
abrupt host death; neither launcher nor payload inherits a Job handle or
breakaway authority.

Before the first process is created, the host flushes a protected
`incomplete-run.json` receipt. Only confirmed cleanup removes it, so after a
host crash further tool calls fail with `cleanup_required` instead of reusing a
workspace whose cleanup is uncertain. The receipt therefore exists while a run is
active too; `ww sandbox status` and `doctor` report it as a crash only when no run is
active (they say so, without the remove-and-setup advice, while one is).
Inside a werkWorker session whose own background process (`process.start`) is still running,
further sandboxed tool calls fail with `background_process_active` (wait for it with
`process.wait`, check `process.status`, or stop it with `process.cancel`), not with
`cleanup_required`: only a receipt this session does not hold open is a crash. `ww sandbox
remove` (and the elevated `--deprovision`) take the invocation lock before they change
anything and are refused with `sandbox_busy` while a run is active, before the administrator
prompt and again in the elevated step; the lock is released before the runtime folder is deleted. A damaged lock
path never blocks the removal: a missing file, a folder or a link/reparse point there (checked
without following it) counts as not held and is removed with the runtime folder; only a lock
file that exists but cannot be opened is refused (`invocation_lock_denied`, checked before the
prompt, naming the file and the fix). Attach, detach and launches still refuse an unusable lock
(`invocation_lock_unusable`). Stop all hosts, verify that no process of
the account remains, and use `--deprovision` plus a new provision if the
original state cannot be restored. Workspace and private temp keep their build
outputs and caches until removed.

## Offline builds and dependencies

The sandbox has no network. The host therefore sets `CARGO_NET_OFFLINE=true` in the
payload environment of every launch (the runner accepts the key only with exactly
that value and requires it; it is not a provisionable toolchain key, so neither the
manifest nor the caller can change it). Cargo then fails at once with its offline
messages. When a failed `process.run` shows them on stderr, the tool result carries
`hint = "dependencies_missing_offline"`, shown as "Dependencies not downloaded", with
the next step "Run `ww sandbox fetch` in this project folder, then run the command
again."
Cargo runs with the private `CARGO_HOME` (`{temp}\cargo`), not the user's one; a plain
`cargo fetch` in the user's terminal fills the user's own cache, which the sandbox never
reads. The load step is `ww sandbox fetch [--workspace DIR] [--dry-run] [--yes]`
("load outside, build offline"). It runs as the host user, needs no elevation, and
gives these guarantees:

- **Target.** The folder must be the provisioned workspace or a verified attachment
  (the launch-time verification is reused). The cache is the manifest's `CARGO_HOME`,
  which must be exactly `{private_temp}\cargo`. No reparse point may exist on the way
  from the cache up to the sandbox profile root (the parent of `AppData`), on the private
  temp or the cache itself, or anywhere inside the cache (the sandbox account could have
  planted a junction to redirect the host user's writes). `ww data purge --kind
  sandbox-cargo-cache` applies the same ancestor check.
- **crates.io only.** `Cargo.lock` is required; `cargo fetch --locked` never resolves.
  Every package source must be crates.io (`registry+https://github.com/rust-lang/crates.io-index`
  or `sparse+https://index.crates.io/`) or a path dependency. All git dependencies are
  refused for now ("git dependencies are not supported by `ww sandbox fetch` yet; vendor
  them or use path dependencies"), as are alternative registries, ssh, http and file URLs.
  Every copied `Cargo.toml` is walked completely: any `git`, `registry` or `registry-index`
  key in `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, `[target.*.*]`,
  `[workspace.dependencies]`, `[patch]` or `[replace]` (inline or sub-table, renamed or
  not) is refused, and `[patch]` may only target crates.io. The manifests and the lock
  must agree: each workspace package needs a lock entry that names all its required
  dependencies and nothing it no longer declares, so `--locked` has nothing to resolve
  beyond crates.io. Path dependencies, `package.workspace` and members outside the
  workspace, and `.cargo` names in manifest paths are refused.
- **Only manifests leave the project, read once.** After the invocation lock is held,
  `Cargo.lock` and each `Cargo.toml` are read once into memory, validated, and exactly
  those bytes are written into a fresh `ww-fetch-<uuid>` folder in `%LOCALAPPDATA%\werkWorker\fetch`, plus empty stubs
  for the targets cargo looks for. Never copied: sources, `build.rs`, `.cargo`, anything
  else. The fetch folder must have no `.cargo\config(.toml)`, `rust-toolchain(.toml)`
  or `Cargo.toml` in any ancestor (otherwise the command refuses). The fetch root is not
  TEMP (other tools and accounts may hold write access there): `ww` creates
  `%LOCALAPPDATA%\werkWorker\fetch` itself with a protected security descriptor (owner and
  full control for the host user, SYSTEM; nothing inherited) at creation time, verifies it on
  every run and re-creates it if it drifted or became a link. Each run's `ww-fetch-<uuid>`
  folder and its `ws`, `home` and `cargo-home` children are verified host-only. Folders older
  than 24 hours (a crashed run) are removed at the next run; `ww data list --kind fetch-work`
  shows leftovers, `ww data purge --kind fetch-work --all` and `ww uninstall` remove them.
- **No project code, no foreign settings.** The cargo binary must be the real toolchain
  `cargo.exe` inside a provisioned toolchain root (never a rustup proxy such as
  `~\.cargo\bin`). It runs `cargo fetch --locked` as the host user in the copy with a
  scrubbed environment: no `CARGO_*`, `RUSTC_WRAPPER`, `RUSTFLAGS` or git variables from the
  user environment; `CARGO_NET_GIT_FETCH_WITH_CLI=false`, `GIT_TERMINAL_PROMPT=0`,
  `GIT_CONFIG_NOSYSTEM`, and `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`,
  `PROGRAMDATA` and `ALLUSERSPROFILE` pointing at an empty folder. Only Windows basics and
  proxy and certificate variables pass through. A timeout and bounded output apply;
  format and bidirectional control characters are removed from output shown to you.
- **cargo never writes into the sandbox-writable cache.** `CARGO_HOME` is a host-only
  staging folder in the temporary directory (protected DACL: only the host user and
  SYSTEM, verified, no sandbox SID). After cargo exits, the staging tree is scanned: no
  reparse points, no `config`, `config.toml`, `credentials*`, nothing except
  `registry/{cache,index,src}` (cargo's own lock files are skipped). Only then is it
  copied file by file into the sandbox cache: directories are created or reused only when
  they are plain folders, files are created fresh, and any link in the destination
  aborts the copy. The staging folder is deleted. If the cache holds `config`,
  `config.toml`, `credentials` or `credentials.toml` (the sandbox could have written
  one), the command refuses and offers to remove it after confirmation (`--yes` confirms).
- **Cleanup and receipt.** The temporary folder is deleted on success and failure. The
  report shows crates downloaded and the cache size. A content-free receipt
  `fetch-receipt.json` (counts only) is written next to the manifest, created new and
  renamed, only if that folder is a plain folder whose access list names only the host
  user, SYSTEM and administrators; otherwise a note says it was not written.
- **No parallel use.** `ww sandbox fetch` holds the provisioning's invocation lock and
  also requires confirmed cleanup (no crash receipt): it refuses while a sandbox run is
  active or an earlier run did not finish cleanly.

`--dry-run` performs every check and prints the plan (sources, copy set, hosts,
settings found) without creating or changing anything. The cache is listed by
`ww data list` as `sandbox-cargo-cache`; `ww data purge --kind sandbox-cargo-cache --all`
empties it without deprovisioning and refuses while a run is active.

What `cargo fetch` needs from the manifests alone: `Cargo.lock` and each `Cargo.toml`
are enough, except that cargo refuses to load a package without a target. A stub
`src/lib.rs` (unless `[lib]` names a path) and, for `[[bin]]`, `[[example]]`,
`[[test]]` and `[[bench]]` entries without an explicit `path`, a stub at the default
location (`src/bin/<name>.rs`, `examples/<name>.rs`, ...) are therefore created. Explicit
`path` targets and explicit `build` scripts need no file. A project's own
`.cargo\config.toml` is deliberately ignored.

The reference architecture is the OpenAI Codex Windows sandbox:
[trusted account runner](https://github.com/openai/codex/blob/95dcd1e8378021080bf380e42587ef891f611897/codex-rs/windows-sandbox-rs/src/elevated/runner_client.rs),
[account-scoped WFP setup](https://github.com/openai/codex/blob/95dcd1e8378021080bf380e42587ef891f611897/codex-rs/windows-sandbox-rs/src/wfp.rs),
[design write-up](https://openai.com/index/building-codex-windows-sandbox/).

## Network for approved hosts (optional)

A provisioning has no network. `ww sandbox setup --network` (or the checkbox "Allow network for
approved hosts (git, pip) through a local proxy" in the wizard, key `n` on the Continue row)
adds one opt-in capability on top of the seven blocks: the payload may reach a **local proxy of
the host** on a fixed loopback port range, and through it only hosts you approved by exact name.
The payload stays a zero-capability AppContainer; nothing grants it `internetClient`. Cargo does
not use this path (it stays offline, see above); the proxy is for tools with their own TLS stack
(Git for Windows with the OpenSSL backend, `pip`).

Existing provisionings are not changed in place: without the option they keep exactly the seven blocks and
no network (provisionings of versions before schema 8 must be re-created, see "What the filters match"). Turning the option on needs a new provisioning (`ww sandbox remove`, then
`ww sandbox setup --network`; one administrator prompt each).

### Request fields

`ww-windows-provision --request` accepts two more optional fields; both or neither:

```json
"network_proxy_ports": { "start": 47820, "end": 47829 },
"network_ca_bundle": "C:\\Program Files\\Git\\mingw64\\etc\\ssl\\certs\\ca-bundle.crt"
```

The range must lie inside 1024-65535, `start <= end`, at most 16 ports. `ww sandbox setup
--network [--network-ports START-END] [--ca-bundle FILE]` builds them (default 47820-47829; the
bundle of Git for Windows in Program Files is found automatically, anything else needs
`--ca-bundle`). The CA bundle is the trust anchor for everything the sandbox fetches, so it is
checked before anything is created (plain `CERTIFICATE` PEM blocks only, at most 1 MiB, no keys
or stray text) and the preview shows its path, certificate count and SHA-256.

### What is installed

In the same persistent sublayer and transaction as the seven blocks, four PERMIT filters and two
listen BLOCK filters for the sandbox account only (`ALE_USER_ID` security descriptor, as in the
blocks). The permits have an explicit `FWP_UINT64` weight in the top of weight range 15, above the
blocks (`FWP_UINT8` 15):

| Layer | Action | Conditions (all for the sandbox account) | Why |
| --- | --- | --- | --- |
| `ALE_AUTH_CONNECT_V4` / `_V6` | PERMIT | TCP, remote address `127.0.0.1` / `::1`, remote port in the range | the connect to the proxy |
| `ALE_RESOURCE_ASSIGNMENT_V4` / `_V6` | PERMIT | the account alone (no protocol, no local port) | connecting binds an implicit local port, which the existing block would deny; the bind is classified with the already chosen port, so no narrower condition matches (see below) |
| `ALE_AUTH_LISTEN_V4` / `_V6` | **BLOCK** (weight 15, like the other blocks) | the account | nothing else blocks listening; with this the sandbox cannot accept connections at all |

There is **no `ALE_AUTH_RECV_ACCEPT` permit**: the replies of an outbound TCP connection belong
to its ALE flow, and the proxy's accept is the host's, not the account's. Without a receive
permit nothing can reach a socket of the account, whoever sources from a range port (the
default range is outside the dynamic range, but another account with the same range could still
try). The startup probe confirms that the proxy is reachable without it; if it is not, the probe
fails and the run does not start (`network_unavailable`) rather than widening the filters. The resource assignment
permit matches the account alone: schema 9 narrowed it to TCP and local port 0, and the live test
showed that such a permit never matches (every bind, hence every connect, failed with 10013), so
schema 10 drops both conditions. Accepted residual: during a run the payload can bind TCP/UDP
sockets to local ports; it still cannot listen, accept inbound or connect anywhere but loopback
inside the proxy range, and the range ports are held by the run before launch, so the worst
effect is occupying a free host port for at most the run's lifetime. Provisionings of schema 9
are refused at launch, doctor, status, audit and attach with `sandbox_reprovision_required`
(`ww sandbox remove`, detach folders first, then `ww sandbox setup --network`); removal still
recognises their old permit definition by exact match. Schema 11 has exactly the filters of
schema 10; it exists because the probe copy in the network tree changed (UDP decoys with a
per-run token, DNS-answer check for external UDP; the old probe reads blocked UDP as a leak and
cannot parse the new arguments). Provisionings of schema 10 are therefore refused the same way
and must be re-created; removal and detaching accept them (account-only assign permits, like 11). The listen blocks are recorded in the manifest like
the permits (`permit_filter_keys` lists all six filters), verified at launch and removed by
`--deprovision`; they belong to provisionings with the network option only, so older manifests
keep verifying with the filters they recorded.

The RPC layer stays blocked (names are resolved by the host, never in the sandbox). A loopback
exemption for the provisioning's AppContainer package SID is added with
`NetworkIsolationSetAppContainerConfig`. Because that API writes the whole list, the current list
is read first and only this SID is added (or later removed); the list is re-read afterwards and
the call fails if anything else changed. The SID goes in only after the filters are committed; a
failure in between leaves a recoverable state (`--deprovision` removes the exemption only if it
is listed).

The layer choice (in particular whether the exemption is enough without `internetClient`)
follows from the documentation and is confirmed by the startup probe and the live test, not by
this document. The resource assignment permit was corrected by the live test (see above).

The manifest becomes schema 18 (15 before the git proxy-authentication entry was added, 16 before the single-process mode was fixed) and gains `network_proxy` (ports, the six filter keys (four permits, two listen blocks),
`loopback_exempt`, the network tree, the CA bundle hash). Without the option the manifest is
schema 17. Schemas 5 to 7 belong to filters that did not match the AppContainer payload; they are
refused at launch (`sandbox_reprovision_required`) and only readable for removal and detaching.

Schemas 12 to 18 have exactly the filters of schemas 8 and 11 (13, 15, 16 and 18: those of 10 and 11, account-only
assign permits). They exist because the sandbox runner (copied into the provisioning at setup)
learned to pass the payload's git settings (`GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` /
`GIT_CONFIG_VALUE_n`: no credential helper, `safe.directory` for the attached folder, OpenSSL for
the network option, see "Git in an attached folder" below): a runner of schema 8 or 11 rejects
those keys. Provisionings of schema 8 and 11 are therefore refused at launch, doctor, status,
audit and attach with `sandbox_reprovision_required` ("set up by an older version whose sandbox
runner cannot pass git settings (git in attached folders fails)"); the next step is
`ww sandbox remove` (it detaches attached folders itself), then `ww sandbox setup` (with `--network` if
it had the network option) and attach the folders again. Schemas 12 and 13 were the first with the git settings; schemas 14, 15 and
16 add a runner that sets `SEM_NOGPFAULTERRORBOX` for the payload (a crash opens no error dialog
on the user's desktop, see [security](security.md)) and gives the payload tree its own hidden
console on the private desktop (console programs started without redirection work and their
output is captured; the console host is a Job member that the process limit does not refuse, see "Payload console" in
[security](security.md)). Provisionings of schema 12 and 13 are refused
the same way ("whose sandbox runner lets a crashing program open an error dialog on your
desktop") and must be re-created. Schema 15 (network, runner without `http.proxyAuthMethod`) is refused the same way (it would fail every run with the network option) and must be re-created: `ww sandbox remove`, then `ww sandbox setup --network`.
Schemas 17 and 18 add the single-process fix: the runner of schemas 14 and 16 gave the payload the
child-process restriction at the smallest process limit (three), and that restriction also blocked
the start of the payload's own console host, so every program run at that limit died in DLL
initialisation (`0xC0000142`). The runner of schemas 17 and 18 sets no child-process restriction at
any limit; at limit three the host's one-process leaf Job (verified before the payload is resumed)
refuses every child. Provisionings of schema 14 and 16 are refused the same way ("whose sandbox
runner cannot start a program with the single-process limit (its child-process restriction blocked
the program's console host)"); re-create them with `ww sandbox remove`, then `ww sandbox setup`
(`--network` if it had the network option) and attach the folders again. Removal and detaching accept 8, 11, 12, 13, 14, 15, 16, 17 and 18 (and the
older removable schemas) with exact filter matching; cross combinations are rejected as before. A
provisioning is never upgraded in place.

The **network tree** is `toolchains\net\` inside the runtime folder: `ca-bundle.crt` (the copied
bundle) and `ww-net-probe.exe` (a copy of the runner, used as the network probe). It is listed
as the last toolchain root, so it has the same read-only ACL and is pinned like any toolchain.

### Port range

The default range is **47820-47829**: below 49152, where Windows takes the source ports of
outgoing connections (so no ordinary connection can sit on a range port), and in a quiet part of
the registered ports, away from the usual developer-tool clusters (5000-9999, 10000-30000, the
Docker, Jupyter and debugger ports). `ww sandbox setup --network-ports` accepts only ranges below
49152. Setup warns when something already listens in the range, because the startup probe fails
while a foreign service holds a range port. A running proxy holds **every** range port on
`127.0.0.1` and `::1` with `SO_EXCLUSIVEADDRUSE`: no other process can bind the same loopback
address and port, not even with `SO_REUSEADDR`. (A foreign bind to a wildcard address, `0.0.0.0` or
`[::]`, can still succeed next to it, but the specific loopback listener wins the connections; at
launch such a wildcard listener makes the range count as taken anyway, see below.) The proxy's
other ports answer by accepting and dropping.

The filters permit the range for the sandbox at any time, also in runs without approved hosts.
Therefore **every** launch of a provisioning with the network option holds the whole range on
`127.0.0.1` and `::1` (exclusive) before the payload process is created and until its whole Job
has ended: the proxy does it in a networked run; otherwise a deny-all holder does (it accepts and
drops; concurrent runs in one host process share it). This also applies after a refused
start with approved hosts (`network_unavailable`, which now also covers a failed fence probe and a proxy that
could not bind) and for the doctor probe. If a range port cannot
be held because another program uses it (a wildcard listener on `0.0.0.0` or `[::]` counts), the
run is **refused** with `network_range_busy`, which names the port; find the program with
`netstat -ano | findstr :<port>` and stop it, or run `ww sandbox doctor`. A run never continues
silently "without network" in that case. If the end of a run cannot be confirmed
(`cleanup_failed`), the ports stay held until the host process exits. The sandbox also cannot
listen or accept (listen blocks, no receive permit) and cannot reach anything outside the range.

The holders refuse each other, which is intended: a networked run and another run of a provisioning
with an overlapping range, runs in different `ww` processes, and a run next to a second host process
all see the other's holder as a busy range port and are refused with `network_range_busy` until it
ends. Only concurrent runs inside one host process without a proxy share one deny-all holder. The
holder is made of plain listening sockets (no accept loop, no async runtime): connections to a held
port are never answered. The wildcard check at launch only binds (never listens), so it triggers no
firewall prompt and accepts no LAN connection. A holder, and the proxy of a networked run, belong
to the supervisor thread that owns the Job: they are released only after the whole Job has ended,
also when the caller gave up, and stay until the host exits when the end is unconfirmed or that
thread dies.

### Launch checks

Beside everything in "Launch checks", loading verifies the optional part independently: every
permit filter by key, layer, sublayer, flags, weight, action, name and conditions (account
descriptor, remote address, port range), the exemption entry, and the hashes of the CA bundle and
the probe. A mismatch does not break a launch that carries no approved hosts. A launch with approved hosts is refused
before the program starts with `network_unavailable` (a changed CA bundle copy: `sandbox_network_ca_missing`)
and says why in plain text (the range is still held, see above); `--net-off` starts `ww` without the hosts. The one
exception is a recorded permit filter that exists but differs from its definition: it stays active
in the system, so the launch is refused with `network_permit_changed` (next step: `ww sandbox
remove`, then `ww sandbox setup --network`). The user binding is unchanged.

### A networked run

The host starts the proxy only when the provisioning has the option **and** the effective allowlist yields at
least one approved host (the user host list, the hosts of the process and the session policy; see
[Network approvals](sandbox-commands.md#network-approvals)). When approved hosts exist on a provisioning without the
option, the run does not start: `network_unavailable` ("the sandbox was set up without the network option",
fix: `ww sandbox remove`, then `ww sandbox setup --network`). With the option, it then:

1. runs the **startup probe** once per host process and provisioning: the probe payload (the
   runner copy in the network tree, `--net-probe ...`) must find that external TCP, external UDP,
   private/LAN addresses (10/8, 172.16/12, 192.168/16, 169.254.169.254), the host's own
   non-loopback address and decoy listeners of the host on `127.0.0.1` and `::1` outside the range
   all fail, that the sandbox cannot listen on any port, that no other range port answers like a
   proxy, and that the proxy port answers. The host counts connections its own decoy listeners
   see, and starts the probe proxy with all range ports reserved, so a foreign service on a range
   port fails the probe. (A listen test in which the host dials from an in-range source port is
   not needed: the sandbox cannot listen at all, so there is nothing to dial.) On any failure (or
   if the probe cannot run) the run does not start (range still held): it fails with `network_unavailable`
   and says in plain words that the fence check failed or could not run. Only a real verdict (a parsed and
   evaluated report) is remembered until the host restarts; a cancel, or a probe that could not run, is not
   remembered and the next run checks again. A probe whose cleanup cannot be confirmed fails the run with
   `cleanup_failed` and engages the cleanup gate (the range stays held);
2. starts the N1 proxy on the first free port of the range, bound to loopback, with a fresh 256-bit
   token and the approved hosts, and reserves the other range ports so no other local process can
   take one the filters permit (if the range is busy, no proxy starts and the launch is refused as above);
3. gives the payload these variables, set by the host only (the runner accepts exactly this key
   set, all or none, and checks every value again):

| Variable | Value |
| --- | --- |
| `HTTPS_PROXY`, `HTTP_PROXY`, `PIP_PROXY` | `http://run:<token>@127.0.0.1:<port>` (loopback only, 64 hex digits token, port 1024+; names are upper case because Windows folds case) |
| `NO_PROXY` | empty: no host bypasses the proxy (the only variable allowed to be empty) |
| `GIT_SSL_CAINFO`, `PIP_CERT`, `SSL_CERT_FILE` | the CA bundle in the read-only network tree |
| `GIT_CEILING_DIRECTORIES` | the parent of the workspace in the ordinary spelling (`C:\...`, never `\\?\C:\...`, which git does not match; the host checks that it names the same folder, and both sides refuse a `\\` spelling); git never probes folders the account cannot read |
| `GIT_TERMINAL_PROMPT=0` | no prompts |
| `GIT_CONFIG_*` | the git settings list every run gets (below); with the network option it ends in `http.sslBackend=openssl` (Schannel fails under the restricted token) and `http.proxyAuthMethod=basic` (curl would otherwise first send a request without proxy credentials, which the proxy rightly answers with 407 and counts as a denied connection) |
| `PIP_DISABLE_PIP_VERSION_CHECK=1` | no self-check traffic |

   The CA bundle lives in the read-only network tree rather than in the private temp (which the
   payload can write) so a run cannot swap its trust store; the host validates the path against
   the manifest, the runner against the expected shape;
4. stops the proxy when the run ends, whatever the outcome.

### Git and Python in the sandbox

`ww sandbox setup --network` copies Git for Windows and Python (pip) into the sandbox as extra
read-only toolchain trees and puts them on `PATH` (the environment allowlist is unchanged; the
provisioner checks every `PATH` part against the roots). Both are auto-detected and shown in the
preview; `--with-git` / `--with-python` make a missing tool an error, `--no-git` / `--no-python`
leave it out. Git is looked for in `Program Files\Git`, Python as `Python3*` in
`%LOCALAPPDATA%\Programs\Python` or Program Files (newest wins).

- **Git** (measured here: 410 MB, 9,626 files in `C:\Program Files\Git`, the `ucrt64` layout):
  copied narrowly without headers, libraries, documentation, licences, man pages, locales and
  `usr\share`, about 310 MB. The in-place reuse of an installed tree was tried first and
  refused: `C:\Program Files\Git\etc\hosts` is not owned by a machine principal, so the
  installed-toolchain admission fails (the per-launch cost of a copy is only the directory pins).
- **Python** (a user install, so always copied): about 60 MB without documentation, headers, Tk,
  tools, console stubs, the test suite and everything in `site-packages` except pip, setuptools,
  wheel and pkg_resources (this machine's `site-packages` alone is 5 GB). Use `python -m pip`.
- Setup refuses a tool tree that contains a link (junction or symlink), because the provisioner
  never copies one.

The payload token's default DACL already grants the account, the package and the write group
(a restricting SID), which anonymous pipes need (finding of N0a); nothing was changed there.

### Git in an attached folder

Two things made git unusable inside an attached folder (live test of the schema 11 sandbox):

- **Parent folders.** Git's `safe_create_leading_directories` stats every component of the
  absolute path it is about to create, so `git init` and `git clone` fail with "unable to create
  directory" when one component is unreadable. The sandbox could stat the attached folder but not
  its parents (`C:\Temp` has no entry for the AppContainer package; `C:\Users\<host>` has none for
  the sandbox account). `ww sandbox attach` therefore adds, to every directory strictly between the
  volume root and the attached folder, one explicit, non-inheritable entry with exactly
  `FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE` (read attributes and pass through: no listing,
  no file content, no permission reading), only for the sandbox principal that lacks it there (the
  package, and the account where its real group memberships give it nothing). The volume root is
  never touched. The entries are shown in the attach preview before the administrator prompt
  ("Parent folders"), recorded in the attach journal (`ancestor_grants`: path, file identity, SIDs)
  before they are written, and removed by `ww sandbox detach` (and by `ww sandbox remove`)
  unless another attachment of the same provisioning still records the same parent and SID. A
  parent that vanished or was replaced is reported, and a replaced one is never changed. Journals
  written before this change have no such field and detach as before; re-attach the folder to get
  the entries.
- **Dubious ownership and the credential helper.** The host builds one
  `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_n` / `GIT_CONFIG_VALUE_n` list for every tree run:
  `credential.helper` = empty (resets the helper list; the copied Git's system config would
  otherwise start `git credential-manager`, an msys shell that cannot run in the sandbox), for an
  attached workspace `safe.directory` = the folder (forward slashes, no trailing slash) and the
  same with `/*` (repositories below it), and with the network option `http.sslBackend=openssl`
  followed by `http.proxyAuthMethod=basic`.
  Never `*`, never another folder, never a config file. The runner accepts exactly this shape and
  nothing else (schema 17, or 18 with the network option; the `http.proxyAuthMethod` entry made
  schema 15 obsolete). `.git` stays write-denied for the sandbox; `safe.directory`
  only lets git read it.
- **Ordinary path spelling.** The host resolves the program, the working directory and
  `GIT_CEILING_DIRECTORIES` to their canonical form first; the program and the working directory
  are checked against every allowed root on that form. Only then does it pass the ordinary
  spelling (`C:\...`) instead of `\\?\C:\...`, and only if that spelling resolves back to the
  same path. Otherwise the program and the working directory are refused with `path_denied`; for
  the ceiling (which has no allowed-root check of its own) a run with approved hosts
  does not start (`network_unavailable`). A `\\?\` program
  path made `cmd.exe` set `COMSPEC` to that spelling, so every `cmd /c` pipe failed with "path not
  found", and programs that read their own module path saw it too. The program keeps the
  `\\?\` spelling only when the ordinary one would not fit `MAX_PATH` (the launch would fail
  otherwise); `cmd` then still derives a `\\?\` COMSPEC. The runner needs no change for the
  program path (it still requires an absolute `.exe`); the git config and ceiling checks did change,
  which is why the network schema became 16 at that time (see "What the filters match" for the current schemas 17 and 18).
- **Known limitations of cmd inside the sandbox.** `dir` and `vol` print "Access is denied" and
  list nothing. Observed, not proven: they query the volume information of the drive root, which
  the zero-capability AppContainer cannot open, and nothing is granted on a drive root for it.
  Use `git ls-files`, Git's `ls`, or the agent's file tools. `PATH` holds only the toolchain roots
  (not System32), so System32 tools such as `where` or `findstr` are not found by name inside
  `cmd`; a bare program name given to `ww` itself still resolves in System32 as before.

msys shells (`sh`, `bash`) still do not run in the sandbox (an AppContainer may not create objects
in the global namespace); that is a limit of the sandbox, not something these settings change.

### Receipt, approvals, doctor

`data.sandbox_receipt` gets an optional `network: {allowed_connections, denied_connections}`
(counts only; schema stays 1). The console line reads `network: N allowed · M denied hosts`. The
refused host names are untrusted text from the sandboxed process: they are kept in memory
(`runtime::network_notes`), referenced from the tool result by an opaque id only, sanitized and
shown below the receipt on this machine, never in metrics, the model's result or a stored
session. Approve a host for every project with `ww sandbox net allow --global <host[:port]>`, or for one
process with `--net-allow <host[:port]>` (details in [sandbox-commands.md](sandbox-commands.md#network-approvals)). The approval
boundary line and the doctor say "Network: only approved hosts through the local proxy (N hosts
approved)"; the approved sandbox description also carries `hosts_digest`, a digest of the exact host set,
so changing the approved hosts (not only their number) asks again.

### Removal

`--deprovision` verifies the six proxy filters like the blocks (nothing is deleted if one is
foreign), deletes them with the blocks in one transaction and then removes only this package SID
from the loopback exemption list. `--deprovision --dry-run` prints `network_permit_filters` and
`loopback_exemption_present`; the report prints `network_permit_filters_removed` and
`loopback_exemption_removed`. The user host list saved by `ww sandbox net allow --global` (the `ww data`
kind `network-hosts`, see [cleanup](cleanup.md#network-approvals)) is configuration of the user, not of the
sandbox, and is not removed with it; without the network option the sandbox cannot serve it, so every
process start that carries approved hosts fails with `network_unavailable` until the list is revoked or `ww`
is started with `--net-off`.

### Risks that remain

- The loopback exemption list is one system-wide list that the API only writes as a whole. Adding
  or removing the package SID reads the list, changes one entry, writes it and re-reads it, but a
  change made by another tool between the read and the write can be lost (and the re-read then
  reports the mismatch). Run setup and removal while no other tool edits loopback exemptions.
- Approved general-purpose hosts (for example github.com) remain possible exfiltration channels.
- Another process of the same user can connect to a range port while a run is active; the token
  protects the proxy, and the reservation prevents impersonating it.
- The exact behaviour of the filters on a real machine (exemption
  without `internetClient`, weights) is what the startup probe and the live test confirm.
