# Sandbox and observe commands

The [CLI reference](cli.md) is generated from the program and lists every command and option. This page holds the explanations that the option list cannot give: what `ww sandbox` and `ww observe` do, how the error text looks, and what the command line shows about protected paths. `ww` and `werk-worker` expose the same commands.

## sandbox setup, remove and status (Windows)

```text
ww sandbox setup  [--workspace DIR] [--yes] [--dry-run [--json]] [--network [--network-ports START-END] [--ca-bundle FILE] [--with-git|--no-git] [--with-python|--no-python]]
ww sandbox remove [--remove-workspace | --keep-workspace] [--keep-unrestorable-attachments] [--runtime DIR] [--yes] [--dry-run] [--json]
ww sandbox status [--json]
ww sandbox attach <FOLDER> [--deny-file FILE] [--yes] [--dry-run] [--json]
ww sandbox detach <FOLDER> [--yes] [--dry-run] [--json]
ww sandbox fetch  [--workspace DIR] [--dry-run] [--yes]
ww sandbox net allow --global (<HOST[:PORT]> | --preset <NAME>) [--yes]
ww sandbox net presets
ww sandbox net list
ww sandbox net revoke --global <HOST[:PORT]>
ww sandbox list   [--json]
```

`ww sandbox setup` finds the Rust toolchain (`rustc --print sysroot`), the Visual
Studio C++ tools (vswhere) and the Windows SDK, shows what will be created (local
account and group, user profile, seven network filters, runtime and workspace
folders, copy size), asks for confirmation (`--yes` skips the question) and then
starts `ww-windows-provision.exe` once through a single administrator (UAC) prompt.
Afterwards it saves the trusted host configuration
`%APPDATA%\werkworker\native-sandbox.json` and runs a self-check with the doctor.
`--workspace` names a new directory (default `%USERPROFILE%\werkworker-workspace`);
`--dry-run` prints the preview and a short request summary (trees and excluded paths) and changes
nothing; `--dry-run --json` prints the complete request. `remove`, `attach` and `detach` print a short
summary of the elevated step's result; `--json` prints its full JSON report instead, and with it the
preview, the question and the progress text go to stderr, so stdout carries only the JSON. Repeating
`attach` depends on the folder's recorded state. `attached`: accepted, the preview says "Already attached", the folder is not counted or changed, and only parent-folder entries that are missing now are retried (the preview names exactly those, or says that all are in place); `--deny-file` is refused for an attached folder before the administrator prompt (a repeated attach never changes its protections: detach and attach again to change them). `attaching` (an interrupted attach): counted, confirmed and completed like a new attach. `detaching`: refused before the administrator prompt (`attach_pending`; finish with `detach`). Recorded without a readable journal: refused before the prompt (`attach_journal_missing`). Not recorded but still carrying permission entries of the sandbox: refused (`attach_sandbox_entries`), already in the preview, before the administrator prompt; the message names the folder to detach: the folder itself (its own entries, or inherited ones no parent passes on, as after moving it out of an attached folder) or the parent folder that passes them on. A folder inside or around an attached one (or the workspace) is always refused with that reason, by `attach` and `detach` alike. `detach` of a folder whose attach journal is missing or unreadable removes every permission entry of the sandbox from the folder and everything in it (allow and deny of every kind, including object and conditional entries; links are never followed, but their own entries are removed too), then the parent-folder entries nobody else records, and only then drops the record; the original permissions cannot be restored and the report and preview say so (the Low integrity label and the folders attach created stay). If anything fails the record is kept. An unreadable journal is never deleted: it is kept in the provisioning root as `attachment-<id>.unreadable-<time>` (restore it from a backup first if you have one; a read error that may be temporary makes detach refuse and keep everything; `ww sandbox remove` deletes it with the rest). Parent-folder entries that cannot be removed keep the record, and the message gives the `icacls` command for exactly those folders (a parent another attachment's journal still records is never opened for writing, and a link or a file at a parent position is only noted). The same route serves a folder that is not recorded but carries sandbox entries of its own, only if it passes every location rule (workspace and attached folders included) and is not a recorded or journalled folder under another name (then it is refused, the journal and record are kept, and the message says to rename or move it back to the recorded path and detach or attach there). A recorded folder whose path no longer exists loses its journal and record only when it no longer exists anywhere on its volume (it is looked up by its identity, before the administrator prompt too); a folder that was moved, renamed or deleted to the Recycle Bin keeps them and the message names its current path, and one whose drive is not connected keeps them too (connect it and repeat, or `ww sandbox remove --keep-unrestorable-attachments` for a folder lost for good). An object with a permission entry whose kind cannot be read makes `detach` fail and keep the record; the message names it: delete it, or reset its permissions from an elevated terminal (`icacls "<path>" /reset /L`), and repeat (or, if neither is possible, `ww sandbox remove --keep-unrestorable-attachments`). `ww sandbox remove` handles such records the same way and does not ignore them; its preview and dry run name the route of each folder (permissions restored, or only the sandbox's entries removed). While a sandbox run is active, `attach`, `detach` and `remove` are refused with `sandbox_busy` before the administrator prompt. When any of these commands fails, `--json` or not, the error text goes to stderr, stdout stays empty and the exit code is 1 (3 when the sandbox is not set up, `sandbox_unavailable`). Without a
terminal and without `--yes` they fail before printing the preview. A workspace kept by
`ww sandbox remove` stays; the next `setup` needs it gone or another `--workspace` (`ww data list`
shows it as `sandbox-workspace`). On other
systems the command reports that it is not supported yet.

`remove --dry-run --json`, `attach --dry-run --json` and `detach --dry-run --json` print one JSON
document on stdout describing the plan (the human preview goes to stderr; nothing else reaches
stdout). Common keys: `action` (`remove`, `attach`, `detach`), `dry_run` (true), `runtime_root`,
`run_active` (`true` while a sandbox run is active, `false`, or `null` when that cannot be told),
`would_be_refused` (true when `run_active` is true: the real command would stop with
`sandbox_busy` until the run has finished), `provisioner` and `elevated_arguments` (the
elevated step). `attach` and `detach` add `folder`, `already_attached`, `state`, `directories`,
`files`, `links`, `large`, `deny` (`path`, `dir`, `secret`), `parent_folders`, `deny_file`,
`git_uncommitted_changes`, `warnings`, and the journal-less detach routes: `journal_less`
(`missing`, `unreadable`, `unrecorded` or `null`), `journal_missing`, `journal_unreadable`,
`journal_file` and `original_permissions_restorable`. `remove` adds `account`, `workspace`,
`remove_workspace`, `runtime_bytes`, `runtime_files`, `workspace_bytes`, `workspace_files`,
`networked`, `attached_folders`, `keep_unrestorable_attachments` and `settings_file`.
`ww sandbox status --json` has `crash_receipt_present` and `run_active`; the receipt exists while
a run is active, so it means a crash only when `run_active` is not `true`.

`ww sandbox setup --network` (or the checkbox "Allow network for approved hosts (git, pip)
through a local proxy" in the wizard) also sets up the optional network: four permit filters that
let the sandbox account reach 127.0.0.1 and ::1 over TCP on a fixed port range (default
47820-47829, below the dynamic range, at most 16 ports, `--network-ports`), two filters that
block listening, a loopback exemption for its app container,
a read-only CA bundle (`--ca-bundle`, default the Git for Windows bundle; the preview shows
its hash) and copies of Git for Windows and Python with pip when found (`--with-git`,
`--with-python`, `--no-git`, `--no-python`; the preview lists them with their size). Setup warns
when something already listens in the port range. Programs then reach only hosts you approve, by exact name, through the host's local
proxy; everything else stays blocked and cargo stays offline on Windows. It needs a fresh setup: run
`ww sandbox remove` first if a sandbox without the option exists. See
[Network for approved hosts](windows-process-tree-provisioning.md#network-for-approved-hosts-optional).

`ww sandbox net` works the same on every platform and needs no workspace and no durable folder
identity. Approved hosts are one model on macOS, Linux and Windows; it is described in
[Network approvals](#network-approvals) below.

`ww sandbox remove` reads that configuration, shows what will be removed and asks for
confirmation. The workspace is user data and is kept by default: after the removal
itself is confirmed, a separate question "Also delete the workspace ...? [y/N]"
(default No) decides. `--remove-workspace` opts in without the question,
`--keep-workspace` skips it, and `--yes` alone keeps the workspace. A kept workspace gets normal
user permissions back: every entry naming the sandbox principals is removed, of any kind and also on
links inside it (opened as themselves, never followed); an object that cannot be restored is named
in the warnings and the report then does not say the permissions were restored. It uses one
administrator prompt, shows the progress of the elevated step live (Ctrl-C only stops
waiting; the step keeps running, check it with `ww sandbox status`), prints the removal
report in plain words and deletes the configuration entry (the file when nothing else
is in it). While a sandbox run is active (a `ww run`, a sandboxed tool call of a session, or
`ww sandbox fetch`) the removal is refused with `sandbox_busy` before the prompt, and the
elevated step refuses the same way after taking the sandbox's invocation lock, before it
changes anything. A lock file that cannot be opened is named before the prompt
(`invocation_lock_denied`, with the fix); a missing lock, or a folder or link in its place,
never blocks the removal. If an attached folder cannot be detached, the sandbox is not removed: the
folders that could be detached stay detached, and the sandbox account is enabled again. `--dry-run` shows the plan and every refusal the real removal
would meet (`--dry-run --json`: `would_be_refused` and `refusal`) without elevating; the
elevated tool offers a stricter check with `ww-windows-provision --deprovision ROOT --dry-run`
(it lists the attached folders, those without a readable journal, and set-aside unreadable
journals).

`ww uninstall` refuses with `uninstall_provisioned` while the host file `native-sandbox.json` is present but untrusted, unreadable or invalid, and `ww data purge --kind host-config` protects that file: ww cannot tell then whether a sandbox provisioning still exists. The message gives the reason. Fix the file as the reason says, run `ww sandbox remove` if a sandbox is set up, then run `ww uninstall` again. See [Trusted files](security.md#trusted-files-in-the-configuration-folder).

`ww sandbox fetch` loads a project's dependencies into the sandbox's private cargo cache
(`{private temp}\cargo`), because builds in the sandbox run offline and the cache of your own
`cargo fetch` is never read there ("load outside, build offline"). It needs no administrator
rights. The project must be the sandbox workspace or a verified attached folder
(`--workspace`, default the current folder). `Cargo.lock` is required (`--locked`; nothing is
resolved) and every package must come from crates.io or be a path dependency; all git
dependencies are refused for now (vendor them or use path dependencies), as are alternative
registries, ssh, http and file sources, and any `git`, `registry` or `registry-index` key in
the manifests; the manifests must agree with the lock. All of this is checked before cargo starts. Only `Cargo.lock`
and the `Cargo.toml` files of workspace members and path dependencies (plus empty target
stubs) are copied into a fresh `ww-fetch-<id>` folder below `%LOCALAPPDATA%\werkWorker\fetch` (created
host-only by `ww`, never TEMP; listed as `fetch-work`, leftovers older than 24 hours are removed
automatically), which must have no `.cargo\config` or parent `Cargo.toml` in any ancestor; sources, `build.rs` and `.cargo` are never copied. The real toolchain
`cargo fetch --locked` runs there as your user with a cleaned environment and a timeout,
so no project code runs; it writes to a host-only staging folder, which is scanned (no
links, no configuration) and then copied into the cache file by file. A cargo configuration, credentials file or link found in the
cache (the sandbox could have written it) is refused; configuration files are removed after
confirmation (`--yes` confirms). `--dry-run` checks everything and prints the plan. Afterwards the
temporary folder is deleted, the downloaded counts and the cache size are shown, and a
counts-only receipt `fetch-receipt.json` is stored in the runtime folder. The same lock as
a sandbox run is held, so it refuses while a run is active. `ww data list` shows the cache
as `sandbox-cargo-cache`; `ww data purge --kind sandbox-cargo-cache --all` empties it
without deprovisioning (it also refuses while a run is active).

`ww sandbox status` is read-only and needs no administrator rights: provisioned yes
or no, account, runtime and workspace folders with sizes, the last change in the
workspace, an unfinished-run receipt, every attached folder with its state, and an
explanation with the next step when the sandbox belongs to another Windows sign-in
session. The receipt exists for the whole duration of every run, so status tells a run in
progress ("present (a sandbox run is active right now; it is removed when the run ends)", no
advice) from a crashed one (`PRESENT (blocks new runs)`, with `ww sandbox remove` and `setup`);
when it cannot tell, it says a run may still be active and to wait for it first. `--json` prints
the same facts, including `run_active`.

`ww sandbox attach <FOLDER>` uses an existing project folder instead of the fresh
workspace; `ww sandbox detach <FOLDER>` undoes it. Both show a review, ask once (`--yes`
skips the question; `--dry-run` only prints the plan), use a single administrator prompt
and show live progress in the same wizard as setup and removal (`--plain` keeps the text
flow). Attach checks the folder without administrator rights first (local NTFS drive, owned
by you, not your profile folder, AppData, `.ssh`, `.aws`, `.gnupg`, a browser profile, a
system folder or one of the sandbox's own folders), counts it, warns when the git working
tree has uncommitted changes, and asks for explicit confirmation above 100,000 files and
folders (above 1,000,000 it refuses). It only adds permissions; `--deny-file` extends the
protected paths with `write <path>` and `secret <file name>` lines. `ww sandbox setup
--existing-folder DIR` runs setup and then attach (two administrator prompts). `ww sandbox
list` and `ww data list --kind attachments` show each attached folder as attached,
partial, drift or journal pending; `ww data purge` never touches them. After every run the
folder is checked again; repository or editor metadata the sandbox made (a gitfile, a bare
repository, a link named `.git`) blocks further runs until you look at it: `ww sandbox review`
lists it (so does metadata a launch could not protect, for example an object of another
owner) and `ww sandbox review --accept-id <id>` retries the protection and clears one, or
names what is still in the way and what to do (`--accept <path>` also works, for scripts). `ww sandbox remove`
detaches every attached folder first and stops if one cannot be detached, unless
`--keep-unrestorable-attachments` is given (the report then names it). See
[Attaching an existing project folder](windows-process-tree-provisioning.md#attaching-an-existing-project-folder).

The host configuration is used when `--native-sandbox-config` or `--process-limits`
are not given and the current `--workspace` is the provisioned workspace; in any other
workspace the default single-process profile stays active (doctor says so and how to use
the tree profile). The flags still override it. It is trusted host input and follows the rule
of [Trusted files](security.md#trusted-files-in-the-configuration-folder): the file and every
folder from `%APPDATA%\werkworker` down to it are owned by the current user, Administrators or
SYSTEM, grant write access to nobody else, and are no link or other reparse point. Windows has no
automatic tightening: a failing access list is reported with the principal that can write.

## sandbox setup, remove and status (Linux)

```text
ww sandbox setup  [--toolchain DIR] [--yes] [--dry-run [--json]]
ww sandbox remove [--yes] [--dry-run] [--json]
ww sandbox status [--json]
```

On Linux these commands manage the opt-in process-tree profile (backend `bubblewrap-tree`: a
bubblewrap sandbox in a per-job systemd user scope with cgroup v2 limits and a read-only Rust
toolchain). The only persisted state is the entry `linux_process_tree.toolchain` in
`<config root>/werkworker/native-sandbox.json`. The config root is an absolute `$XDG_CONFIG_HOME`,
else `$HOME/.config` (see [Folders and environment variables](cleanup.md#folders-and-environment-variables)).

`setup` checks the toolchain (`bin/cargo` and `bin/rustc`, owned by you or root, not writable by
others) and the systemd user session, saves the entry and runs the doctor probe as a self-check.
`--toolchain` names the directory; without it the rustup default toolchain is proposed (read from
`$RUSTUP_HOME` or `~/.rustup`, rustup is not run) and saved only with `--yes`. If the file has no process limits, setup writes
coding limits (300 s, 8 GiB for the whole tree, 600 s CPU, 512 tasks); existing limits are kept
untouched.

**Folder fix.** The host file is trusted only when the folders from `<config root>/werkworker`
down to it pass the rule of [Trusted files](security.md#trusted-files-in-the-configuration-folder).
If a folder of that tree is yours and writable by group or others (umask 002), setup removes those
bits from the folders and reports it (also with `--dry-run`). Setup changes the mode of folders
only and never a file, because a file that others could write may hold their content. A loose
host file is refused. Another file under the folder that fails the rule (for example a `ui.json`
with mode 0664) is listed under "Files to check" with its reason and the advice: check the
content, then run `chmod go-w` on it, or delete it. A folder that is not yours, a link at a
folder, and a tree that cannot be inspected are refused (`invalid_sandbox_config`); a link at a
file is listed and its target is left alone. `--json` has `folder_fix`: `path`, `folders` (each
with `path`, `mode_before` and `mode_after`) and `files_to_check` (each with `path` and `reason`);
it is `null` when there is nothing to do.

`remove` deletes the entry (and the file and folder when nothing else
remains); saved process limits are removed only when they are exactly the ones setup wrote. `status` shows the profile, the toolchain and the session
check. Job scopes are transient, so nothing else is persisted. Approved hosts (see
[Network approvals](#network-approvals)) give a tree-profile run network only through the run's
host proxy. The default Linux profile has no network: a process start that carries approved hosts
fails there with `network_unavailable` before the program starts. Details:
[Linux process-tree profile](linux-process-tree.md).

## sandbox setup, remove and status (macOS)

```text
ww sandbox setup  [--toolchain DIR] [--developer-dir DIR] [--toolchain-dir DIR]... [--yes] [--dry-run [--json]]
ww sandbox remove [--yes] [--dry-run] [--json]
ww sandbox status [--json]
```

On macOS these commands manage the opt-in process-tree profile (backend `seatbelt-tree`: a
per-job helper, a Seatbelt profile that every descendant inherits and a fingerprint of the job's
processes). It needs a rustup toolchain (a Homebrew Rust does not work) and a developer directory
with a macOS SDK (Xcode or the Command Line Tools). The only persisted state is the host file
`<config root>/werkworker/native-sandbox.json` (the config root is an absolute `$XDG_CONFIG_HOME`,
else `$HOME/.config`):
the entry `macos_process_tree` (`toolchain`, `developer_dir`) and the two top-level acceptances
`macos_path_based_workspace` and `macos_system_task_access`, which setup writes together with it.

`setup` runs the same checks as every launch, so a profile that would not start is never saved.
`--toolchain` names the toolchain directory; without it the rustup default toolchain is proposed
(read from `$RUSTUP_HOME` or `~/.rustup`; rustup is not run). `--developer-dir` names the developer
directory; without it the output of `xcode-select -p` is used (only read, `xcode-select -s` is never
run). `--toolchain-dir DIR` (repeatable, at most 16, for Homebrew `--toolchain-dir /opt/homebrew/bin` and the other subdirectories, not the whole prefix: `var` and `etc` hold service data) additionally
grants read and exec of that directory inside the tree profile, saved as `macos_toolchain_dirs`. Only directories
below `/opt`, `/usr/local`, `/nix`, `/Applications`, `/Library/Developer` or `/Library/Java` are accepted (never
anything in the home directory); it replaces
the saved list, `status` shows it, `remove` clears it. It widens what a job can read and run, so it is never
implied; the validation and its limits are in [macOS process-tree profile](macos-process-tree.md#toolchain-directories-homebrew-and-others).
Setup always needs `--yes` to write; without it the plan is printed and the command stops with
`invalid_arguments`. `--dry-run` prints the plan and writes nothing, `--dry-run --json` prints it as
JSON. After saving, setup runs the doctor probe as a self-check; if that fails the profile stays saved,
the output says `Self-check failed` and the exit status is still 0. If the file has no process limits,
setup saves coding limits (300 s, 8 GiB for the whole tree, 600 s CPU, 128 processes); saved limits are
kept untouched, and they apply on macOS only to runs of the tree profile.

**Folder fix.** It works as on Linux (see above): setup removes group and other write from the
folders of `<config root>/werkworker` that you own, says so (also with `--dry-run`), and never
changes a file. Files that fail the rule are listed under "Files to check"; a loose host file, a
folder that is not yours and a link at a folder are refused. On macOS an extended ACL entry that
lets another account write also fails the rule. Setup does not remove ACL entries; the message
gives the command, `chmod -N '<path>'`.

`status` is read-only: profile selected or not, host file and its problems, toolchain, developer
directory, both acceptances, validation, availability of the job membership check, and orphaned
job directories with the processes that still match their fingerprint. `remove` deletes the entry and
sets both acceptances back to false (removing them from the file), removes saved process limits only
when they are exactly the ones setup wrote, deletes the file and its folder when nothing else remains,
and, after confirmation (`--yes` skips the question; `--dry-run` shows the plan), ends the processes
that still match an orphaned job's fingerprint and deletes those directories by literal path. An
entry that cannot be removed does not stop the others; the command then ends with `cleanup_blocked`
and can be run again. `ww sandbox doctor` runs `cargo --version` through the full tree launch.
`ww sandbox list` and `ww data list` show the file as `host-config`.

`ww tmp list` and `ww tmp purge` also list and remove orphaned process-tree job directories
(`<user temp dir>/werk_tree/<id>` with its `.private` sibling) under the usual age rule
(`--older-than-hours`); a directory whose lock a live job holds is never listed, and one that still
has a process matching its fingerprint is blocked, not deleted. The area `werk_tree` itself stays; see
[The macOS job area](cleanup.md#the-macos-job-area). Details:
[macOS process-tree profile](macos-process-tree.md).

## sandbox doctor

`ww sandbox doctor` prints a short summary: active profile, what programs may
write (workspace and private temp only), network, process limits in plain units,
provisioning state (Windows process tree: provisioned yes/no, manifest path and
whether an unfinished-run receipt `incomplete-run.json` blocks new runs; the receipt exists
while a run is active, so the doctor says "present (a sandbox run is active right now...)" and
gives no recovery advice then) and, for
each problem, a title with the next step. `--verbose` adds identifiers (accounts,
containers, paths) and error details. `--json` prints the
machine-readable report (plus a top-level `run_active`) and always exits 0. During a run the doctor's own
check cannot start a program in the busy sandbox and reports `sandbox_busy`; `ww sandbox status` is the
read-only way to see that a run is active.
Run from a folder the process tree profile is not set up for, it says so and names the
provisioned workspace and the folders attached to it (the human summary only; `--json` is the
machine report plus a top-level `run_active`: `true`, `false` or `null`).
The summary exits with status 3 when the process capability is unavailable, so
scripts can test it.

`ww sandbox doctor --audit [--json] [--out FILE]` (Windows process tree) measures the
write surface: which host objects the sandbox payload could write with its real token.
It is read-only, needs no administrator rights, and is bounded in time and in the
number of objects. `--out` saves the JSON report to a new file and never overwrites one.
See [Measured write surface](security.md#measured-write-surface).

After each process tool result, `ww run` prints one stderr line such as
`sandbox: process tree - 3.1 s - exit 0 - 7 processes - cleaned up` (or
`... - stopped at process limit`). Approval prompts for process tools start with
the effective boundary, for example `Runs as sandbox account - no network - max
64 processes - 8 GiB - 10 min`. A run that carries approved hosts also gets the block
"Reachable hosts" (see [Network approvals](#network-approvals)).

The doctor reports the network in four places:

- The `Network` section says what the profile allows; with approved hosts it reads "Network: only
  approved hosts through the local proxy (N hosts approved)". One more line says whether this sandbox
  can serve approved hosts at all ("This sandbox can serve approved hosts." or "This sandbox cannot
  serve approved hosts: a process that uses some refuses every sandboxed start.").
- The `Network approvals` section names the two routes (`--net-allow` for one run,
  `ww sandbox net allow --global` for every project), the resolved path of the user host list, and
  its state.
- The Problem "Network approvals" appears when the user host list is untrusted or invalid and the
  process reads it (code `network_hosts_untrusted` or `network_hosts_invalid`).
- The Problem "Network support" (code `network_unavailable`) appears when hosts exist (hosts of
  this process, or the hosts of the user list for a process that would read it) and the sandbox
  cannot serve them. A process started with `--net-off` or with a `net.proxy` deny in `--grants`
  uses no hosts, so it has no such problem.

`ww sandbox doctor --json` adds two keys (`schema_version` stays 2): the top-level object
`network_hosts` (`path`, `state`, `hosts` with `resource` and `expires_at_ms`, `routes`,
`readers_refuse_sandboxed_starts` and `refusal_code`) and `capabilities.network_proxy` =
`{"available": true}` or `{"available": false, "error": {...}}` with the usual error object (`code`,
`message`, `retryable`, `retry_after_ms`). The doctor's own probe run carries no hosts, so the
probe result does not depend on the approved hosts. `network_hosts` is not the approval field
`description.reachable_hosts` (see [protocol](protocol.md#approval-requests)).

On Windows, `capabilities.network_proxy` also has `cause` when it is unavailable: the stored
reason why the network provisioning cannot be used (for example "filters changed"). The text form
prints it as a `Cause:` line under the problem "Network support". It is shown only to you at the
terminal. The error that a run gets keeps its fixed text, because that text can reach the model
(see [One failure rule](#network-approvals) below).

## Network approvals

Approved hosts let a program in the sandbox reach the network through one local proxy of the run: exact
`host:port` entries (default port 443; no URLs, paths or wildcards), nothing else, with the same rules on
macOS, Linux and Windows. They are for process tools only (`process.run`, `process.start`); the browser
tools never use them. Design record: [Network approvals: design](network-approvals-design.md).

**One model.** Three inputs are merged for every tool call:

1. **The user host list.** `ww sandbox net allow --global <host[:port]>` or
   `ww sandbox net allow --global --preset <name>` stores hosts for every project in
   `<config>/werkworker/network-hosts.json`, where `<config>` is `XDG_CONFIG_HOME` when it is absolute,
   else `$HOME/.config` (Windows: `%APPDATA%`). A relative or empty value is not used (see
   [Folders and environment variables](cleanup.md#folders-and-environment-variables)).
   `ww sandbox net list` and `ww sandbox doctor` print the
   resolved path; a process with another `XDG_CONFIG_HOME` reads another file. The list holds at most
   256 entries and 64 KiB and is trusted like `native-sandbox.json` (a link, a foreign owner or a
   group- or world-writable file or folder is refused, and on macOS an ACL entry that lets another
   account write; see [Trusted files](security.md#trusted-files-in-the-configuration-folder)).
2. **Hosts of this process.** `--net-allow <host[:port]>` (repeatable), `--net-preset <name>` and the
   `net.proxy` grants of a `--grants` file. They live in memory, apply to every session the process
   creates or reopens, end with the process and are never stored with a session. The flags are accepted
   by `ww tui`, `ww run`, `ww resume` and `ww rpc`, before or after the command (both places are
   merged); every other command refuses them with `invalid_arguments`.
3. **The session policy** that a host (the RPC host, an SDK program) chose.

A `net.proxy` deny or hard-deny, in `--grants` or in a session policy, switches the network off for
what it covers and nothing adds hosts back; `--net-allow`, `--net-preset` or `--net-user-hosts`
together with a deny in `--grants` is refused as contradictory. Invalid hosts fail at startup
(`net_grant_invalid`, `net_preset_unknown`), also in a `--grants` file; a malformed `net.proxy` entry in
`--grants` stops startup with `net_grant_invalid` (it used to be skipped).

**Which processes read the user host list.** `ww run`, `ww tui` and `ww resume` read it by default.
`ww rpc` reads it only with `--net-user-hosts`, so that a host keeps exact control of what its sessions
may reach (`--net-user-hosts` without an absolute configuration folder fails with
`network_hosts_unavailable`). No process reads it when its `--grants` file denies `net.proxy`, or when it
was started with `--net-off`. Without an absolute configuration folder the list does not exist for a
process that reads it by default (no approvals; the doctor says so). A call that has not started yet uses
the hosts current at its start: a revoke (also a `net.proxy` deny) applies to every such call, including one
that waits for an approval or for the browser operator. The engine computes the hosts again after the wait
and before the start. A call whose host set changed during the dialog ends `failed` with
`sandbox_contract_changed` and `executed: false` (on a sandbox that cannot serve hosts, a host added during
the dialog ends with `network_unavailable` instead, also with `executed: false`, because the failure rule
runs first) and has to be requested again; it never runs with the hosts the dialog showed. Browser tools
never use the approved hosts; for them only the list rule below applies. A running job keeps the hosts it
started with. The exact rule: a policy change (a revoke, a `net.proxy` deny) applies to every call whose
start is not announced yet, and the list file counts as it was at its last read, just before the start.

**`--net-off`** (on `ww tui`, `run`, `resume` and `rpc`, before or after the command; every other command
refuses it) makes this process use no approved host from any source: the user list is not read, session
hosts are empty, the `net.proxy` grants of `--grants` are dropped, and the session policy of an RPC
host yields none. It is process state only: nothing is stored, and a session reopened later without the
flag gets its hosts back. Together with `--net-allow`, `--net-preset` or `--net-user-hosts` it is refused
with `invalid_arguments`. The doctor and the TUI say "it was started with --net-off", and an untrusted
list causes no refusal under it. It is the per-run way out when the sandbox cannot serve approved hosts.

**`ww sandbox net`.**

- `allow --global <host[:port]>` and `allow --global --preset <name>` show the hosts, the resolved path and
  the scope ("every project, including repositories you do not trust"), name hosts that accept uploads
  (`github.com` accepts pushes), and ask `[y/N]` every time, also for one host. The question is asked
  only when standard input and output are both terminals; otherwise `--yes` is required
  (`invalid_arguments`). `allow` refuses an untrusted or invalid list before it asks.
- `revoke --global <host[:port]>` withdraws one host. The last revoke deletes the list file; the lock file
  `network-hosts.lock` stays until `ww data purge --kind network-hosts --orphaned`. A revoke without a
  list changes nothing.
- `list` shows the path and one of five states: missing, loaded, untrusted, invalid, or unavailable (no
  absolute configuration folder), with the hosts. It exits 0 for an unusable list; the refusal happens at
  the start. It names leftover files of the old per-project approvals (`net-v2-*.json`, no longer read) and
  the commands that show and remove them.
- `presets` lists suggested groups that are never active on their own: `rust` (`index.crates.io`,
  `static.crates.io`; not `crates.io`, the API host of `cargo publish`, which you can approve on its own),
  `python` (`pypi.org`, `files.pythonhosted.org`) and `github` (`github.com`, `codeload.github.com`,
  `objects.githubusercontent.com`). On Windows the `rust` hosts are for tools with their own TLS, not for
  cargo (cargo stays offline in the sandbox; use `ww sandbox fetch`). In the macOS and Linux process-tree
  profiles cargo downloads go through the run's proxy while both `rust` hosts are approved; without them
  cargo stays offline.
- `allow` without `--global`, `revoke` without `--global`, and the removed flags `--project` and
  `--session` fail with `net_scope_required`; the text names `--global` and the per-process flags.
  Approvals saved per project by older versions are not read any more; the runs that relied on them
  have no network now.
- Without an absolute configuration folder `allow` and `revoke` fail with `network_hosts_unavailable`.

**After a denial.** When a run's receipt reports `network: N allowed · M denied hosts`, the refused hosts
are listed on your console (at most 16, as "requested by the sandbox, not verified"). Only a host that is a
plain name comes with a ready command, and it is the per-run form (`ww run --net-allow <host>`); the text
points to `ww sandbox net allow --global` without a host name, so no paste-ready global approval of a name
that the sandbox chose appears. A denial the proxy cannot attribute to a host (for example a request
without the run's proxy credentials) is only counted: the line then reads `N denied connections (host
names not recorded)`.

**Approval dialogs.** The approval of a networked process tool is bound to the exact host set: the sandbox
description carries `hosts_digest` (a SHA-256 over the sorted `host:port` entries), so a changed host set
(added, removed or replaced, from any source) asks again, not only a changed count. The prompt of `ww run`
and the TUI list the hosts above the request JSON:

```text
Reachable hosts (only these, through the local proxy):
  files.pythonhosted.org:443  your user list (every project)
  github.com:443              this process (--net-allow, --net-preset or --grants)
```

The origins are "your user list (every project)", "this process (--net-allow, --net-preset or
--grants)" and "the session policy"; a host from several sources shows the labels joined with " + ". At
most 20 hosts are listed, then "... and N more (see the JSON below)". The names are display only
(`description.reachable_hosts`, not part of `arguments_hash`). A resumed action whose hosts changed
meanwhile ends with `sandbox_contract_changed` and no new dialog.

**The user host list must be usable (D12).** If the list is read and exists but fails a trust check, or does
not parse, every tool call that would start a sandboxed process fails before the program starts with
`network_hosts_untrusted` or `network_hosts_invalid`, even when no other host is approved and even in an
offline run. The status is `failed` with `executed: false`; the text reaches the model without the path.
The full reason with the path appears at startup, in `ww sandbox net list` and in the doctor. A list that
breaks while an approval is pending refuses the start: the engine reads the list again after the approval
and before the program starts, so the call ends `failed` with `executed: false` and the same code, and
nothing runs. A missing list or a missing configuration folder means "no approvals", not an error.

**One failure rule.** When the effective allowlist is not empty and the sandbox cannot serve it, the process
start fails before the program starts, on every platform; it never runs "without network" instead.

- Which sandboxes can serve approved hosts: the macOS process-tree profile and the Linux process-tree
  profile (each needs a trusted CA bundle: `/private/etc/ssl/cert.pem` on macOS and
  `/etc/ssl/certs/ca-certificates.crt` on Linux, owned by root and not writable by others), and the Windows
  process tree set up with `ww sandbox setup --network`. Every other sandbox fails every process start that
  carries hosts: the single macOS and Linux profiles, the Windows LPAC profile, and the Windows tree without
  `--network`.
- The two codes: `network_unavailable` (the message gives the reason, the fix for the platform and the way
  out: `--net-off` for this process, or `ww sandbox net revoke --global <host>`) and
  `sandbox_network_ca_missing`. The reasons include: no network support in the profile, a setup without the
  network option, a setup that changed, a proxy or loopback listener that could not start, and on Windows a
  failed or unconfirmed network fence check (`network_probe_failed` and `proxy_bind_failed` are now reported
  as `network_unavailable`; `network_range_busy` and `network_permit_changed` stay).
- Where it is checked: before any approval prompt, at preparation, at execution and at launch. The outcome is
  `failed` with `executed: false`, never a validation error, and the program never started; a failure at
  execution or launch (a proxy, a listener or the fence check) carries `executed: false` too, as does
  `sandbox_contract_changed` (a host set that changed after the preparation). A failed
  `process.start` job status carries the `message` of these two codes. Messages hold no host name and no
  path below your home folder.
- What the message says about the cause: these two errors reach the model, so the text in the
  parenthesis is a fixed sentence or the kind of the operating system error (for example "permission
  denied"). It is never a lower error message, a path or a host name. The reason sentence and the fix
  stay as they were; the fixes keep their system paths (for example the CA bundle). For a persistent
  cause run `ww sandbox doctor` (on Windows its report has the local `cause`). A transient cause shows
  only the error kind. Two causes are not shown at all: the exact reason why the allowlist proxy could not
  start (for example a busy port), and which check of the start gate failed in a network run on macOS
  (the text is then "The sandbox process failed the start gate check; run `ww sandbox doctor` and retry").
- Empty allowlist: unchanged, the run is offline with no proxy.
- Windows: only a real verdict of the fence check (a parsed and evaluated report) is cached until `ww`
  restarts. A cancel, or a check that could not run, is not cached and the next run checks again. A check
  whose cleanup cannot be confirmed fails with `cleanup_failed` and engages the cleanup gate.
- At startup of `ww run`, `ww tui`, `ww resume` and `ww rpc`, one notice appears when hosts exist and the
  sandbox cannot serve them. `ww sandbox net allow --global` and `ww sandbox net list` end with one hint on
  every platform when the sandbox of the saved profile cannot serve hosts. The doctor shows the Problem
  "Network support" (see above).

**Data.** The list, its lock file and its temporary files are the `ww data` kind `network-hosts`; deleting
the list needs `--include-config`, `--orphaned` selects a lock file without a list and temporary files, and
`ww uninstall` removes the list and fails with `uninstall_failed` when it cannot. The legacy per-project
files are the kind `network-grants`. Details: [Cleanup and uninstall](cleanup.md#network-approvals).

## sandbox review

```text
ww sandbox review
ww sandbox review --accept-id <ID>
ww sandbox review --accept <PATH>
```

`ww sandbox review` lists what the check after a sandboxed run found and what blocks the next start with `sandbox_review_required` (macOS and Linux) or `attach_findings_pending` (Windows). Each finding has an id of 12 hex characters, on every platform. The listing leads with the id: `--accept-id <ID>` accepts exactly one finding by its id. Use it by preference, because an id holds no name that the sandbox chose. `--accept <PATH>` accepts one finding by its path as listed. It is the second way, for scripts or for a path you type yourself. Never paste a listed path into a command line: the sandbox chose these names, and a shell can run parts of a name as code. A finding whose name holds such characters gets a warning line under it. On macOS and Linux the command first settles interrupted runs, and `--accept-id` can also drop one pending check. That drop exists on macOS and Linux only. A finding whose cause is still there cannot be accepted (`review_unresolved`); the message says how to fix it. On Windows an object with a table name that the sandbox owns can only be deleted. See [Post-run check and review](security.md#post-run-check-and-review) and, for Windows, [Protected configuration that the sandbox wrote](windows-process-tree-provisioning.md#protected-configuration-that-the-sandbox-wrote).

## observe serve

`ww observe serve` starts the metrics exporter. The option list is in the
[CLI reference](cli.md#observe-serve).

The exporter is off unless you start it. It is a long-running, read-only
process: it opens each session store read-only without the owner lock, so it
works next to a running TUI or `ww run`, and derives all numbers from the stored
runs. A short `ww run` therefore appears afterwards, and restarts lose nothing.
It never creates, migrates or writes a store. Counters are derived from stored
sessions, so deleting sessions lowers them (Prometheus treats that as a reset).

* `GET /metrics`: Prometheus text exposition 0.0.4 (`werkworker_*`).
* `GET /werkworker/v1/observability`: JSON envelope with `schema_version: 1`,
  totals, active and recent runs, and the werk1112 `request_id` of each run.

Both require the key (`Authorization: Bearer <key>` or `X-API-Key: <key>`) and
answer 401 otherwise. The listen address must be loopback; any other address is
refused. Only counts and states are exported, never prompts, paths, arguments,
output or URLs. Setup with Prometheus and Grafana is in
`utils/observability/README.md`.

## observe key

`ww observe key` manages the exporter API key. The option list is in the
[CLI reference](cli.md#observe-key).

`generate` accepts `--force` to replace an existing key and
`--format hex|base64url`. The key file is `<config root>/werkworker/observe-api-key`
(`%APPDATA%\werkworker\observe-api-key` on Windows; `ww observe key show-path` prints the
location). `serve` also accepts the key from `WERKWORKER_OBSERVE_API_KEY`, which takes
precedence over the file. The key is never logged.

- `generate` creates the key file exclusively, with mode 0600 (on Windows with a protected
  access list for SYSTEM, Administrators and you; on macOS without inherited ACL entries). An
  existing key, or a link at its path, gives `observe_key_exists` and the existing content
  stays as it is.
- `generate --force` replaces the key atomically. A failed replace keeps the old key.
- The key file follows the rule of
  [Trusted files](security.md#trusted-files-in-the-configuration-folder). A key file that
  fails it is a loud error with the fix, and the exporter does not start. A missing file is
  `observe_key_missing`; a file that is not valid UTF-8 is `observe_key` (before, `io_error`).
  The file may hold at most 4,096 bytes.
- `remove` deletes the key file.

## Error messages

Errors show a title, the cause and one next step, with the machine-readable code kept in brackets, for example `Error [sandbox_unavailable]: Sandbox not available`. Failed tool results in `ww run` and in the TUI use the same text, and process exit codes from the Windows sandbox (such as `0xC0000142`) are translated to plain language. Exit codes of `ww` are unchanged. `--json` output, RPC responses and stored sessions keep the raw codes, so scripts keep working. Unknown codes fall back to the original message.

## Protected paths on the command line

One table of protected paths is enforced by the file tools and by the sandbox. The table, the
reasons and the limits are in [Protected paths](security.md#protected-paths); this section lists what the
command line shows you.

**Hard tier** (refused, no approval can unlock it):

- `.werkworker`: read and write;
- `.git` (a folder or a file): write. Reading is free;
- the ww config, data and state directories and the store file (with its `-wal`, `-shm` and
  `-journal` files, `.owner.lock` and the `artifacts` directory beside it) when they lie inside
  the workspace. Read and write are refused. A workspace that contains them is refused at launch.

**"Allow once" tier** (the file tool asks once, labelled "protected path"; the approval is for
that one action):

- auto-run files, write only (reading is free): `.husky`, `.vscode`, `.github/workflows`, `.idea`,
  `.devcontainer`, `.pre-commit-config.yaml`, `.cargo/config.toml`, `.cargo/config`,
  `rust-toolchain.toml`, `rust-toolchain`, `.npmrc`, `.yarnrc.yml`, `.yarnrc` and `.pnpmfile.cjs`;
- secret files, read and write: a file whose name starts with `.env` (except `.env.example`,
  `.env.sample` and `.env.template`), a file ending in `.pem` and a file ending in `.key`. Only
  the last name decides, so a folder `.env/` is an ordinary folder.

The request is denied when no prompt is possible (for example `ww run` with closed standard
input).

**Look-alikes.** A name that is not ASCII counts as a look-alike of a protected name when its
ASCII fold uses only lowercase letters, digits, `.`, `-` and `_`, and starts with `.` or with one
of the stems `git`, `werkworker`, `werk-worker`, `vscode`, `husky`, `github`, `workflows`, `env`
and `rust-toolchain`. Other non-ASCII names such as `kılavuz.md` are ordinary. A Deny stays a
Deny.

**In the sandbox.** The same table is enforced for commands, with the means of each platform
([Commands in the sandbox](security.md#commands-in-the-sandbox),
[each platform](cross-platform-sandbox.md#protected-paths-on-each-platform)). On macOS the
profile prevents the writes. On Linux existing objects are mounted read-only or hidden, and an
object that a command creates (a new `.werkworker` or `.git`, a new `.vscode`) is found after the
run, reported at once and blocks the next start until you have run `ww sandbox review`. On Windows
the protection applies to attached project folders. Commands in the sandbox cannot ask: there is no
"Allow once" for them. See
[Post-run check and review](security.md#post-run-check-and-review) and
[Limits of the protected-path policy](security.md#limits-of-the-protected-path-policy).
