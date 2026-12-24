# Stored data, temporary files and caches

These host CLI commands work offline, without a model, session database, or an
interactive terminal. They never run as agent tools. `ww` and `werk-worker` expose
the same commands.

## Folders and environment variables

ww decides in one place where it keeps its files, with the XDG rule on every platform. A variable
counts only when it is **set, non-empty and absolute**. An empty value counts as unset. A relative
value is ignored (the XDG specification says so), and the next fallback applies. There is no `~`
expansion. `HOME`, `USERPROFILE` and `WERK_WORKER_INSTALL_DIR` follow the same rule. A usable
variable ends the search: a usable `XDG_CONFIG_HOME` never looks at `HOME`.

| Folder | Windows | Linux and macOS |
| --- | --- | --- |
| config | `%APPDATA%` | `$XDG_CONFIG_HOME`, else `$HOME/.config` |
| state | `%LOCALAPPDATA%` | `$XDG_STATE_HOME`, else `$HOME/.local/state` |
| data | `$XDG_DATA_HOME`, else `$HOME/.local/share` | `$XDG_DATA_HOME`, else `$HOME/.local/share` |
| cache | `$XDG_CACHE_HOME`, else `%USERPROFILE%\.cache` | `$XDG_CACHE_HOME`, else `$HOME/.cache` |
| home | `%USERPROFILE%` | `$HOME` |
| install | `WERK_WORKER_INSTALL_DIR`, else `%LOCALAPPDATA%\Programs\werkWorker\bin` | `WERK_WORKER_INSTALL_DIR`, else `$HOME/.local/bin` |

Before, some places used a relative or empty value as given, against the current folder: the host
configuration, the session store, the exporter key, the folders of bubblewrap and the browser, and
the uninstall folder. All of them now use this rule, so a user never has two configuration folders.
For an absolute value nothing changes.

- `ww data list` prints one note per variable that is set but ignored, for example
  `Note: XDG_CONFIG_HOME is relative and ignored; using /home/u/.config` (or `...; no folder is
  available instead`). `ww data list --json` has `ignored_variables`, a list of `variable`, `value`
  and `using` (`using` is `null` when no folder is available).
- Commands that delete refuse to run while a variable they depend on is ignored. They fail with
  `cleanup_path` and name the variable, because a silent fallback must never redirect a deletion,
  for example to `~/.cache`. Set the variable to an absolute path, or unset it.
  - `ww data purge`, also with `--dry-run`: any ignored variable of the stored-data folders.
  - `ww uninstall`, also with `--dry-run`: an ignored `WERK_WORKER_INSTALL_DIR`, `HOME` or
    `USERPROFILE`, and, without `--keep-data`, the stored-data variables too.
  - `ww cache list` and `ww cache purge`: for backups `XDG_STATE_HOME` and `HOME` (Windows
    `LOCALAPPDATA`); for shared caches `HOME` or `USERPROFILE` and `XDG_CACHE_HOME`. Build folders
    depend on no variable.

Protections are the other way round: what ww refuses to touch covers every spelling of these
folders, so a relative value never lowers a protection.

## Temporary files

```sh
ww tmp path
ww tmp list
ww tmp list --json
ww tmp purge --all --dry-run
ww tmp purge --all
ww tmp purge <ID>
```

`temp` is an alias for `tmp`. The directory is the OS temporary directory
(`TMPDIR` on Unix). Only top-level names starting with `ww-`, `ww_`,
`werk-worker-`, `werkworker-`, `werk_doctor_`, or `werk_process_` (left behind by
macOS process runs that crashed) are candidates. Other programs'
temporary files, including Werk1112 files, are excluded.

`ww sandbox doctor` removes its own `werk_doctor_*` scratch folder before it returns, also
when a probe fails (links inside it are removed as links, never followed). If the folder
cannot be removed the report says so in `cleanup` (`removed: false`, with the path and
reason); `ww tmp purge` then clears it.

By default an entry and every descendant must have been unchanged for at least
24 hours. Use `--older-than-hours 0` on both list and purge to include recent
entries. Symlink roots, entries owned by other users on Unix, special files and
unreadable trees are protected. Child symlinks are never followed. The temporary
directory itself is retained.

### The macOS job area

On macOS every real run of the process-tree profile creates its job folders in
`<per-user temp folder>/werk_tree` (the folder that macOS reports for your account, a `T`
folder below `/var/folders`; it is not taken from `TMPDIR`). Each job gets `<id>` and `<id>.private`
there (mode 0700). The folders of a job are removed when the job ends; a job that was killed leaves
them behind as an orphan. The area `werk_tree` itself stays and is empty after the jobs, because
concurrent runs create their folders inside it.

`ww tmp list` and `ww tmp purge` list and remove the orphaned job folders inside the area (the usual
age rule applies; a folder whose lock a live job holds is never listed). They do not remove the area
itself. The empty folder `werk_tree` stays until macOS clears the per-user temp folder. While no ww
run is active, you can remove it yourself with `rmdir` (it fails, and removes nothing, when the
folder is not empty). Real runs of the profile, and tests that start real jobs, create it again.

## Build files, backups and shared caches

```sh
ww --workspace ~/werkWorker cache list
ww --workspace ~/werkWorker cache purge --all --kind build --dry-run
ww --workspace ~/werkWorker cache purge --all --kind build
ww --workspace ~/werk1112 cache purge --all --kind build
ww cache list --kind backup
ww cache purge <ID> --kind backup
ww cache list --kind shared
ww cache purge --all --kind shared --dry-run
ww cache purge --all --kind shared
```

Every purge requires an exact listed ID or `--all`. IDs are stable for the same
absolute path; paths and wildcards are not accepted as selectors. Match the
scope options between list and purge. `--dry-run` always preserves the files.
Both list and purge accept `--json`.

| Kind | Scope |
| --- | --- |
| `build` | Local `target` directories beneath a Rust `--workspace`, including nested Cargo packages up to four directory levels (such as the SDK example). Symlink directories, hidden directories, `node_modules` and `vendor` are excluded from discovery. Custom target directories outside these locations are not managed. |
| `backup` | Individual saved program versions under `werk-worker/backups` and `werk-worker/binary-backups` in `XDG_STATE_HOME`, or `~/.local/state`; Windows uses `LOCALAPPDATA`. Removing these loses those rollback versions. |
| `shared` | Pip, uv, pipenv and vLLM caches under `XDG_CACHE_HOME` or `~/.cache`; `~/.npm/_cacache`, `~/.nv/ComputeCache`, `~/.triton/cache`; Cargo registry `cache`, `src` and `index` under `CARGO_HOME` or `~/.cargo`. |

Without a kind, list and purge cover builds and backups. Shared caches require
`--kind shared` or `--shared`. They are also used by other projects; packages or
compiled kernels will need downloading or rebuilding. Nonstandard cache
locations beyond the listed environment variables are not discovered.

Model weights, Hugging Face caches and tokens, installed runtimes and commands,
configuration, saved conversations and their artifacts are outside these scopes.
For Werk1112's model-store temporary files use `werk temp list` / `werk temp purge`
(also `werk tmp`); for its persistence caches use `werk cache list` / `purge`.

## Everything werkWorker stores

`ww data list` is the read-only inventory: for every kind of stored data it shows
the location, size, item count, last change and state. `ww data list --kind <kind>`
adds the individual entries with their IDs; `--json` prints the same facts for scripts.
Nothing is read from a workspace and nothing is changed by listing.

```sh
ww data list
ww data list --json
ww data list --kind artifacts
ww data purge --kind artifacts --expired --dry-run
ww data purge --kind connections --orphaned
ww data purge --kind store --all
ww data purge --kind access --all --include-config
ww data purge --kind all --all --include-config
```

| Kind | What it is | Removed with |
| --- | --- | --- |
| `store` | Session database `sessions.sqlite` with `-wal`, `-shm` and `sessions.owner.lock` (default under `%LOCALAPPDATA%\werk-worker` or `~/.local/state/werk-worker`, or `--store`). State `locked` means a host holds the owner lock. | `ww data purge --kind store` |
| `artifacts` | Stored tool outputs in `artifacts` beside the store. They expire after 7 days but were only hidden, never deleted. State `expired` uses the expiry stored in the session; a file no session references expires 7 days after its last change. | `ww data purge --kind artifacts` (`--expired` for just the expired ones) |
| `config` | `config.json`, the saved connection, and `ui.json`, the saved layout. | `ww data purge --kind config --include-config` |
| `connections` | `connections/*.json`, the connection remembered per workspace. The workspace is shown when a saved session identifies it; state `orphaned` means that workspace no longer exists. | `ww data purge --kind connections` (`--orphaned`) |
| `access` | `workspace-access/v2-*.json`, saved workspace permissions. State `orphaned` means the workspace is gone or the directory was replaced. | `ww data purge --kind access --include-config` (`--orphaned`) |
| `network-grants` | Legacy: `workspace-access/net-v2-*.json`, the per-project host approvals of older versions (the detail says "names N hosts, not used": nothing reads them any more). State `orphaned` as for `access`. | `ww data purge --kind network-grants --all` (`--orphaned`; no `--include-config` needed) |
| `network-hosts` | The user host list `network-hosts.json` (the hosts approved for every project with `ww sandbox net allow --global`), its lock file `network-hosts.lock` and the temporary files of its writes (`network-hosts.json.<32 hex>.tmp`) in `<config>/werkworker`. The list shows its state as `ww sandbox net list` reads it (loaded with N hosts, untrusted with the reason, invalid with a pointer to `ww sandbox net list`), the lock file as `orphaned` when no list exists, and each temporary file as `stray`; never host names. | The list: `ww data purge --kind network-hosts --all --include-config` (withdraws every global approval), or one host with `ww sandbox net revoke --global <host>`. Lock file without a list and temporary files: `ww data purge --kind network-hosts --orphaned` |
| `stray` | `*.tmp` files left by a settings save that did not finish (the temporary files of the host list belong to `network-hosts`). Younger than 10 minutes they stay protected. `--kind stray` also searches the workspaces of stored sessions for `.werk-<uuid>.tmp` files, lists them, and removes them there when they are older than 10 minutes. | `ww data purge --kind stray` |
| `tools` | Per-user browser runtime and bubblewrap under `$XDG_DATA_HOME` (or `~/.local/share`)`/werk-worker/tools`. They are reinstalled by the installation scripts. | `ww data purge --kind tools` |
| `host-config` | `native-sandbox.json`, the saved sandbox host configuration. Protected while it still points at a Windows provisioning, and while it is present but untrusted, unreadable or invalid (ww cannot tell then whether a provisioning exists; the entry names the reason). | `ww sandbox remove`, or `ww data purge --kind host-config --include-config` |
| `observe-key` | The metrics exporter key. | `ww observe key remove`, or `ww data purge --kind observe-key --include-config` |
| `lpac-profiles` | Windows: AppContainer profile folders `werkWorker.v*` in `%LOCALAPPDATA%\Packages`, with the workspace when a saved session identifies it. Listed only. | `ww sandbox remove-workspace-profiles <workspace>` |
| `windows-tree` | Windows process-tree provisioning read from `native-sandbox.json`: manifest, runtime root, workspace and size. Listed only. | `ww sandbox remove` |
| `attachments` | Windows: existing project folders attached with `ww sandbox attach`, read from the provisioning manifest and verified against the real folder and its journal. State `attached`, `partial` (a protection is missing), `drift` (the folder no longer matches) or `journal pending` (an attach or detach was interrupted). Listed only: removing an attachment means detaching it, which restores the folder's original permissions and removes the parent-folder (ancestor) entries it added; the folder and its files are never deleted. | `ww sandbox detach <folder>` |
| `review-findings` | The review store of the [protected-path policy](security.md#post-run-check-and-review). **macOS and Linux:** `<state home>/werk-worker/sandbox-review` (`$XDG_STATE_HOME` or `~/.local/state`), listed read-only. One entry per finding of the post-run check, with its id, and the other things the store holds (see below). **Windows:** repository/config metadata in attached folders that a sandboxed run created, or that a launch could not protect (`findings-<id>.json` in the provisioning folder), not reviewed yet. Every launch waits while one is pending. | `ww sandbox review` (and `--accept-id <id>`; `--accept <path>` also works, for scripts); `ww data purge` never clears a finding and points there. `ww uninstall` removes the macOS and Linux store |
| `sandbox-cargo-cache` | Windows: the sandbox's offline cargo cache `{private temp}\cargo`, filled by `ww sandbox fetch`; one entry holding its contents. Purging empties the folder without deprovisioning; it is refused while a sandbox run (or a fetch) is active, and `--kind all` skips it then. | `ww data purge --kind sandbox-cargo-cache --all` |
| `sandbox-workspace` | Windows: the default workspace `%USERPROFILE%\werkworker-workspace` that `ww sandbox remove` kept while no sandbox is set up (the next `ww sandbox setup` refuses an existing folder). Listed only when it holds files (they are yours: delete it yourself or use `--workspace`); an empty folder is purged by `ww data purge --kind sandbox-workspace --all` (explicit kind only, `--kind all` skips it). | `ww data purge --kind sandbox-workspace --all` |
| `fetch-work` | Windows: leftover `ww-fetch-*` work folders of `ww sandbox fetch` in `%LOCALAPPDATA%\werkWorker\fetch` (manifest copies and staged downloads; removed automatically after 24 hours). Purging is refused while a sandbox run is active. | `ww data purge --kind fetch-work --all` |
| `backups` | Saved program versions (see above). | `ww cache purge --all --kind backup` |
| `temp` | Temporary files (see above). | `ww tmp purge --all` |

`ww data purge` follows the pattern of `ww tmp` and `ww cache`: select an exact ID from
`ww data list --kind <kind>` or one of `--all`, `--expired` (artifacts) and
`--orphaned` (connections, access, network-grants, and for `network-hosts` the lock file left without a list plus temporary files); `--dry-run` never deletes; `--json` prints the
report. Symbolic links and junctions are never followed (an entry that is one is
protected), anything below a `target` directory is refused, and selecting a protected
ID exits with an error. `--kind all` covers every purgeable kind.

- The store and the artifacts are refused while a host (the TUI, `ww run`, `ww rpc`)
  holds the store owner lock: `Another host owns this store`. Close it first.
- The database is always removed together with its `-wal` and `-shm` files and the
  owner lock, never alone.
- `native-sandbox.json`, the `workspace-access` files and `network-hosts.json` are read through the
  trusted reader. A file that fails the
  [rule](security.md#trusted-files-in-the-configuration-folder), or that cannot be opened or
  inspected (for example `EACCES` on the file or on a folder above it), is listed as
  `untrusted: <reason>`. `unreadable: <reason>` is only for an I/O error while the content is read,
  after the checks passed, and `invalid: <reason>` for a trusted file that is not a valid host
  configuration. No purge target is taken from such a file. The cargo-cache purge says
  `sandbox-cargo-cache: no cache folder is taken from <path>: <reason>` instead.
- `config.json`, `ui.json`, `observe-api-key` and `connections/*.json` are listed as present; their
  trust is checked when ww uses them. One that cannot be inspected at all (a folder without search
  permission) is listed as `untrusted: <reason>` and protected, because the start and `ww uninstall`
  refuse because of it: fix the permissions of the folder, then purge.
- A regular file where a folder of the configuration path should be counts as "no file" on every
  platform, so the start runs as if the file were missing. Remove or move that file if you want ww
  to use the folder.
- Settings (`config`, `access`, `host-config`, `observe-key`) and the user host list (`network-hosts`) are
  only removed with `--include-config`. `--kind all` without it removes the rest (including the legacy
  network grants, which need no `--include-config`) and reports what it kept; `--kind all --all
  --include-config` also withdraws every global network approval.
- A removed kind also removes its folder when that folder is empty afterwards.

`ww data list --kind stray` and `ww data purge --kind stray` also look for
`.werk-<uuid>.tmp` staging files that an interrupted workspace write or `werk.fetch_output`
download left in the workspaces of stored sessions (younger than 10 minutes: protected);
`--dry-run` shows what a purge would remove. This search is opt-in: it runs only when the kind
`stray` is requested explicitly. Plain `ww data list`, `ww data purge --kind all --all` and `ww uninstall`
never enter a workspace and show only the settings-save `.tmp` files of the configuration
folder. Finding them walks the workspace folders of the
stored sessions (depth 12, no links, no `.git`, `node_modules`, `target`; at most 50,000 entries
per workspace and 200,000 in total; reaching either limit makes the listing say it stopped). That can be slow on large
trees, and on macOS reading a protected folder (Documents, Desktop, Downloads, removable
volumes) can show a system permission prompt.

### Network approvals

`ww sandbox net allow --global` writes the user host list `network-hosts.json` into
`<config>/werkworker` (see [Network approvals](sandbox-commands.md#network-approvals)). Everything it stores can be
listed, checked with a dry run and deleted:

- `ww data list --kind network-hosts` shows the list, its lock file and the temporary files of its writes.
  A list that fails the trust check is shown as untrusted with the reason (a link, the owner, the mode:
  none of it holds file content); one that does not parse is shown as invalid, with a pointer to
  `ww sandbox net list` for the reason, because that reason can quote entries. Host names and file content
  are never printed.
- Deleting the list needs `--include-config` (it is configuration that carries authority, like `access`),
  with the same error `data_include_config`. `--kind all --all` without it keeps the list and its lock file
  and removes only temporary files. `ww uninstall` purges with `--include-config`, so it withdraws every
  global approval.
- `--orphaned` selects a lock file without a list and the temporary files. The last
  `ww sandbox net revoke --global` deletes the list and leaves the lock file; its message names
  `ww data purge --kind network-hosts --orphaned`.
- Purge runs under the list lock and deletes nothing while another process holds it (every entry is shown
  as `protected: in use ... (network_hosts_lock_timeout)` and the command ends with `cleanup_blocked`). A
  dry run takes no lock and creates nothing. The lock file is deleted only when no list is left; on Unix a
  process that opens it later re-checks that the path still names its file, on Windows a process that
  holds it keeps it (reported as protected).
- The per-project files of older versions (`workspace-access/net-v2-*.json`) are the kind `network-grants`,
  marked "names N hosts, not used". Saved permissions (`access`) that still hold `net.proxy` entries say
  "holds N net.proxy entries, not read". Nothing is deleted or migrated automatically: add the hosts you
  still want with `ww sandbox net allow --global`.

### Pruning old conversations

```sh
ww sessions prune --older-than-days 90 --dry-run
ww sessions prune --older-than-days 90
```

Deletes every conversation, with its subagent sessions, whose latest activity is older
than N days, then the artifacts that no remaining session references. Workspace files
are never touched. The store must not be in use by another host. A missing store is
not created.

### Windows sandbox profiles

`ww sandbox list [--json]` is the read-only view of the LPAC profiles and the
process-tree provisioning. `ww sandbox remove-workspace-profiles <path>` deletes the
workspace's AppContainer profiles and also takes back the ACL and Low integrity label
that `ww sandbox create-workspace` set, but only when the current ACL and label are
exactly the ones it set. Otherwise it reports `acl_restored: false` with the reason and
leaves them alone. The workspace falls back to the access it inherits from its parent
folder; its files are never removed.

### Attached project folders

`ww sandbox attach <folder>` adds permissions to a folder you already own, so the data
lifecycle has one more kind: `attachments` in `ww data list` and `ww sandbox list`. The
protected provisioning root holds one journal per folder (`attachment-<id>.json`: root
identity, the original security descriptor, what was added, the protected paths, the status
`attaching`, `attached` or `detaching`); the provisioning manifest lists the folders too.

- **Detach, never delete.** `ww sandbox detach <folder>` is the only removal. With its journal
  it gives the folder exactly its saved permissions back, removes every entry naming one of
  the three sandbox principals below it (of any kind, also on links inside the folder, which
  are never followed), hands objects the sandbox created back to you and deletes the journal
  last. Run it again after a crash: it resumes from the journal. The folder and its files are
  never deleted, and `ww data purge` and `ww uninstall` never touch them.
- **Without a readable journal** (missing, or unreadable) the saved permissions are gone:
  detach then removes every permission entry of the sandbox from the folder and everything
  in it and the parent-folder entries nobody else records, and only then drops the record;
  it cannot restore the original permissions and says so. An unreadable journal is never
  deleted: it stays in the provisioning root as `attachment-<id>.unreadable-<time>` (restore
  it from a backup first if you have one; delete it when you do not need it).
  `ww sandbox remove` deletes it with the runtime folder.
- **`ww sandbox remove`** detaches every attached folder first (each one verified, each by
  the route its journal allows) and stops if one cannot be detached, so no folder keeps
  sandbox permissions by accident; the sandbox is not removed then, the folders that could
  be detached stay detached, and the sandbox account is enabled again. `--keep-unrestorable-attachments` removes the sandbox anyway; the report
  then names the folder and, when its journal saved them, its original permissions (SDDL),
  because the journal goes with the runtime folder. For a record without a readable journal
  there is no such copy, and the report says so.
- **States.** `attached` is verified against the real folder; `partial` means a protection
  is missing; `drift` means the folder no longer matches its journal (changed permissions,
  replaced folder, missing journal); `journal pending` means an attach or detach was
  interrupted. A folder that is not `attached` is not used as a workspace.
- **Deleted, moved or unreachable folders.** If an attached folder no longer exists anywhere
  on its volume (it is looked up by its identity), `detach` removes the journal and the
  record without touching anything else. A folder that was moved, renamed or deleted to the
  Recycle Bin keeps its journal and record, and the message names where it is now; one on a
  drive that is not connected keeps them too (connect it and repeat). A replaced folder is
  refused and reported. A folder lost for good together with its drive can only be left
  behind with `ww sandbox remove --keep-unrestorable-attachments`; a clone of the drive with
  the same volume serial number can make a folder look present or moved, so check the
  message before you act on it.
- **Findings files.** A run in an attached folder can leave findings: repository or configuration metadata (any name of the [protected-path table](security.md#the-protected-path-table)) that the sandbox made, or that a start could not protect. They are kept in the host-only file `findings-<id>.json` in the provisioning folder, one per attached folder. `ww data list --kind review-findings` shows them (state `unreviewed`, with the owner of the object). `ww data purge` never clears one. `ww sandbox review --accept-id <id>` (or `--accept <path>`) retries the protection of one object. An object that the sandbox owns can only be deleted ([Windows](security.md#commands-in-the-sandbox)). `ww sandbox detach <folder>` lists findings that were never reviewed and then deletes the file. A pending marker `scan-pending.json` in the same folder holds the baseline of the check after the run; `detach` removes only its own folder's part of it.

### The review store (macOS and Linux)

`ww data list --kind review-findings` reads the review store without changing it. A missing store is listed as absent; nothing is created. The `state` column says what each entry is (`src/cli_data.rs:1374-1650`):

| State | What it is | What clears it |
| --- | --- | --- |
| `unreviewed` | A finding of the post-run check in a workspace. The detail names the kind, the class, the time, the number of owned records in that workspace and the finding's id (12 hex characters). It blocks further runs in that workspace until reviewed. | `ww sandbox review --accept-id <id>` after you looked at it (`--accept <path>` also works, for scripts) |
| `earlier folder` | A finding of a folder that is no longer at its recorded path with its identity. Paths are shown relative to that folder. | `ww sandbox review --accept-id <id>` only |
| `kept` | A record that holds only owned entries: secret files that the sandbox made inside dependency trees, kept so that it cannot change them. No open finding. | Stays; `ww uninstall` removes it with the store |
| `acknowledged` | A record that holds only acknowledged earlier folders (pointers that were accepted). No open finding. | Stays; `ww uninstall` removes it with the store |
| `unreadable record` | A record file that cannot be read. Its findings are unknown, and it blocks its workspace until reviewed. | `ww sandbox review --accept-id <id>` removes it |
| `orphan run` | An interrupted run, or a check that is pending. The detail gives the pending check id. | `ww sandbox review` runs the check again; an id can be dropped with `--accept-id <id>` under the rules in [Post-run check and review](security.md#post-run-check-and-review) |
| `broken run` | A run file that cannot be read, so its check cannot complete. | `ww sandbox review --accept-id <id>` drops it |
| `live run`, `claimed run` | A sandboxed command is running now, or a werkWorker process is checking the run file. | Ends by itself |
| `claim file` | Shows that a run file is being checked. Stale when nobody holds it. | Removed by the next launch or `ww uninstall` |
| `interrupted write` | A temporary file of an interrupted write. | Removed by the next launch |
| `unknown file` | A file in the store folder that is not a store file. | Stays until `ww uninstall` removes the store folder |
| `damaged review store (no lock file)` | The folder holds files but no lock file, so its findings cannot be trusted. | `ww sandbox review` repairs it |
| `leftover` | A folder `.sandbox-review.removing-<id>` next to the store, which an interrupted `ww uninstall` renamed. | `ww uninstall` |
| `unusable` | The store could not be read; the detail gives the reason. | Fix what the message names |

`ww data purge` never clears any of these. `ww sandbox remove` leaves the store.

`ww uninstall` removes the store after the other stored data (`src/cli_uninstall.rs:501-585`). The dry run (`ww uninstall --dry-run`) lists first, and removes nothing:

- leftover removal folders;
- a damaged store, with its file names;
- every open finding, as `Open finding <path>` (in an earlier folder: with the folder and its identity, and the relative path);
- every run file with its state, every claim file, every interrupted write and every unknown file;
- records that hold only acknowledged keys or only owned entries;
- the store folder itself.

The real run prints the same lines with "Removed". While a sandboxed command is running (a locked run file) or a run is being checked, nothing is removed and the uninstall reports the failure (`sandbox_busy`); in the dry run it says "Would not remove" and gives the reason. Under the hood the store folder is first renamed to `.sandbox-review.removing-<id>` under the store lock and then deleted; if the process stops in between, the leftover is listed and removed by the next `ww uninstall` (`src/runtime/review_ops.rs:965-976`).

### Network option of the process sandbox

A sandbox set up with `ww sandbox setup --network` adds three kinds of state, all removed by
`ww sandbox remove` (`--deprovision`). The approved hosts are not part of it (see
[Network approvals](#network-approvals)):

- four persistent WFP permit filters and two listen blocks beside the seven blocks (verified
  like the blocks before anything is deleted; `--deprovision --dry-run` lists them as
  `network_permit_filters`);
- **one entry of the system loopback exemption list** (the AppContainer package SID of the
  sandbox). Removal reads the list, takes out only that SID, writes the rest back unchanged and
  re-reads it to confirm; the dry run shows `loopback_exemption_present`. If the removal is
  interrupted, run it again: it removes whatever is left;
- `toolchains\net\` inside the runtime folder (CA bundle and probe), which goes with the folder.

Hosts you approved for every project (`network-hosts.json`, the `network-hosts` kind) stay until you
revoke them (`ww sandbox net revoke --global <host>`) or purge them (`ww data purge --kind network-hosts
--all --include-config`). Without the network option the sandbox cannot serve them: every process start
that carries approved hosts fails with `network_unavailable` before the program starts (start `ww` with
`--net-off` to work without them). The refused-host names of a run are never stored: they live in memory
for the running host only.

## Remove everything / uninstall

```sh
ww uninstall --dry-run
ww uninstall --yes
ww uninstall --yes --keep-data --remove-path
```

`ww uninstall` removes, in this order: all stored data (the purgeable kinds above,
including settings; skipped with `--keep-data`), the installed binaries, and with
`--remove-path` the user PATH entry for the install directory (Windows; the installer
only adds it when asked to). Without a terminal it needs `--yes`; `--dry-run` prints the
complete plan and changes nothing.

- The install directory is `%LOCALAPPDATA%\Programs\werkWorker\bin` or
  `WERK_WORKER_INSTALL_DIR` on Windows, `$HOME/.local/bin` or `WERK_WORKER_INSTALL_DIR`
  elsewhere. A relative or empty `WERK_WORKER_INSTALL_DIR` or `HOME` is not used, and a relative one
  makes the command refuse with `cleanup_path` (see [Folders and environment
  variables](#folders-and-environment-variables)). Only files named like the installed binaries are considered, and only when
  they are werkWorker binaries (symbolic links and unrelated programs are skipped and
  reported).
- A running program cannot delete itself on Windows. The running `ww.exe` is deleted by
  a short-lived helper script `ww-uninstall-<pid>.cmd` in `%TEMP%` that retries for
  about a minute after `ww` exits and then removes itself and the empty install
  folders; the command prints exactly what was scheduled.
- A Windows process-tree provisioning that still exists blocks the uninstall: run
  `ww sandbox remove` first, because that needs the helper programs this command would
  delete. So does a host file `native-sandbox.json` that is present but untrusted, unreadable or
  invalid: ww cannot tell then whether a provisioning exists, and refuses with
  `uninstall_provisioned`. The message names the reason; fix the file as it says, run
  `ww sandbox remove` if a sandbox is set up, then run `ww uninstall` again.
- `profiles/*.toml` in the configuration folder are not removed, because you write them yourself.
  The folder `werkworker` stays while they exist. Writer temporary files (`*.tmp`) in it are
  removed with the kind `stray`, except files younger than 10 minutes.
- An active host (store owner lock) blocks the uninstall before anything is removed.
- The data step removes the user host list too (it purges with `--include-config`), so every global
  network approval is withdrawn. The output names the real action for each entry (`Removed`, `Would
  remove`, `Kept`, `Protected`, `Failed`, with the reason) and every `Skipped` kind. A real run ends with
  `uninstall_failed` when the host list or its lock file was not removed, or when the `network-hosts` kind
  was skipped (for example because another process holds the list lock); the message names
  `ww data list --kind network-hosts`.
- Anything inside a git repository (except one rooted at your home folder) or below a
  `target` directory is refused.
- Not removed: your repositories and their `target` directories, saved program versions
  and temporary files (`ww cache purge --all --kind backup`, `ww tmp purge --all`),
  LPAC profiles (`ww sandbox remove-workspace-profiles`), model weights and shared caches.

## Exporter key

`ww observe key generate` stores the metrics exporter key as
`<config root>/werkworker/observe-api-key` (`%APPDATA%\werkworker\observe-api-key` on
Windows; `ww observe key show-path` prints the location). `ww observe key remove` deletes it. The exporter keeps no other data:
telemetry stays in memory and is derived from the session stores on demand.

## Activity and reporting

Run cleanup while builds, installations and affected workloads are idle. Existing
Cargo output locks are checked and held during deletion. On Linux, the command
also takes a best-effort snapshot of this user's process executable paths,
working directories and open file paths; matching entries are skipped. This
snapshot is not a lock against a program starting new work during cleanup.

Reports show IDs, kinds, paths, file counts, allocated sizes and protection
reasons. Active Cargo locks still allow size inspection; unreadable or protected
paths report incomplete sizes (`size_complete: false` in JSON).
On Unix, sizes use allocated filesystem blocks and count hard links
once per entry; other platforms use logical sizes. Hard links to files elsewhere
can make the space actually reclaimed smaller. `--all` skips protected entries;
selecting a protected ID or encountering a deletion failure exits with an error
after printing the report. Purging does not create a session database.
