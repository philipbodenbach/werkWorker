# Stored data, temporary files and caches

These host CLI commands work offline, without a model, session database, or an
interactive terminal. They never run as agent tools. `ww` and `werk-worker` expose
the same commands.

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
| `config` | `config.json`, the saved connection. | `ww data purge --kind config --include-config` |
| `connections` | `connections/*.json`, the connection remembered per workspace. The workspace is shown when a saved session identifies it; state `orphaned` means that workspace no longer exists. | `ww data purge --kind connections` (`--orphaned`) |
| `access` | `workspace-access/v2-*.json`, saved workspace permissions. State `orphaned` means the workspace is gone or the directory was replaced. | `ww data purge --kind access --include-config` (`--orphaned`) |
| `network-grants` | `workspace-access/net-v2-*.json`, the hosts approved for the sandbox's local proxy with `ww sandbox net allow` (the detail names the number of approved hosts). State `orphaned` as for `access`. | `ww sandbox net revoke <host>`, or `ww data purge --kind network-grants --all` (`--orphaned`; no `--include-config` needed) |
| `stray` | `*.tmp` files left by a settings save that did not finish. Younger than 10 minutes they stay protected. `--kind stray` also searches the workspaces of stored sessions for `.werk-<uuid>.tmp` files, lists them, and removes them there when they are older than 10 minutes. | `ww data purge --kind stray` |
| `tools` | Per-user browser runtime and bubblewrap under `$XDG_DATA_HOME` (or `~/.local/share`)`/werk-worker/tools`. They are reinstalled by the installation scripts. | `ww data purge --kind tools` |
| `host-config` | `native-sandbox.json`, the saved sandbox host configuration. Protected while it still points at a Windows provisioning. | `ww sandbox remove`, or `ww data purge --kind host-config --include-config` |
| `observe-key` | The metrics exporter key. | `ww observe key remove`, or `ww data purge --kind observe-key --include-config` |
| `lpac-profiles` | Windows: AppContainer profile folders `werkWorker.v*` in `%LOCALAPPDATA%\Packages`, with the workspace when a saved session identifies it. Listed only. | `ww sandbox remove-workspace-profiles <workspace>` |
| `windows-tree` | Windows process-tree provisioning read from `native-sandbox.json`: manifest, runtime root, workspace and size. Listed only. | `ww sandbox remove` |
| `attachments` | Windows: existing project folders attached with `ww sandbox attach`, read from the provisioning manifest and verified against the real folder and its journal. State `attached`, `partial` (a protection is missing), `drift` (the folder no longer matches) or `journal pending` (an attach or detach was interrupted). Listed only: removing an attachment means detaching it, which restores the folder's original permissions and removes the parent-folder (ancestor) entries it added; the folder and its files are never deleted. | `ww sandbox detach <folder>` |
| `review-findings` | Windows: repository/config metadata in attached folders that a sandboxed run created, or that a launch could not protect (`findings-<id>.json` in the provisioning folder), not reviewed yet. Every launch waits while one is pending. | `ww sandbox review` (and `--accept <path>`); `ww data purge` refuses and points there |
| `sandbox-cargo-cache` | Windows: the sandbox's offline cargo cache `{private temp}\cargo`, filled by `ww sandbox fetch`; one entry holding its contents. Purging empties the folder without deprovisioning; it is refused while a sandbox run (or a fetch) is active, and `--kind all` skips it then. | `ww data purge --kind sandbox-cargo-cache --all` |
| `sandbox-workspace` | Windows: the default workspace `%USERPROFILE%\werkworker-workspace` that `ww sandbox remove` kept while no sandbox is set up (the next `ww sandbox setup` refuses an existing folder). Listed only when it holds files (they are yours: delete it yourself or use `--workspace`); an empty folder is purged by `ww data purge --kind sandbox-workspace --all` (explicit kind only, `--kind all` skips it). | `ww data purge --kind sandbox-workspace --all` |
| `fetch-work` | Windows: leftover `ww-fetch-*` work folders of `ww sandbox fetch` in `%LOCALAPPDATA%\werkWorker\fetch` (manifest copies and staged downloads; removed automatically after 24 hours). Purging is refused while a sandbox run is active. | `ww data purge --kind fetch-work --all` |
| `backups` | Saved program versions (see above). | `ww cache purge --all --kind backup` |
| `temp` | Temporary files (see above). | `ww tmp purge --all` |

`ww data purge` follows the pattern of `ww tmp` and `ww cache`: select an exact ID from
`ww data list --kind <kind>` or one of `--all`, `--expired` (artifacts) and
`--orphaned` (connections, access, network-grants); `--dry-run` never deletes; `--json` prints the
report. Symbolic links and junctions are never followed (an entry that is one is
protected), anything below a `target` directory is refused, and selecting a protected
ID exits with an error. `--kind all` covers every purgeable kind.

- The store and the artifacts are refused while a host (the TUI, `ww run`, `ww rpc`)
  holds the store owner lock: `Another host owns this store`. Close it first.
- The database is always removed together with its `-wal` and `-shm` files and the
  owner lock, never alone.
- Settings (`config`, `access`, `host-config`, `observe-key`) are only removed with
  `--include-config`. `--kind all` without it removes the rest (including the network grants, which need no
  `--include-config`) and reports what it kept.
- A removed kind also removes its folder when that folder is empty afterwards.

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

### Network option of the process sandbox

A sandbox set up with `ww sandbox setup --network` adds three kinds of state, all removed by
`ww sandbox remove` (`--deprovision`) except the approvals:

- four persistent WFP permit filters and two listen blocks beside the seven blocks (verified
  like the blocks before anything is deleted; `--deprovision --dry-run` lists them as
  `network_permit_filters`);
- **one entry of the system loopback exemption list** (the AppContainer package SID of the
  sandbox). Removal reads the list, takes out only that SID, writes the rest back unchanged and
  re-reads it to confirm; the dry run shows `loopback_exemption_present`. If the removal is
  interrupted, run it again: it removes whatever is left;
- `toolchains\net\` inside the runtime folder (CA bundle and probe), which goes with the folder.

Hosts you approved (`workspace-access/net-v2-*.json`) are the `network-grants` kind and stay
until you purge or revoke them (`ww sandbox net revoke`); they grant nothing without a sandbox
that has the network option. The refused-host names of a run are never stored: they live in
memory for the running host only.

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
  `WERK_WORKER_INSTALL_DIR` on Windows, `~/.local/bin` or `WERK_WORKER_INSTALL_DIR`
  elsewhere. Only files named like the installed binaries are considered, and only when
  they are werkWorker binaries (symbolic links and unrelated programs are skipped and
  reported).
- A running program cannot delete itself on Windows. The running `ww.exe` is deleted by
  a short-lived helper script `ww-uninstall-<pid>.cmd` in `%TEMP%` that retries for
  about a minute after `ww` exits and then removes itself and the empty install
  folders; the command prints exactly what was scheduled.
- A Windows process-tree provisioning that still exists blocks the uninstall: run
  `ww sandbox remove` first, because that needs the helper programs this command would
  delete.
- An active host (store owner lock) blocks the uninstall before anything is removed.
- Anything inside a git repository (except one rooted at your home folder) or below a
  `target` directory is refused.
- Not removed: your repositories and their `target` directories, saved program versions
  and temporary files (`ww cache purge --all --kind backup`, `ww tmp purge --all`),
  LPAC profiles (`ww sandbox remove-workspace-profiles`), model weights and shared caches.

## Exporter key

`ww observe key generate` stores the metrics exporter key as
`%APPDATA%\werkworker\observe-api-key` (`ww observe key show-path` prints the
location). `ww observe key remove` deletes it. The exporter keeps no other data:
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
