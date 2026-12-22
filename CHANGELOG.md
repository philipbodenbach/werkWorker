# Changelog

## [Unreleased]

- `werk.fetch_output` saves a job output into a new workspace file (64 MiB, create-only, subject to the host's permission policy); `ww data list --kind stray` and `ww data purge --kind stray` find `.werk-<uuid>.tmp` leftovers in the workspaces of stored sessions; this walk is opt-in (only for the explicit `stray` kind, may show a macOS privacy prompt for protected folders): plain `ww data list`, `ww data purge --kind all --all` and `ww uninstall` never enter a workspace. `werk.fetch_output` reads the real job record (`result.outputs[]`). It is SDK-only: the `ww` binary does not register native tools.
- B0: hard refusals (`.werkworker`, `.git` write, ww config, data and state directories) and step-up asks for the file tools; `werk.fetch_output` refuses both tiers. The protected-path table below supersedes the list of step-up names of this first round.
- macOS process-tree profile: it also reads and maps `/Library/Apple/System/Library/PrivateFrameworks` (only this folder, not the rest of `/Library/Apple/System/Library`), the target of several symlinks below `/System/Library` (for example MobileDevice). Without it, `xcrun` lookups made by `cc` or `git` in the tree failed with exit status 72 under Xcode 16 (tree profile 4).
- Network approvals, one model on macOS, Linux and Windows (design record: [docs/network-approvals-design.md](docs/network-approvals-design.md); commands: [docs/sandbox-commands.md](docs/sandbox-commands.md#network-approvals)). A run's approved hosts are merged for every tool call from the session policy, the hosts of the process and the user host list. Approved hosts are for process tools only; the browser never uses them. The old per-project approvals are gone (see the entries below).
- User host list and CLI: `ww sandbox net allow --global <host[:port]>` (or `--global --preset <name>`) stores hosts for every project in `<config>/werkworker/network-hosts.json` (`XDG_CONFIG_HOME` if absolute, else `~/.config`; Windows `%APPDATA%`); at most 256 entries and 64 KiB; read with the trusted-file checks of `native-sandbox.json` (no link, owner you or, on Unix, root, or, on Windows, Administrators or SYSTEM, not writable by others), written under `network-hosts.lock`, never rewritten when it does not parse. `ww sandbox net allow`, `list` and `revoke` now work on macOS too (no durable folder identity needed). Every global `allow` asks `[y/N]`, also for one host (before, only presets asked); it asks only when stdin and stdout are terminals, so scripts need `--yes`. `allow` without `--global`, the old `--project` and `--session`, and `revoke` without `--global` fail with `net_scope_required`. Approvals saved per project by older versions (`workspace-access/net-v2-*.json`, Linux ext4 and Windows NTFS) are no longer read, so runs that relied on them have no network until you approve the hosts again; `ww sandbox net list` names leftover files and `ww data purge --kind network-grants --all` removes them. The last `revoke` deletes the list file and leaves the lock file (the receipt names `ww data purge --kind network-hosts --orphaned`); the receipt and hint wording changed (a denied host is offered only as `ww run --net-allow <host>`, plus a pointer to `ww sandbox net allow --global` without a host name). `list` shows the state (missing, loaded, untrusted, invalid, unavailable) and exits 0 for an unusable list.
- Presets: the `rust` preset is `index.crates.io` and `static.crates.io` only (no `crates.io`, the API host of `cargo publish`), so `cargo search` and `cargo publish` in the sandbox need `crates.io` approved on its own, and a run with `--net-preset rust` or a remembered approval asks again because the host set changed; the `github` confirmation names that `github.com` accepts pushes; `Preset` has the new fields `summary` and `note`.
- Process session hosts and flags: `ww tui`, `run`, `resume` and `rpc` accept `--net-allow <host[:port]>` (repeatable), `--net-preset <name>`, `--net-user-hosts` and `--net-off`, before or after the command (every other command refuses them with `invalid_arguments`). The hosts of the flags and the `net.proxy` grants of a `--grants` file live in memory for the process and are never stored with a session. `ww run`, `ww tui` and `ww resume` read the user host list by default; `ww rpc` only with `--net-user-hosts` (without an absolute configuration folder that fails with `network_hosts_unavailable`). A `net.proxy` deny or hard-deny in `--grants` switches the network off for the whole process (the list is not read; `--net-allow`, `--net-preset` or `--net-user-hosts` with it are refused). `--net-off` makes one process use no approved host from any source (list, flags, `--grants`, a host's session policy); it stores nothing, so a session reopened without it gets its hosts back, and it cannot be combined with `--net-allow`, `--net-preset` or `--net-user-hosts`. `--grants` is now read at the start of tui, run, resume and rpc (a bad file fails earlier), and a malformed `net.proxy` entry in it, which was skipped silently, stops startup with `net_grant_invalid`. `net.proxy` grants are never restored from storage: `open_session` and `SavedPolicy` drop them.
- Untrusted list: a user host list that exists but fails a trust check (`network_hosts_untrusted`) or does not parse (`network_hosts_invalid`) makes every sandboxed process start of a process that reads the list fail before the program starts, even with no other host approved; the session and the model get the code and a fixed text without the path (the path shows at startup, in `list` and in the doctor). The status is `failed` with `executed: false`. A process with `--net-off` or a `--grants` deny does not read the list and fails nothing. The same holds while an approval is pending: the engine computes the hosts again after every wait and before the start, so a list that breaks meanwhile refuses the start. A read failure of the list is `network_hosts_untrusted` for `allow` and `revoke` too, as for a run.
- Data lifecycle: the new `ww data` kind `network-hosts` (the list, its lock file and the temporary files of its writes; the list shows as loaded, untrusted (with the reason: link, owner, mode) or invalid (with a pointer to `ww sandbox net list`, because that reason can quote entries); never with host names or file content). Deleting the list needs `--include-config` (`data_include_config` otherwise); `--orphaned` selects a lock file left without a list and temporary files; `--kind all --all` without `--include-config` keeps the list; purge runs under the list lock and deletes nothing while another process holds it (`cleanup_blocked`); `ww data list` has a new kind entry between `network-grants` and `stray` and its JSON follows. `ww uninstall` now removes the list too (every global approval is withdrawn), prints each entry's real action and every skipped line, and fails with `uninstall_failed` when a list entry was not removed or the kind was skipped. New `ww data list` detail texts: `network-grants` "names N hosts, not used" (legacy, never read), `access` "holds N net.proxy entries, not read"; the `network-grants` kind now only holds legacy files and `stray` no longer covers the list's temporary files.
- Approval binding: the sandbox description of a networked process has the new key `hosts_digest` (SHA-256 over the sorted `host:port` entries; also in the doctor's `capabilities.process.contract` when that view has hosts). A remembered approval for a networked run asks once more (offline approvals are unchanged), any change of the host set (add, remove or replace, from any source) asks again, not only a change of the count, pending networked approvals prepared by an older version end in `sandbox_contract_changed` after the update, and a resumed action whose hosts changed meanwhile ends in `sandbox_contract_changed` without a new dialog (new texts). A host set that changes while an approval is pending (a revoke, an added host, a `net.proxy` deny) also ends in `sandbox_contract_changed` at the start, `failed` with `executed: false` (on a sandbox that cannot serve hosts, an added host ends in `network_unavailable` instead, because the failure rule runs first): a call that has not started uses the hosts current at its start, a running job keeps its own. A policy change (a revoke, a `net.proxy` deny) applies to every call whose start is not announced yet; the list file counts as it was at its last read, just before the start. Browser tools never use the approved hosts. The approval prompts of `ww run` and the TUI list "Reachable hosts" with their origin (your user list, this process, the session policy; at most 20). The RPC approval request has the new additive display-only field `description.reachable_hosts` (`[{host, from}]`, not part of `arguments_hash`); approved host names are now stored with sessions (approval requests, exports, events).
- Failure rule: a process start that carries approved hosts but cannot get the network now fails before the program starts, on every platform and every backend, with `network_unavailable` (reason, fix for the platform, and the way out `--net-off` or `ww sandbox net revoke --global <host>`) or `sandbox_network_ca_missing`; it never runs without the hosts or "offline with a note". Only the macOS and Linux process-tree profiles (with a trusted CA bundle) and the Windows process tree set up with `--network` can serve hosts; the single macOS and Linux profiles, LPAC and a Windows tree without `--network` fail every such start (with a global list, until you revoke the hosts, start with `--net-off` or set up a sandbox with network support). The check runs in the engine before any approval, at preparation, at execution and at launch (`failed`, `executed: false` also for a failure that only shows at execution or launch, and for `sandbox_contract_changed`, never a validation error); a failed `process.start` job status carries the `message` of the two codes. The Windows run-time codes `network_probe_failed` and `proxy_bind_failed` are now reported as `network_unavailable`; the local note `net_unavailable` ("runs without network") is removed. Windows fence probe: only a real verdict is cached until `ww` restarts, a cancel or a probe that could not run is not cached, and a probe whose cleanup is unconfirmed fails the run with `cleanup_failed` and engages the cleanup gate. At startup `ww` prints one notice when hosts exist and the sandbox cannot serve them, and `ww sandbox net allow --global` and `net list` end with a hint on every platform.
- Doctor: `ww sandbox doctor` has the section "Network approvals" (both routes, the path and state of the list, why a session does not read it, for example "it was started with --net-off"), the Problems "Network approvals" (unusable list) and "Network support" (hosts exist and the sandbox cannot serve them), and one line in "Network"; the TUI Sandbox tab can show "needs attention". `ww sandbox doctor --json` has the new top-level key `network_hosts` (`path`, `state`, `hosts`, `routes`, `readers_refuse_sandboxed_starts`, `refusal_code`) and the new `capabilities.network_proxy` = `{available, error?}` (additive, `schema_version` stays 2); the doctor's own probe run carries no hosts.
- New error codes: `net_scope_required`, `network_hosts_unavailable`, `network_hosts_untrusted`, `network_hosts_invalid`, `network_hosts_limit`, `network_hosts_lock_timeout`, `network_hosts_read_failed`, `trusted_file_untrusted`, `trusted_file_too_large`. Changed guide texts: `network_unavailable`, `sandbox_network_ca_missing`, `network_probe_failed`, `proxy_bind_failed` (the run did not start; way out `--net-off`), `workspace_identity_unavailable` (no longer about networks). `--net-user-hosts` without a configuration folder gives `network_hosts_unavailable` (it was `invalid_arguments`). The CI end-to-end runs (`scripts/macos-tree-e2e.py --network`, `scripts/linux-tree-e2e.py --network`) approve the `rust` hosts in the user host list of a private configuration folder and prove on disk that no list, lock or temporary file is left.
- SDK source changes (network approvals): removed `NativeSandboxConfig::net_grants_file` and `net_proxy::grants::{NetGrants, file_for, is_active, load, active, write_atomic}`; new `#[serde(skip)]` fields `NativeSandboxConfig::{net_session_hosts, net_user_hosts_file, net_off, net_allowlist_origins, net_setup_error}` and `NativeSandboxConfig::apply_effective_hosts`; new `Sandbox::network_readiness(lease)` and `Sandbox::network_support()`; new `net_proxy::{effective_hosts, effective_hosts_for_process, effective_hosts_from_files, EffectiveHosts, NetHostOrigin, NetHostOrigins, cargo_online, is_canonical_entry, network_denied, strip_net_proxy_grants}` and the module `net_proxy::user_hosts` (including `PurgeLock`, `LockFileOutcome`, `KEPT_WITH_LIST`, `remove_file_retrying`); new `Allowlist::{add_entry, from_policy_with_entries, canonical_entries, digest}` and `extend_active` now returns the entries it added; `Preset` has `summary` and `note`. **Breaking:** `NetworkObservation` lost its field `unavailable`, so code that builds or destructures it must drop it. Behavior: SDK hosts supply network approvals again after each start (`net.proxy` grants are not restored), and `net.proxy` grants an SDK caller puts in a session policy stay in the stored row until the next reopen strips them; a sandbox that cannot serve approved hosts fails the process starts, while `execution_description` still says `network: false` for it. On Windows, `windows_provision::NetworkAccess::Unavailable` is now `Unavailable { code, message }` (it was `Unavailable(String)`).
- Sandbox approvals are asked again: macOS single-process profile 10, the new macOS tree profile 4, Linux tree profile 4, and the Linux single-process (default) descriptor, which now carries `protected_paths` and the hash of the start gate (`unset PWD; exec "$@"`).
- One protected-path policy on macOS, Linux and Windows: werkWorker state (`.werkworker` at any depth and werkWorker's own folders), `.git`, the auto-run files (`.husky`, `.vscode`, `.github/workflows`, `.idea`, `.devcontainer`, `.pre-commit-config.yaml`, `.cargo/config.toml` and `.cargo/config`, `rust-toolchain.toml` and `rust-toolchain`, `.npmrc`, `.yarnrc.yml` and `.yarnrc`, `.pnpmfile.cjs`) and secrets (`.env*` except `.env.example`, `.env.sample` and `.env.template`, `*.pem`, `*.key`). File tools: state refused, `.git` write refused, auto-run writes and secret reads and writes only after "Allow once", and `files.search` never returns the content of a secret (`skipped_protected`). Commands: macOS prevents writes (and reads of state and secrets) with Seatbelt rules, Linux mounts existing objects read-only or masked and detects new ones after the run, Windows keeps its deny entries and now blocks the next start for table-named objects the sandbox made. Repository and auto-run names are exempt below `node_modules`, `site-packages` and `dist-packages`. Sandboxed commands cannot commit to an existing repository or install hooks in it. `git init` differs by platform: a new repository is refused on macOS, and found after the run on Linux and Windows (on Windows the new repository is also inert, because git refuses a repository the sandbox account owns). Use `cargo new --vcs none`, or clone or `git init` on the host. See [Protected paths](docs/security.md#protected-paths) and [per platform](docs/cross-platform-sandbox.md#protected-paths-on-each-platform).
- Post-run check on macOS and Linux: after every sandboxed run a second walk finds protected objects the run made or changed. Findings block the next sandboxed command in that workspace (`sandbox_review_required`) until `ww sandbox review` lists them and you accept each (`--accept-id <id>` for exactly one finding, which also drops a pending check, or `--accept <path>`). The check is pending until it can finish; at most 1,000 findings are kept per workspace. New error codes: `sandbox_review_required`, `sandbox_workspace_holds_ww_state`, `sandbox_scan_limit`, `sandbox_scan_unsafe`, `sandbox_review_store_unusable`.
- Payload environment on macOS and Linux: git settings only through environment variables (`GIT_CONFIG_COUNT` with an empty `credential.helper`, `core.hooksPath=/dev/null`, `core.fsmonitor=false` and `safe.directory`), plus `GIT_OPTIONAL_LOCKS=0` and `HUSKY=0`. The descriptor lists them.
- `ww data list --kind review-findings` lists the review store of macOS and Linux (workspaces, findings with ids, pending checks); `ww data purge` never clears a finding; `ww uninstall` removes the store after its dry run listed the open findings.
- Windows: the proxy token is redacted from the output of network runs too. Attach and every start are stricter: attach refuses a folder that holds a table-named object the sandbox owns or a link inside protected configuration, and a table-named object the sandbox made can only be deleted (`review_unresolved`). The attach refusal has the code `attach_sandbox_object` and ends with the way out: delete the object, or move it out of the folder. Attachments made by an older version must be detached and attached once. Never add a repository folder the sandbox made to `safe.directory`.
- Texts and review listings no longer put a name that the sandbox chose into a command. Commands in werkWorker texts use the literal `"<path>"`. A link text names the kind: a folder link means `rmdir "<path>"` in Command Prompt, a file link or a file with several names means `del "<path>"`, and never `rmdir /s`, `del` on a folder link or PowerShell `Remove-Item` on a link. The detach note for a leftover file made by the sandbox gives the way out (delete it, recreate it yourself) when the file has a table name, and keeps `takeown` without `/r` and `icacls /reset` on that file for any other file. Every finding in `ww sandbox review` has an id on every platform, and the listing leads with `ww sandbox review --accept-id <id>`. `--accept-id <id>` now works on Windows too (dropping a pending check stays macOS and Linux only). `--accept <path>` stays for scripts or a path you type; never paste a listed path into a command line. A finding whose name holds shell-active characters (`$`, backtick, `'`, `"`, `%`, `!`, `;`, `&`, `|`, `(`, `)`, `<`, `>` and the typographic quotes U+2018 to U+201E) gets a warning line. The old `ww data` hints name `--accept-id <id>`. On Windows the guide title of `attach_sandbox_object` is now "Attach refused: protected configuration needs attention".
- Hard links and the file tools (macOS and Linux): `files.read`, `files.read_image`, `files.edit` and `files.insert` refuse the content of a regular file with more than one name when it is requested under a free name (`protected_path`, "This file has several names (hard links) and may be a protected file, such as a secret, under another name; file tools do not return its content"). Inside `.git` and dependency trees such files are read, and so are files requested under a name that you approved once. `files.search` skips such a file and counts it in `skipped_protected`. Writes replace the file by rename and never show its old content. On Windows the file tools already refused every file with several names. If a sandboxed command made a secret file, delete it and create it yourself before you put secrets into it.
- werkWorker's own folders are protected for every value of `XDG_CONFIG_HOME`, `XDG_DATA_HOME` and `XDG_STATE_HOME`: unset, empty, relative or absolute.
- Windows: a secret file that you make after the attach (`.env*`, `*.pem`, `*.key`) is protected at the next start, also below dependency trees and inside protected folders (not inside a protected folder that the sandbox owns). The receipt names it. A file with several names, or one of another account, is noted as not protected. A folder that cannot be listed, or a scan that reaches its limit, gives a "NOT checked" note and never refuses the start. The journal has two new fields: `secret_patterns` (only for project `secret` lines) and `raw_env_secret` (only when true). Every journal that this version writes carries `owners_checked`, so a werkWorker from before that field cannot read it: detach with this version before a downgrade.
- Windows receipt order: findings first, then the table-name notes of the pre-run scan, then the repository notes, then the report-only notes, then the secret lines (at most 10, then one summary line).
- No hash or comparison of a protected file reaches the model. `verification.paths`, the entry checks of the browser (validation and `entry_sha256`) and `files.write` with `expected_hash` on a file with several names answer `protected_path` for werkWorker state, secrets and files with several names (outside `.git` and dependency trees). The working-state observation shows such a file as `unverified`. An existing file with several names can therefore no longer be replaced with `files.write`: remove the other name first.
- The browser's workspace server answers 403 for werkWorker state, secrets and files with several names (outside `.git` and dependency trees).
- Linux: the start gate also guards the default profile (`unset PWD; exec "$@"`), a program that does not exist exits 127, and a bubblewrap setup failure is reported as `sandbox_unavailable` with bubblewrap's message (at most 4 KiB).
- SDK source changes: `ToolContext.native_jobs` became `native_receipts`; `ToolResult` has the new public field `ww_receipt`, so struct literals need `ww_receipt: None`; new `WerkClient::output(id, limit)`.
- A native task call that the server definitely rejected now returns the server's error code instead of `outcome_unknown`.
- The A error codes (inference codes in `error.details.inference_code`) apply to the Werk transport only; other backends keep their raw error mapping.
- Hardening round: one folder resolver, one trusted-file model for the configuration folder, a check of the bubblewrap launcher, and fixed text for network setup failures. Details: [Trusted files](docs/security.md#trusted-files-in-the-configuration-folder) and [Folders and environment variables](docs/cleanup.md#folders-and-environment-variables). Each line names what you have to do, if anything.
  - Folders: a relative `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME` or `XDG_CACHE_HOME` (and, on Windows, `APPDATA` or `LOCALAPPDATA`) is ignored, as the XDG specification says, and the next fallback applies. Before, some places (the host configuration root, the session store, the exporter key, the bubblewrap and browser tool folders, the uninstall folder) used it against the current folder, so a user could have two configuration folders. `ww data list` prints one note per ignored variable (`Note: <VAR> is relative and ignored; using <folder>`; the JSON has `ignored_variables`). `ww data purge`, `ww uninstall` and `ww cache list|purge` refuse with `cleanup_path` and name the variable while a variable they depend on is ignored, so that no deletion goes to a fallback folder. Set the variable to an absolute path, or unset it.
  - A relative or empty `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA` or `WERK_WORKER_INSTALL_DIR` is not used (an empty value counts as unset); `ww uninstall` no longer works in a relative install folder. On Windows the data folder `<data>/werk-worker` is now also protected from the file tools, and on Linux the account home from the passwd entry is refused as a toolchain folder also when `$HOME` is unset.
  - Links: a link at `werkworker` (the anchor `<config root>/werkworker`) or at any folder below it is refused for every file in it; Unix used to follow it. Windows refuses every reparse point on the chain. Replace the link with a real folder, or link `~/.config` instead.
  - Writable folders: a configuration folder that group or others can write (older versions made them with the umask, 0775 under umask 002) is refused with the fix command `find '<anchor>' -type d -exec chmod go-w {} +`; it changes folders only. A file that others can write is refused with "check its content, then `chmod go-w`, or delete it"; `chmod -R go-w` is not advised any more, because it also made unchecked files trusted. Run the folder command once after the update.
  - Untrusted files: an untrusted `config.json` is not used (the form starts from defaults and shows the reason; Continue needs a trusted connection file), an untrusted `connections/<fp>.json` is not used and shown as one line, and an untrusted `ui.json` gives the Compact layout with the reason once. Untrusted saved grants (`workspace-access/v2-*`), profiles (`profiles/*.toml`) and the observe key are loud errors that carry the fix. Before, these files were read without any check. Fix the file as the message says, or delete it and let ww write it again.
  - macOS: an extended ACL entry that lets another account write (`admin`, `staff` and `everyone` included) now fails the check for the file and for every folder of the chain; the fix is `chmod -N '<path>'`. New files and folders are created without inherited ACL entries. A file system where the ACL cannot be read (SMB, FAT) makes the files untrusted.
  - Windows: the owner of the file and of every folder of the chain must now be the user, Administrators or SYSTEM (before, only the access list was checked for folders); a folder with another owner is refused, so replace it with a folder you own, and a file with another owner is refused, so delete it. Any allow entry that is not a plain allow entry (for example an object or callback entry) is refused whatever its mask; remove it with `icacls`. Folders are created top-down, each only inside a checked folder. Replacing a file is atomic everywhere. When another process wins the race to create a folder above the anchor, that folder only has to exist (nothing above the anchor is checked, as on the other platforms).
  - A regular file where a folder of the configuration path should be counts as "no file" on every platform (before, Unix refused it and Windows treated it as missing), so a start runs as if the file were missing. Writers still refuse. `ww data list` now lists a configuration file that cannot be inspected (a folder without search permission) as `untrusted: <reason>` and protects it from a purge; before, it was left out of the listing while the start refused.
  - Text changes: the failure to find the configuration folder says "No absolute XDG_CONFIG_HOME or HOME (relative values are ignored)" (Unix) or "APPDATA is not set or not absolute" (Windows) instead of "not set"; the open failure of a trusted file reads `<path> cannot be opened as a plain file: <error>` on Windows too (before, `Cannot open <path>: <error>`); the Continue step of the setup shows `The connection could not be saved (<code>): <message>. It is used for this start only.` when the save of the connection fails (before, it said nothing).
  - SDK source changes (hardening round): `pub mod user_dirs` is new, the one resolver of the configuration, data, state, cache and home folders (relative values are ignored, and the result lists the ignored variables); `#[doc(hidden)] pub mod trusted_file` is new and serves ww itself, with no stability promise for SDK code.
  - Codes (scripts that read them must adapt): a reader that cannot inspect something that exists (a failed `fstat`, a failed folder open) now gives `trusted_file_untrusted`, or `network_hosts_untrusted` for the host list, instead of `io_error`; the host configuration (setup, remove, status, the start) gives `invalid_sandbox_config` for a failed stat other than "not found", and `ww data` lists the entry as `untrusted: <reason>` (also for `EACCES` at the open or at a folder), `unreadable: <reason>` only when an I/O error hit while the content was read after the checks passed, or `invalid: <reason>` when a trusted host file is not a valid configuration (before, that case said `unreadable:`). Writers and the lock open keep `io_error` for an operating system failure. The inspection text is now `cannot inspect <path>: <error>`; before, it was `cannot inspect: <path>: <error>`. Check order on every platform: file type, the file's owner, mode and ACL, every folder up to the anchor, then size, then content, so "untrusted" wins over "too large" (Unix said "too large" first).
  - The start now fails with `invalid_sandbox_config` when the host file cannot be inspected (for example `EACCES` on its folder). Before, it was treated as "no host file" and the default profile ran. `ww sandbox doctor --audit` keeps its lenient fallback. Fix the permissions, or remove the file.
  - `ww sandbox setup` (macOS and Linux) changes folder modes only and never a file, because a writable file may hold another account's content. A loose host file is refused; other loose files under the folder are listed under "Files to check" with the advice. A folder that is not yours is refused also when it is not writable, and so is a link at a folder. The JSON `folder_fix` has a new shape: `path`, `folders` (`path`, `mode_before`, `mode_after`) and `files_to_check` (`path`, `reason`); it replaces `entries` and `links_left_alone`. Scripts that read it must adapt.
  - `ww uninstall` refuses with `uninstall_provisioned` while `native-sandbox.json` is present but untrusted, unreadable or invalid, because ww cannot tell then whether a sandbox provisioning exists; `ww data purge --kind host-config` protects that file with the same text. Fix the file, run `ww sandbox remove` if a sandbox is set up, then run `ww uninstall` again. `profiles/*.toml` are kept (you write them), and so is the folder `werkworker` while they exist.
  - The observe key: `ww observe key generate` creates the file exclusively (mode 0600, on macOS without inherited ACL entries, on Windows with the protected access list); an existing key or a link at its path gives `observe_key_exists` and nothing changes. `--force` replaces the key atomically, and a failed replace keeps the old key. A key file that is not valid UTF-8 gives `observe_key` (before, `io_error`). The read is bounded at 4,096 bytes.
  - `ww data`: `ui.json` joins the kind `config` (limit 65,536 bytes; purged with `--include-config`, removed by `ww uninstall` without `--keep-data`). An untrusted host configuration or access file is listed as `untrusted: <reason>`, and the cargo-cache purge never takes its folder from an untrusted host configuration.
  - Error catalog: the text of `trusted_file_untrusted` changed (title "Configuration file failed a safety check"; the files are named, and the message carries the fix), and `trusted_file_too_large` is titled "A trusted file is too large" (before, "Host file is too large").
  - Linux: ww checks the bubblewrap launcher before it runs it, whatever its source (`/usr/bin/bwrap`, the hand install in `<data home>/werk-worker/tools/bubblewrap`, `--bubblewrap PATH`, a library caller). The canonical file and every folder from its anchor down must be owned by you or root and not writable by group or others; the anchor is `<data home>/werk-worker` for a launcher inside it, else the file's own folder. A failure gives `sandbox_unavailable` ("Bubblewrap launcher <path> is not trusted: <reason>") before anything runs. A hand install made under umask 002 is refused until you run the folder command once (see [Setup](docs/setup.md#bubblewrap-linux)). The text for a missing launcher is now the same at the start and in the approval description (`...; no host fallback`).
  - Network failures (R7-2): the details of `network_unavailable` and `sandbox_network_ca_missing`, which reach the model, are now fixed sentences or the kind of the system error. They hold no path, host name or lower error message; the fixes keep their system paths. In a network run on macOS a failed start gate check shows no text of the check: a proxy-related failure gives `network_unavailable`, any other gives `sandbox_unavailable` ("The sandbox process failed the start gate check; run `ww sandbox doctor` and retry"). Two causes are not shown any more, and a follow-up may add a local log: why the allowlist proxy could not start (for example a busy port), and which gate check failed on macOS. `ww sandbox doctor` shows persistent causes; on Windows its JSON has `capabilities.network_proxy.cause` and its text a `Cause:` line, shown only to you.
  - Fixes and docs: `ww tmp purge` and `ww sandbox remove` on macOS could wrongly report "a live job holds its lock" when another thread forked at the same moment; the probe now releases its lock. The release build scripts refuse to package a binary that contains the test seam `WW_TEST_TREE_TEMP_DIR`. `docs/cli.md` is generated only (and now covers `observe`); the explanations of the `sandbox` and `observe` commands moved to [docs/sandbox-commands.md](docs/sandbox-commands.md), and the links to `cli.md#network-approvals` now point to [sandbox-commands.md#network-approvals](docs/sandbox-commands.md#network-approvals). The `--net-user-hosts` help text names when `tui`, `run` and `resume` do not read the list.

## [0.3.3] - 2026-11-10

### Changes

- fix(): pipeline release (`bb16c1b76801`)

## [0.3.2] - 2026-11-10

### Changes

- fix(): pipeline release (`85b44e947a95`)
- fix(): pipeline release (`06039d330573`)
- fix(): pipeline release (`8f4abb594502`)
- fix(): pipeline release (`ced76dc1fd24`)

## [0.3.1] - 2026-11-09

### Changes

- fix(): pipeline release (`f899d38cac57`)
- fix(): pipeline release (`c322b56c8a9a`)

## [0.3.0] - 2026-11-07

### Changes

- feat(): subagent settings (`6018c67c8b38`)
- feat(): subagent settings (`5f69e135680d`)
- feat(): subagent settings (`4aad968ea0da`)
- feat(): subagent settings (`3f8de6d671e6`)
- feat(): subagent settings (`a6b52d8a370f`)
- fix(): backend installer (`886027000ec9`)
- feat(): subagent settings (`a285746cf498`)
- feat(): subagent settings (`9c3105a8af85`)
- feat(): subagent settings (`12cc332720ef`)
- feat(): subagent settings (`99094d55e7de`)
- feat(): subagent settings (`eec9787aff4b`)
- feat(): subagent settings (`6aa5a6f44d47`)
- feat(): subagent settings (`1404ab229c15`)
- feat(): subagent settings (`99c69c449b0e`)
- feat(): subagent settings (`cbf73a7f6d75`)
- feat(): subagent settings (`d8c7e0ec9c50`)
- feat(): browser agent (`186463bc5f04`)
- feat(): browser agent (`bbb515b5f40c`)
- feat(): browser agent (`3ad6b0a9bc30`)
- feat(): browser agent (`679002b9c6c4`)
- feat(): browser agent (`17baa6d9419c`)
- feat(): expand cli (`1f0a0c4dd3f5`)
- feat(): expand cli (`a86e97957d54`)
- feat(): expand cli (`13adb9387898`)
- feat(): expand cli (`4ef56b7f35a1`)
- feat(): expand cli (`1c4f5d78a6f4`)
- feat(): expand cli (`478fef38e1ed`)
- feat(): expand cli (`faefa4ca6fcd`)
- feat(): expand cli (`59fc059bd9ce`)
- feat(): expand cli (`352190a0103f`)
- feat(): expand cli (`409c15329998`)
- feat(): expand cli (`84b0f3417734`)
- feat(): expand cli (`a809051f4c6e`)
- feat(): expand cli (`ddc5f5bd9eac`)
- feat(): expand cli (`4fe310485770`)
- feat(): expand cli (`33ac129deccf`)
- feat(): expand cli (`3c8794af63f3`)
- feat(): expand cli (`2971037f4a39`)
- feat(): expand cli (`02ff56f3e0d9`)
- feat(): expand cli (`5c46e93ff66f`)
- feat(): expand cli (`d2dc974f7ca7`)
- feat(): add jspaint experiment (`883502b09221`)
- feat(): add jspaint experiment (`8706cce376bb`)
- feat(): expand cli (`4494141dead3`)
- fix(): pipeline release (`e155be441ab5`)
- fix(): pipeline release (`1f5fb88b4a1b`)

## [0.2.0] - 2026-10-26

- Persist validated rolling-context selections across turns and resumes; use
  local sizing to bound remote candidate counts while retaining complete-request
  admission under current Werk Protocol limits and reasoning settings.
- Detect ineffective compaction, stop unsuccessful repeated pruning, record
  planning cost/progress, and suppress duplicate TUI compaction notices when the
  working selection is merely reused.

- Add `/effort` and `/reasoning` chat controls with protocol-owned model tiers,
  effective defaults and availability. Session choices persist and apply to new
  parent/subagent requests while in-flight request settings remain stable. A small
  arrow-key slider offers only valid values above the input.
- Replan when steering arrives during context construction or before a model
  retry. Show separate queued/delivered notices and retain user corrections
  through compaction; task planning and verification must reflect updates.
- Preserve current coding file receipts after compaction, stop retaining stale
  directory listings as setup evidence, and explain existing-file edits without
  recommending unavailable write parameters. Repeated reads get bounded,
  persisted recovery decisions before a run-wide repetition failure.
- Deliver completed subagent reviews during parent work without waiting for
  running siblings or duplicating results at final synthesis.

- End runtime feedback turns explicitly for assistant-prefill backends, preventing
  output-limit notices from being returned as completed work. Empty/echoed replies
  now use bounded, resume-safe recovery instead of false completion.
- Keep generation recovery tied to the newest discarded attempt within the same
  bounded episode, including saved states that previously suppressed that notice.
- Evaluate rolling compaction cumulatively when an image-position change or
  retained evidence makes the first shortened candidate temporarily larger.
- Keep initial image turns ahead of adaptive context observations, allowing
  recovery from large failed writes without discarding their proposed content.
- Batch eligible history omissions before remote token counting, preserving full
  counting and admission for the selected request while reducing planning calls.
- Independent adaptive recovery for truncated tool receipts and discarded model
  generations, with bounded delivery and migration of legacy aid snapshots.
- Shorter bundled profile prompts and immutable scoped project context for new
  CLI sessions; missing rules defer tool proposals for a fresh model decision,
  while existing SDK embedded profiles and saved sessions retain their contract.
- F5 `/settings` editor for session profiles, access presets, individual tools
  and skills, with optional project defaults for new chats and separate
  host-owned workspace permissions. Session reconfiguration preserves history
  and rejects changes during active or interrupted work.
- TUI text selection with Ctrl-C/right-click copy, Ctrl-V/right-click paste,
  safe multiline bracketed paste, native terminal selection via F6, and
  independent mouse-wheel scrolling for conversation, request, sidebar,
  inspector and input panes.
- Compact chat layout by default, with inline magenta question/approval cards,
  keyboard-selectable answers, freeform replies and a persisted F4 `/view` menu
  switching between Compact and the existing Cockpit layout.
- Addressed approval/question cards, F2 permission inspection and
  clearer profile/access setup guidance; F3 opens selectable live subagent details.
- PTY regression for two child agents, addressed approvals/questions and retained
  tool results; slash commands remain available while an agent asks a question.
- Accept omitted empty capability operation lists from Werk during connection
  discovery, fixing the setup's `invalid_json` failure with Werk 1.9.1.
- Automatically load interactive connection defaults and optional local API keys
  from the selected workspace's `.werkworker/werk-config.json` and `secrets.json`.
- Interactive TUI server/authentication/model setup, masked key entry, persistent
  global settings, project save destination and `/setup` reconnection.
- Project instruction snapshots with werkWorker/AGENTS/CLAUDE priority, scoped
  directory chains, custom named profiles and separate tool/skill/test preferences.
- Session-only workspace access choices, display-only project permission requests,
  configurable TUI output reservation and clearer bare HTTP 401/403 errors.
- Real PTY setup regression in CI and documented configuration/security experiments.

- Parallel child agents with isolated conversations, scoped tools, nesting limits,
  shared request budgets, cancellation and durable parent/child records.
- Conservative inference admission from Werk deployment diagnostics or
  WerkProtocol observability, with a one-request fallback for unknown capacity.
- Operation leases for shared workspaces, TUI `/agents` and addressed child
  approvals/questions, SDK/RPC controls and `--execution-config`.
- Enforced provider context/output limits, automatic rolling compaction within
  long runs, bounded recovery from smaller server limits and nonretryable token truncation.
- Reproducible scheduler benchmark, raw results and subagent regression coverage.

- Initial async agent SDK, Werk adapter, durable sessions, scoped tools and Linux sandbox.
- Native platform packaging and installers for Linux, Windows and macOS.
- Interactive agent terminal with the werk top color palette and the short command `ww`.



[0.3.0]: https://github.com/philipbodenbach/werkWorker/compare/v0.2.0...v0.3.0

[0.3.1]: https://github.com/philipbodenbach/werkWorker/compare/v0.3.0...v0.3.1

[0.3.2]: https://github.com/philipbodenbach/werkWorker/compare/v0.3.1...v0.3.2

[Unreleased]: https://github.com/philipbodenbach/werkWorker/compare/v0.3.3...HEAD
[0.3.3]: https://github.com/philipbodenbach/werkWorker/compare/v0.3.2...v0.3.3
