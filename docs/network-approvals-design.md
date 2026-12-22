# Network approvals: one model for macOS, Linux and Windows (design record)

**Status:** design record of the network approvals round (December 2026), as decided and as built. It
keeps the decision ids (E1, D1 to D14) so that code comments, the changelog and later rounds can refer to
them. Where this record and the code disagree, the code, the [sandbox commands](sandbox-commands.md#network-approvals) and
[security](security.md#network-approvals) are authoritative.

**Decided by the user, December 2026:** option E1 = (A), remove the per-folder saved network approvals
everywhere (section 8); one loud failure rule on all platforms (3.8); round order: this round, then the
configuration-folder hardening (section 7), then phase 2 (section 6). A first version of this design was
reviewed independently; its findings are part of the text below.

## 1. Goal, scope and binding constraints

1. Sandbox network approvals (`net.proxy`, the per-run host proxy) behave identically on macOS, Linux and
   Windows, on every filesystem. Rule of the user: central security concepts must not diverge.
2. Security first:
   - default deny;
   - nothing in a repository grants network access;
   - sandboxed code cannot change approvals;
   - every approval is visible, revocable and purgeable;
   - nothing becomes wider than the user chose.
3. `ww` works standalone and with any backend. The client/server split is binding: a trusted host chooses
   authority at startup (`src/transport.rs`). The library stays policy-neutral.
4. Everything stored can be listed, checked with a dry run and deleted (`ww data`).

**Out of scope, but named honestly.** Other network approvals are stored in the saved tool policy
(`SavedPolicy`) and diverge the same way: `http.fetch` origins, connectors, browser site rules. They belong
to phase 2 (section 6).

## 2. Before this round (facts)

**Enforcement.** One proxy (`src/net_proxy`) on all three platforms. The allowlist is built in one place per
tool call: `context_for` in `src/api.rs`. The backends only read the result.

**Sources of approved hosts:**
- **Session policy grants.** These come from `--grants` (the CLI, or the RPC host at startup) and from the
  SDK. The policy is part of `SessionData` and is saved with the session. `open_session` restores it only
  where a durable folder identity exists.
- **A per-folder saved file** (`workspace-access/net-v2-<fp(identity)>.json`).
  - `--session` meant eight hours of wall-clock time; `--project` meant until revoked.
  - It existed only with a durable identity: Linux ext4, Windows NTFS, never macOS.
- **`remembered_grants`.** The approval flow never filled them for `net.proxy`.

**Hints.** On every platform they printed `ww sandbox net allow <host>`, even where that command always
refused.

**Approval binding.** The descriptor carried the host count, not the hosts. A reused approval ("allow for
session", similar approvals) therefore also covered a later run with *different* hosts of the same count.

**`config.json`.**
- It holds connection settings only.
- It uses `deny_unknown_fields`, and only version 1 is accepted.
- Only the TUI start reads it.
- Like the other settings files except `native-sandbox.json`, it is read following symlinks, without owner
  or mode checks (section 7).

**Config root.**
- `XDG_CONFIG_HOME` is used as given by `native_host_config`, even empty or relative, so it can resolve
  against the current folder.
- `native-sandbox.json` in the same folder is read and written with a trusted-file model:
  - Unix: `O_NOFOLLOW`, owner, mode and parent checks;
  - Windows: no reparse point, owner and ACL checks, protected ACL on write.

## 3. Model

Three inputs, none of them tied to a folder identity, merged in one engine function:

```
effective_allowlist(tool call) =
    Allowlist::from_policy( session policy                  -- host-chosen; deny or hard-deny empties ALL
                          + process session hosts             -- --net-allow / --net-preset / --grants net.proxy, in memory only
                          + user host list )                  -- run, tui and resume by default; rpc only with --net-user-hosts
```

- The deny and hard-deny rule of `from_policy` keeps applying to the merged policy, so a host can always
  switch the network off.
- The function lives in the engine (`context_for`, through `net_proxy::effective_hosts_for_process`) and also
  serves the static views at startup.
- The backends see only the result, so the semantics are identical by construction.
- Per-folder saved network approvals go away (E1).

### 3.1 Process session hosts

- **Flags:** `--net-allow <host[:port]>` (repeatable) and `--net-preset <name>` for `ww run`, `ww tui`,
  `ww resume` and `ww rpc`, given before or after the command; values from both places are merged. Every
  other command refuses them loudly (`invalid_arguments`).
- **A `net.proxy` deny or hard-deny in `--grants` applies to the whole process:** session hosts stay empty,
  the user list is not read and the legacy per-folder file is not merged, so a session reopened with
  `--session` gets no network either. `--net-allow`, `--net-preset` or `--net-user-hosts` together with such
  a deny is refused as contradictory, before the config-root check.
- **`--net-off`** (D14) is accepted on the same four commands, before or after the command. With it, this
  process uses no approved hosts:
  - the user list is not read (the doctor and the TUI say "it was started with --net-off");
  - there are no session hosts;
  - `net.proxy` grants in `--grants` are dropped, as under a `--grants` deny;
  - every other host source of the process gives an empty allowlist too (a session policy an RPC host
    configures);
  - unlike a `--grants` deny, nothing is stored with the sessions: a session reopened later by a process
    without the flag gets its hosts again;
  - `--net-allow`, `--net-preset` or `--net-user-hosts` together with `--net-off` are refused as
    contradictory (`invalid_arguments`).
- **Invalid `net.proxy` resources in `--grants`** fail like an invalid `--net-allow` (`net_grant_invalid`,
  naming the file), so both inputs behave the same.
- **Storage:** they are kept in a `#[serde(skip)]` field `sandbox.native.net_session_hosts`. They are never
  written into `HostPolicy`, so they are never stored with a session. `SavedPolicy` and the TUI access editor
  cannot touch them.
- **Scope:** they apply to every session the process creates *or reopens*, and end with the process.
- **`--grants` files:** their `net.proxy` grants move into the same in-memory field at startup and are
  removed from the session policy. `--grants` and `--net-allow` then behave the same.
- **Library rule:** `net.proxy` grants are never restored from storage. `open_session` drops them from a
  restored policy, and `SavedPolicy` drops them on save and load. SDK hosts supply network approvals again
  through `configure` or the in-memory field. This is a documented SDK change.
- **Phase 3, optional:** a console prompt after a denial, "allow for this session", writes to the same
  in-memory field.

### 3.2 User host list

**Path.**
- `<config root>/werkworker/network-hosts.json`.
- The config root is `XDG_CONFIG_HOME` if it is absolute, else `$HOME/.config` (XDG rule). On Windows it is
  `%APPDATA%`, which must be absolute.
- Without an absolute root, the list is *unavailable*. That fails closed and is shown.
- `list`, `revoke` and `doctor` print the resolved path. A process with another `XDG_CONFIG_HOME` or
  `APPDATA` reads another file.

**Why a separate file and not a field in `config.json` (D1).** `config.json` is read only at TUI start, and
it rejects unknown fields, so an older `ww` would discard the whole connection setting. For the user, the
new file is still part of "the global user configuration".

**Format.**
- `{"version": 1, "grants": [CapabilityGrant, ...]}` with `deny_unknown_fields`.
- Each grant:
  - tool `net.proxy`;
  - resource: canonical `host:port`;
  - `preapproved: true`;
  - `expires_at_ms: null` (reserved; the loader honours it).
- At most 256 entries and 64 KiB.

**Trusted file, same rules as `native-sandbox.json`.** Read and write use that file's trust model,
generalized (module `trusted_file`) with a 64 KiB cap, fsync, and cleanup of temp files on every error:
- **Owner of the file:** this user, or root on Unix; this user, Administrators or SYSTEM on Windows.
- **Unix:** open with `O_NOFOLLOW` and check the descriptor. The owner must be this user (or root), and
  neither group nor others may write the file. Only the immediate parent folder is checked, by path after
  the open: a link at the parent folder is followed, and the target folder must be owned by this user or
  root and not writable by group or others. Written with mode 0600.
- **Windows:** no reparse point at the file. The owner of the file and every allow entry are checked. Only
  the immediate parent folder is checked: a folder that is a reparse point (junction) is refused, and its
  access list must grant write to no one but this user, Administrators and SYSTEM; the folder's owner is not
  checked. Written with an explicit protected ACL, as `native-sandbox.json` is.
- **Known difference (to be closed in the hardening round, section 7):** the folder rule is not the same on
  both platforms yet (a linked folder, the folder owner). Both variants fail closed.
- **Failure:** a file or folder that fails a check is not read (fail closed). The refusal of a start, `list`
  and `doctor` all say why.
- **Example:** a **file** link (the list file itself a link into a dotfiles repository) is refused. A
  workspace in that repository can therefore no longer rewrite the list. A linked parent folder is a
  different case (section 7).

**Read.** Per tool call, without a blocking sleep in the async path. The engine reads it when a call
starts and again after every wait and before the start (3.8): a revoke applies to every call that has not
started, including one that waits for an approval, which then ends with `sandbox_contract_changed` (3.5;
on a sandbox that cannot serve hosts, a host added meanwhile ends with `network_unavailable`, because the
failure rule runs first; both are `executed: false`). Browser tools never use the approved hosts; for
them only the D12 refusal applies. The exact rule: a policy change (`revoke_tool`, a `net.proxy` deny)
applies to every call whose start is not announced yet, and the list file counts as it was at its last
read, just before the start. A running job keeps the list it started with.

**Write.**
- Read-modify-write runs under a separate `network-hosts.lock`. It is taken *after* the confirmation, with
  try-lock and a timeout (10 s). Purge and revoke take the same lock.
- The write itself: a temp file `network-hosts.json.<32 hex>.tmp` in the same folder, then fsync, then
  rename over the target. On Windows the rename is retried a bounded number of times on errors 5 and 32.
- Readers open the file with read and delete sharing (no write sharing: writers never open the target, they
  rename over it), and retry transient sharing errors a bounded number of times.
- A file that does not parse, or has an unknown version, is never rewritten. The command fails and tells the
  user.

**Protection.**
- The file is in the hard-protected config folder. Every backend refuses a workspace that contains, or lies
  inside, that folder: this prevents writes on all three platforms, it is not detect-only.
- The trust checks close the gap of per-file links.
- Repository content never grants hosts.
- Phase 3, optional: the project config may name requested hosts for display only.

**Who reads it.**
- `ww run`, `ww tui` and `ww resume` by default: there the user is the host.
- `ww rpc` only with `--net-user-hosts`, so a trusted host keeps exact control of what its sessions may
  reach. `--net-user-hosts` without an absolute config root is refused loudly
  (`network_hosts_unavailable`); the default reading of the other commands treats a missing root as "no
  approvals".
- SDK embedders opt in by setting the `#[serde(skip)]` field `sandbox.native.net_user_hosts_file` (D3).

### 3.3 CLI (`ww sandbox net`)

- **`allow --global <host[:port]>` and `allow --global --preset <name>`:**
  - show the hosts, the resolved path and a scope warning ("every project, including repositories you do
    not trust");
  - name hosts that accept uploads (section 3.6);
  - ask `[y/N]` every time; `--yes` skips the question in scripts. Without a terminal and without `--yes`,
    it is an error.
- **`revoke --global <host>`, `list` and `presets`.** None of them needs a workspace or an identity, so they
  behave the same everywhere.
- **`allow` without `--global`** fails with `net_scope_required`. The message names `--global` and the
  session flags. A habitual command must never become a global approval (D2).
- **`--project` and `--session`** stay as hidden flags, only so they can print an explanation of the change
  (E1).
- **As built:**
  - `revoke --global` of the last host deletes the list file under the lock (Windows: bounded retry on
    errors 5 and 32, like the rename); the lock file stays until `ww data purge` (3.7). A revoke when the
    list file does not exist changes nothing and creates nothing (no folder, no lock file).
  - `list` shows one of five states: missing, loaded, untrusted, invalid, unavailable (no absolute
    configuration folder). It exits 0 for an unusable list: listing succeeded, and the loud refusal happens
    at the start. It mentions leftover legacy `net-v2-*` files and the `ww data` commands that show and
    remove them.
  - `allow --global` refuses an untrusted or invalid list before asking. It asks only when stdin and stdout
    are both terminals; otherwise it needs `--yes`.
  - Codes: `net_scope_required` (no `--global`, or the hidden `--project`/`--session`);
    `network_hosts_unavailable` (no absolute configuration folder) for `allow`/`revoke` and for
    `--net-user-hosts` alike.
  - Who refuses is decided in one place (`ListUse`, `cli_net_flags`): `wire` reads the list exactly when the
    decision is `Read`, and doctor, `list` and the TUI panel word the D12 effect from the same decision: "this
    session refuses" (reads it), "this session does not read the list (reason)" (a `--grants` deny,
    `--net-off`, `ww rpc` without `--net-user-hosts`, no folder), or the general form naming `ww run`,
    `ww tui`, `ww resume` and `ww rpc --net-user-hosts` with the deny exception (commands without a session).
    The doctor JSON key is `readers_refuse_sandboxed_starts`.
  - The standalone doctor runs without the user list; when the list holds hosts, it says that those commands
    add them instead of "none is approved yet".

### 3.4 Hints (identical on every platform)

- **Receipt after a denial:** host names chosen by the sandbox are offered *only* with the session route
  (`--net-allow <host>`). The text mentions `ww sandbox net allow --global` without a host name, so no
  paste-ready global approval of a name chosen by the sandbox appears.
- **Doctor:** names both routes and shows the resolved path of the list.
- **`workspace_identity_unavailable` guide text:** no longer about networks. It names the features that still
  need a durable identity (phase 2) and drops the "retry" advice.

### 3.5 Binding approvals to the exact hosts

- `execution_description` (`src/runtime/sandbox_contract.rs`) adds `hosts_digest` once, for every backend,
  when the network is `proxy`. It is a domain-separated SHA-256 over the canonical `host:port` entries sorted
  by their text in byte order. That is the same order the approval names use.
- A reused approval no longer covers a different host set with the same count. An interrupted and resumed
  invocation whose hosts changed ends with `sandbox_contract_changed` and does not run. The engine does not
  ask again by itself: a new request comes only when the model calls the tool again.
- The approval UI shows the effective host names and where each came from (session policy, this process,
  user list). The digest only binds; it hides nothing, because a dictionary can reverse it.
- As built:
  - the names are in the display-only request field `description.reachable_hosts`
    (`[{host, from: [...]}]`), not in the prepared arguments or `arguments_hash`; the doctor's
    `network_hosts` object is a different thing;
  - names are attached only when the current allowlist's digest equals the preparation's `hosts_digest`;
    otherwise the invocation ends with `sandbox_contract_changed` and no request is made;
  - `ww run` and the TUI print the same lines above the JSON (at most 20 hosts).
- The binding also holds while the dialog is open. Before the start the engine computes the hosts again
  (3.8) and applies them to the sandbox of the call, so `verify_execution_description` compares the
  preparation's `hosts_digest` with the hosts current at the start. Any change ends the call with
  `sandbox_contract_changed`, `executed: false` (the engine's `Err` arm marks that code too, 3.8): a revoke,
  an added host, a `net.proxy` deny or hard-deny (also through `revoke_tool("net.proxy")`; the digest is
  then missing where the preparation had one). On a sandbox that cannot serve hosts, a host added during
  the dialog ends with `network_unavailable` instead (also `executed: false`): the failure rule runs
  before the descriptor check, because "request again" would be wrong advice there. Browser tools never
  use the approved hosts; for them only the D12 refusal applies. `--net-off` is process state and cannot
  change mid-process. Rule: a call that has not started uses the hosts current at its start; a running
  job keeps the hosts it started with.
- The window up to the start announcement is closed under the session lock: the refresh returns the
  policy snapshot it merged with, and the pre-dispatch update compares it with the current policy
  (`same_network_policy`: the same `net.proxy` deny state and the same canonical entries from the
  active `net.proxy` grants; grants of other tools and expired grants do not count). A difference ends
  the call with `sandbox_contract_changed`, `executed: false`, no `ToolStarted`, and a fixed text
  without host or path, and does not fail the run. A policy change (`revoke_tool`, a `net.proxy` deny)
  therefore applies to every call whose start is not announced yet. A change of the list file after its
  read in the refresh is not covered (that would need the file lock): the list counts as it was at its
  last read, just before the start.
- Changelog note: remembered approvals for networked runs ask once more.

### 3.6 Presets

- There is one definition (it used to be two).
- There is one shared `cargo_online` (macOS and Linux had copies).
- `rust` becomes `index.crates.io` and `static.crates.io` (D9). Cargo needs exactly these two. `crates.io` is
  the API host of `cargo publish`, so code with an attacker's token could upload data there. It can still be
  approved on its own.
- `github` includes `github.com`, which accepts pushes. The confirmation names it.

### 3.7 Data lifecycle (`ww data`) (as built)

Two kinds, so that the command that removes old files can never delete live approvals:

- **`network-hosts`** (new): the user list `network-hosts.json`, its lock file `network-hosts.lock` and the
  temporary files of its writes (`network-hosts.json.<32 hex>.tmp`), found exactly as `ww sandbox net` finds
  them (`user_hosts::default_path()`, `lock_path`).
  - The listing shows the list's state as `ww sandbox net list` reads it through the configured path (loaded
    with N hosts, untrusted with the reason, invalid with a pointer to `ww sandbox net list` for the
    reason, which can quote entries), the lock file (`orphaned` without a list) and each
    temporary file (`stray`); never host names or file content.
  - Deleting the list needs `--include-config` (configuration that carries authority, like `access`), with
    the same error `data_include_config`; `--kind all --all` without it keeps the list and its lock and
    removes only temporary files. `ww uninstall` purges with `--include-config`, so it withdraws every global
    approval, and it fails loudly when any of these files stays.
  - `--orphaned` selects a lock file without a list and the temporary files.
  - Purge works under the list lock and deletes nothing while another process holds it (every entry
    `protected: in use ... (network_hosts_lock_timeout)`, exit `cleanup_blocked`). The dry run takes no lock
    and creates nothing.
  - The lock file is deleted only when no list is left. **Unix:** unlinked while the lock is held; every
    holder re-checks after locking that the path still names its file (`Lock::lock_opened`), so deleting the
    lock file can never give two holders. **Windows:** the lock is opened without `FILE_SHARE_DELETE`, so it
    is closed first and deleted after; a process that opened it in between keeps it (`InUse`, reported as
    protected). A writer whose open races the purge's last steps (the folder tidied away, or on Windows a
    delete in progress) retries within its lock deadline instead of failing.
  - `stray` skips the list's temporary files, so nothing is listed twice.
- **`network-grants`** (unchanged scope): only the legacy per-folder files `workspace-access/net-v2-*.json`,
  marked "names N hosts, not used". `ww sandbox net list` and the `--project`/`--session` message point to
  `ww data purge --kind network-grants --all`.

Saved policies (`access`) that still hold `net.proxy` entries say "holds N net.proxy entries, not read".
Nothing is deleted or migrated automatically (D6). The last revoke deletes the list and leaves the lock
file; its receipt names `ww data purge --kind network-hosts --orphaned`.

### 3.8 One failure rule (decided by the user, as built)

- **Before this round the platforms disagreed.**
  - Proxy or listener cannot start: macOS and Linux failed the run; Windows ran offline with a note
    (`proxy_bind_failed`).
  - CA problem at run time: all three ran offline with a note (Windows: the pinned copy is missing or
    changed). Only `ww sandbox setup --network` on Windows failed with `sandbox_network_ca_missing`.
  - Windows tree provisioned without `--network`: offline without any note.
  - Windows fence probe negative or not run: offline with a note (`network_probe_failed`); the result, even a
    cancel or a timeout, was cached for the life of the process.
  - Backends without network support (macOS single Seatbelt, Linux single bubblewrap, Windows LPAC):
    approved hosts were ignored without a note. Their descriptor says `network: false`, so the approval
    dialog showed no hosts.
- **Rule, identical everywhere:** when the effective allowlist is non-empty and the network cannot be
  provided, the run fails **before the payload starts**, with a clear reason and a fix. Cases:
  - the proxy or listener cannot start;
  - the CA bundle is missing or untrusted (system file on macOS/Linux; pinned copy on Windows);
  - Windows: the sandbox has no network provisioning (`ww sandbox setup --network`);
  - Windows: the fence probe failed or could not confirm the fence;
  - the sandbox has no network support at all (D13).
- **Error codes:** one set on all platforms (`network_unavailable` with a reason detail,
  `sandbox_network_ca_missing`).
- **Untrusted user list (D12):** if the list is read and exists but fails a trust check or does not parse,
  **every** tool call that would start a sandboxed process fails before the payload with
  `network_hosts_untrusted` (trust check failed) or `network_hosts_invalid` (does not parse, unsupported
  version, limits, a bad entry), the same codes `ww sandbox net allow` gives for the same file, whatever the
  other inputs hold. That includes the case where the list was the only source of hosts and the allowlist is
  therefore empty. A tampered file is a signal, not something to swallow. The refusal reaches the model and
  the stored session with the code and a fixed text **without the path** (host-side details stay local, as
  the proxy's local notes do); the full reason with the path is shown locally at startup and by doctor. The
  engine refuses the four gated tools (`process.run`, `process.start`, `browser.check`, `browser.open`) once
  per invocation, after argument validation and the policy check (a denied tool still reports
  `capability_denied`) and before the workspace lease, `workspace_busy`, the Windows `admit_workspace`,
  `prepare` and any approval prompt, also when a pending approval is recovered after a restart. That order is
  the same on every platform. The status is `failed` with `executed: false`, the status the launch-path
  refusal has too, so the model is never told to fix its arguments. The `prepare` checks of the tools and the
  launch-path checks stay as the guarantee for callers outside the engine. A list that breaks while an
  approval (or the browser operator) is pending is caught by the engine itself: after every wait and before
  the start is announced (`ToolStarted`), it computes the network view again with the one merge that builds
  the view at the start of the call (session policy, process session hosts, user list, `--net-off`), and a
  D12 error refuses the start with the same fixed text, `failed`, `executed: false`, no `ToolStarted`;
  otherwise the view replaces the one of the call (3.5). The Linux browser broker is refused too. The check lives once in the engine, so it is
  identical on every platform. A host that denies or hard-denies `net.proxy`, or a process started with
  `--net-off`, switched the network off, and then the list is not read and nothing fails. A missing list or a
  missing config root means "no approvals"; doctor reports it.
- **Empty allowlist:** unchanged. The run is offline, with no proxy and no network rule.
- **Tests:** each failure class, on each platform where it can occur.
- **No network support (D13).** A backend that cannot serve approved hosts at all fails every process start
  whose effective allowlist is non-empty, before the payload, with `network_unavailable` and a fix. This
  covers macOS single Seatbelt, Linux single bubblewrap, Windows LPAC and the Windows tree provisioned
  without `--network`. It is the literal rule and D11's accepted cost. `--net-off` (3.1, D14) is the
  per-process way out.
- **Codes.** On all three platforms:
  - `network_unavailable`, with the reason sentence and the fix in the message;
  - `sandbox_network_ca_missing`.

  The Windows run-time codes `network_probe_failed` and `proxy_bind_failed` become `network_unavailable`;
  their guide entries stay. `network_range_busy` and `network_permit_changed` stay, since they refuse every
  run.
- **Where it is checked.** One static check, `Sandbox::refuse_unavailable_network`, at these gates:
  - the engine, after the lease and the Windows admission, before approval, also for a recovered approval;
  - tool `prepare` and `execute`;
  - `run_observed`;
  - `start_managed`.

  One error constructor (`runtime/net_failure.rs`) builds every such error. The dynamic failures (bind,
  listener, fence probe) stay in the backends and use the same constructor. The engine maps both codes to
  `failed` with `executed: false`, never to a validation error. That holds at execution and launch too: the
  engine's `Err` arm after `tool.execute` marks these two codes, the two D12 codes
  (`network_hosts_untrusted`, `network_hosts_invalid`, which `run_observed` can return at launch) and
  `sandbox_contract_changed` (raised by `verify_execution_description` before the launch) with
  `executed: false`, because the program never started; the message and the sandbox receipt stay.
  `ToolStarted` is still emitted for an execute-time failure: `executed: false` means the program
  never started. Browser
  paths are not affected: they never use the allowlist.
- **No offline-with-reason state.** `NetworkObservation.unavailable` and the local note `net_unavailable`
  are removed, and so are the backend variants that ran offline with a reason. No type can express that
  state any more.
- **Doctor.**
  - `ww sandbox doctor --json` gets `capabilities.network_proxy` = `{available, error?: {code, message, ...}}`.
    It is additive; `schema_version` stays 2.
  - The CLI doctor and the TUI show the Problem "Network support" when hosts exist and the sandbox cannot
    serve them, and one line in the network section.
  - The doctor's probe run uses no allowlist.
- **Startup and hints.** At startup, one notice when hosts exist and the sandbox cannot serve them.
  `ww sandbox net allow --global` and `ww sandbox net list` end with one hint on every platform when the
  sandbox of the saved profile cannot serve hosts.
- **Jobs.** A failed `process.start` job also reports `message` for the two network codes. These are fixed
  texts written by the host.
- **Windows probe.**
  - Only real verdicts (a parsed and evaluated report) are cached, until `ww` restarts.
  - A cancel ends as `cancelled` and is not cached; a probe that could not run is not cached either.
  - A probe that ends in `cleanup_failed` fails the run with `cleanup_failed`, engages the sticky cleanup
    gate and keeps the range held.
- **Descriptors** stay as they are: a runtime descriptor never reaches an approval or a launch while the
  hosts cannot be served. SDK callers of `execution_description` still see `network: false` while hosts are
  approved on a sandbox that cannot serve them.
- **Messages** carry no host names and no user paths; system paths are allowed.

## 4. How uniformity is proven

- **One implementation:** one merge function, one trusted-file module, one CLI, one set of texts.
- **Tests on all three CI runners:**
  - **Units:**
    - the merge, including order, deny and hard-deny over all three inputs, and expiry;
    - the trusted-file checks, including symlink, group-writable and foreign owner refused, and umask 002;
    - two concurrent writers both survive, and purge works under the lock;
    - unparsable files are not rewritten;
    - the scope rules of the CLI;
    - the digest;
    - `open_session` and `SavedPolicy` drop `net.proxy`;
    - the TUI path with a saved policy present.
  - **Engine (independent of the platform):** `context_for` with a user list file and session hosts gives
    the exact allowlist. This closes the gap "no test of the per-call merge".
  - **Real sandbox on each platform:**
    - a host from the user list passes the allowlist (and on macOS connects to a local upstream through its
      test resolver);
    - an unlisted host gets 403;
    - a session hard-deny plus a user list gives no network and no proxy variables.
    - These run on macOS (`REQUIRE_MACOS_TREE=1`), on Linux (`REQUIRE_LINUX_TREE=1`), and, at the level of
      the run preparation with the real proxy, on Windows provisioned with `--network`.
  - **End-to-end scripts (macOS and Linux, which have a network mode):** one route:
    - `ww sandbox net allow --global --preset rust --yes` in the private configuration;
    - revoke;
    - `ww data purge --kind network-hosts --orphaned` (the last revoke leaves the lock file);
    - proof on disk that the list, the lock and any temp file are gone.
- **Docs:** one "Network approvals" section in the [sandbox commands](sandbox-commands.md#network-approvals) (it was in the CLI reference), referenced from
  the platform docs.

## 5. Differences outside this model

| Difference | Effect on security | Plan |
|---|---|---|
| Proxy cannot start, CA problem, no network support: the platforms failed or ran offline differently (3.8) | none (no unapproved traffic either way) | aligned in this round (3.8) |
| Cargo is always offline on Windows; `ww sandbox fetch` (a host-side fetch from crates.io) exists only on Windows | none (functional) | documented, unchanged |
| Windows needs `ww sandbox setup --network` | stricter | documented, unchanged |
| CA bundle: root-owned system file (macOS/Linux) vs a user-chosen, hash-pinned copy (Windows) | trust source differs | documented, unchanged |
| Browser control is available on Linux only | feature availability | documented, unchanged |
| Documentation drift found while checking: the macOS process-tree doc said Windows network runs are not redacted, but the code redacts; the module comment of `src/net_proxy.rs` names only the Windows runtime; the module comment of `cli_sandbox_fetch.rs` promises a git allowlist that the code does not have | docs wrong | the docs are fixed; the two code comments are open |

## 6. The same divergence elsewhere (phase 2, its own round)

These depend on the durable folder identity:
- saved tool permissions (`SavedPolicy`), including `http.fetch` origins, connectors and browser site
  rules;
- session resume;
- the "save access" step of setup.

They need the same principle: user-wide defaults plus per-session choices, and resume that restores
conversation and plan, while authority comes fresh from the running host.

Until then, a saved *deny* of `net.proxy` stays per folder where an identity exists. That diverges in the
safe direction, and it is kept deliberately (D10).

## 7. Pre-existing finding outside this design (security-relevant)

**What happens.** Apart from `native-sandbox.json`, the config folder's files are read following symlinks,
without owner or mode checks. That covers `config.json`, `workspace-access/v2-*.json` and `connections/*`
(`cli_setup::read_settings`, `File::open`).

**Suspected path, not yet tested.** A dotfiles setup with per-file links (`config.json` -> a file in a
dotfiles folder) plus that dotfiles folder opened as a workspace would let sandboxed code rewrite the model
connection or saved permissions. The launch check resolves the folder, not the file.

**Recommendation.** A small hardening round that applies the trusted-file model to every file in the config
folder that carries authority or connection settings. The user decided in December 2026 that it follows this
round. Also in that round:
- one shared config-root resolver (`native_host_config` takes a relative `XDG_CONFIG_HOME` as given; the user
  list ignores it);
- the parent check without TOCTOU (`open(parent, O_DIRECTORY|O_NOFOLLOW)` + `fstat` + `openat`);
- one rule for a linked config folder. Today Unix follows a link at the parent folder and checks the
  target; Windows refuses a reparse-point (junction) parent. A stow-style folder link is accepted on macOS
  and Linux and refused on Windows (`network_hosts_untrusted`);
- the Windows folder check requires a trusted owner, as Unix does (the owner implicitly has WRITE_DAC). Today
  a folder with a foreign owner whose access list grants write only to this user, Administrators and SYSTEM
  is accepted on Windows and refused on Unix. Both check only the immediate parent folder;
- one code when a file or folder cannot be inspected (Unix stat failure `io_error`, Windows open-for-check
  failure "untrusted"; both refuse).

## 8. Decisions for the user

**E1: per-folder saved network approvals. Decided by the user: option (A).** Option (B), keeping them where
an identity exists, breaks the rule.

| Option | What it is | Cost / risk |
|---|---|---|
| **(A) remove them everywhere. Chosen.** | The model becomes the user list plus process session hosts. | Users on Linux ext4 and Windows lose per-project persistence. Anything they want persistent must go into the user list, which applies to every project, so the risk is that `github.com` ends up there (the confirmation warns about uploads). |
| (A+F) named host sets in the user list | `ww sandbox net allow --set myproj github.com`, then `--net-set myproj` per run. Persistent and uniform, with no automatic binding to a folder. | More CLI and TUI surface. It can be added to (A) later without a redesign. |
| (E) per-folder entries keyed by the canonical path, in the user file | Uniform and automatic. | Reverses the project's own rule that a replaced folder never inherits approvals: a folder later created at the same path inherits them. |
| (D) a project ID kept in `.werkworker/` | | Rejected. The ID is repository content: copies and clones inherit it, and a committed ID spreads it. |

## 9. Decisions taken in this design (decision - reason - cost if wrong)

- **D1** A separate file, not a field in `config.json`.
  - Reason: `config.json` is read only at TUI start and rejects unknown fields.
  - Cost if wrong: one more file in the same folder.
- **D2** `allow` has no default scope.
  - Reason: a habitual command must never become a global approval.
  - Cost if wrong: one more flag.
- **D3** The library reads the user list only when it is wired in.
  - Reason: hosts and embedders keep control.
  - Cost if wrong: embedders set one field.
- **D4** Session hosts live in memory for the process.
  - Reason: nothing stored can come back on resume (which exists only where an identity exists).
  - Cost if wrong: after a restart the flags must be given again (intended).
- **D5** The user list is trusted the same way as `native-sandbox.json`. A list that exists but is untrusted
  or broken stops networked runs loudly (3.8).
  - Reason: the symlink attack, and the user's failure rule.
  - Cost if wrong: an unusual setup must fix its permissions, and doctor says how.
- **D6** No automatic migration of legacy approvals.
  - Reason: migrating would widen their scope.
  - Cost if wrong: users re-add the hosts they still want.
- **D7** A separate lock file, taken after the confirmation, with a timeout.
  - Reason: no lost updates, and no terminal blocked forever.
  - Cost if wrong: a small listed file.
- **D8** `rpc` reads the user list only with `--net-user-hosts`.
  - Reason: the trusted host chooses authority.
  - Cost if wrong: local single-user `rpc` setups add one flag.
- **D9** The `rust` preset is the download hosts only.
  - Reason: cargo needs only these, and the API host accepts uploads.
  - Cost if wrong: `cargo publish` or `cargo search` in the sandbox need `crates.io` approved explicitly.
- **D10** A saved `net.proxy` deny stays until phase 2.
  - Reason: dropping it would weaken a user's choice.
  - Cost if wrong: a deny that only exists where a durable identity exists, which diverges in the safe
    direction.
- **D11** One loud failure rule on all platforms (3.8), decided by the user.
  - Reason: identical semantics, and no silent offline runs.
  - Cost if wrong: a run that would have worked offline fails while approved hosts cannot be served.
- **D12** An untrusted or invalid user list fails every sandboxed process start, even when the allowlist is
  empty (3.8). Enforced once in the engine, at the start of a call and again before the start is announced,
  so a list that breaks while an approval is pending is caught too.
  - Reason: 3.8 read literally would run offline and swallow the signal; D11 forbids silent offline runs.
  - Cost if wrong: offline-only runs fail until the file is fixed; doctor shows how.
  - Codes: `network_hosts_untrusted` for a failed trust check, `network_hosts_invalid` for a list that cannot
    be used as written; the same file state gives the same code on every path (run, `net allow`,
    `net revoke`).
- **D13** A backend without network support fails every process start with approved hosts.
  - Reason: this is the literal 3.8 rule, the same on every platform, with no silent offline runs (D11).
    Moving to a softer rule later is a pure relaxation; the other direction would break workflows that rely
    on the offline fallback.
  - Cost if wrong: with a global list, every process start fails in a folder or on a machine whose sandbox
    has no network support. That lasts until one of these:
    - the hosts are revoked;
    - the process runs with `--net-off`;
    - a sandbox with network support is set up.
- **D14** `--net-off` applies to the process only and is never stored.
  - Reason: it gives a per-run way out of D13 without editing the global list. A stored deny, as a
    `--grants` deny is (D10), would carry over into later processes that did not ask for it.
  - Cost if wrong: one more flag. A host that wants a durable deny still uses `--grants`.
