# macOS process-tree profile

The macOS process-tree profile runs `process.run` and `process.start` commands so that Cargo can start rustc, the Apple linker and the test binary, and those may start further programs, all inside one Seatbelt boundary that every descendant inherits, with an owner that ends the whole tree. Its backend id is `seatbelt-tree`. The design and the evidence behind it are in [macOS process-tree profile: design](macos-process-tree-design.md); the plan it implements is section 3 of the [native child process plan](native-child-process-plan.md).

The profile is an explicit host choice. Without `macos_process_tree` in the trusted host configuration the single-process profile (`seatbelt-single-process`: one program per run, `fork` and `posix_spawn` denied) stays active. Its approval descriptor changed once when `(deny process-info*)` and `(deny iokit-get-properties)` were added (`PROFILE_VERSION` 7 to 8, see [security](security.md)) and again when the protected-path rules were added: the single-process profile is now at version 10 and the tree profile at version 4 (`src/runtime/macos.rs:27`, `src/runtime/macos_tree_profile.rs:9`). The first process action after each update asks for approval again. Linux and Windows have their own profiles: [Linux process-tree profile](linux-process-tree.md), [Windows process-tree provisioning](windows-process-tree-provisioning.md).

## Requirements

- Apple Silicon, macOS 15 or newer (the floor of the single-process mode).
- A Rust toolchain installed by **rustup**: a directory with `bin/cargo` and `bin/rustc` as regular files, owned by you or root and not writable by group or others, for example `~/.rustup/toolchains/stable-aarch64-apple-darwin`. A Homebrew Rust does not work: its `cargo` needs `/opt/homebrew/opt/sqlite` through dyld, and the sandbox denies that read, so the run fails before Cargo starts. The profile does not grant `/opt/homebrew` by default; tools there (not a Homebrew Rust) can be allowed with `--toolchain-dir /opt/homebrew/bin` and the other Homebrew subdirectories (see [Toolchain directories](#toolchain-directories-homebrew-and-others)).
- A developer directory with a macOS SDK: Xcode (`/Applications/Xcode.app/Contents/Developer`, or a versioned `Xcode_*.app`) or the Command Line Tools (`/Library/Developer/CommandLineTools`), as `xcode-select -p` prints it. The launch checks that `<developer root>/Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk` (Xcode) or `<developer dir>/SDKs/MacOSX.sdk` (Command Line Tools) resolves to a directory inside the developer root. werkWorker only reads `xcode-select -p`; it never runs `xcode-select -s`.
- The helper `ww-macos-tree-supervisor`, installed next to `ww` (the release archive and `scripts/install.sh` install it; `ww uninstall` removes it). A host configuration can name another helper with `supervisor`.
- The private system function `sandbox_check` (`libsystem_sandbox`), which the job membership scan uses. If the system does not provide it the profile is unavailable (`sandbox_unavailable`), never weaker.
- Both macOS acceptances of the single-process mode, `macos_path_based_workspace` and `macos_system_task_access` (see [macOS: explicit constrained mode](cross-platform-sandbox.md#macos-explicit-constrained-mode)). `ww sandbox setup` writes both next to the profile, with your `--yes`.

## Setup, status, remove and doctor

```text
ww sandbox setup  [--toolchain DIR] [--developer-dir DIR] [--toolchain-dir DIR]... [--yes] [--dry-run [--json]]
ww sandbox status [--json]
ww sandbox remove [--yes] [--dry-run] [--json]
ww sandbox doctor
```

`setup` validates the toolchain, the developer directory, the SDK and the helper with the same checks as every launch, so a profile that would not start is never saved. Without `--toolchain` it proposes the rustup default toolchain, read from `$RUSTUP_HOME` or `~/.rustup` (`settings.toml`, `toolchains/`; rustup is never run). Without `--developer-dir` it uses the output of `xcode-select -p`. Setup always needs `--yes` to write anything: without it the plan is printed and the command stops with an error (`invalid_arguments`, nothing written); `--dry-run` prints the plan and never writes, and `--dry-run --json` prints it machine-readable.

```text
$ ww sandbox setup --dry-run
macOS process-tree sandbox (Seatbelt fingerprint; a whole program tree per run)
  Toolchain: /Users/me/.rustup/toolchains/stable-aarch64-apple-darwin (rustup default)
  Developer directory: /Applications/Xcode.app/Contents/Developer (xcode-select -p; never changed by ww)
  SDK: /Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX26.5.sdk
  Supervisor helper: /usr/local/bin/ww-macos-tree-supervisor
  Host file: /Users/me/.config/werkworker/native-sandbox.json
  Validation: ok (the same checks as every launch)
  Acceptances written to the host file (both are required):
    macos_path_based_workspace = true: ...
    macos_system_task_access = true: ...
    They are top-level keys of the host file and also apply to single-process runs that use it.
  Process limits that setup would save (none saved yet): ...
  Saved process limits apply only to process-tree runs; single-process runs keep --process-limits or the built-in defaults.
  Nothing is installed and no system setting changes. Only /Users/me/.config/werkworker/native-sandbox.json is written.
Dry run: nothing was changed.

$ ww sandbox setup --yes
...
Saved /Users/me/.config/werkworker/native-sandbox.json.
Self-check: ok (cargo --version ran inside the process-tree sandbox).
Remove it again with `ww sandbox remove`.
```

(The paths and the SDK name are examples; the text of the acceptance lines and the process-limit line is abbreviated here.)

After saving, setup runs the doctor probe as a self-check. If the probe fails the profile stays saved, the output says `Self-check failed: <reason>` and setup still exits 0, as on Linux, so a script has to read that text. If a folder of `~/.config/werkworker` (or `$XDG_CONFIG_HOME/werkworker`) is yours and writable by group or others, setup removes those bits so the host file is trusted and reports it, also in `--dry-run`. It changes folders only and never a file: a file that others could write (for example a `ui.json` of mode 0664) is listed under "Files to check", with the advice to check its content and then run `chmod go-w` on it, or delete it. A loose host file, a folder that is not yours and a link at a folder are refused with the reason. On macOS an extended ACL entry that lets another account write also fails the check; the message gives `chmod -N '<path>'`. See [Trusted files](security.md#trusted-files-in-the-configuration-folder).

If the file has no `process_limits` entry, setup writes coding limits sized for real Cargo builds: 300 s timeout, 8 GiB memory for the whole tree, 600 s CPU, 128 processes, 1 MiB output. An existing entry is kept untouched and the output says so. Saved limits apply on macOS **only** to runs of the tree profile (see [Limits](#limits)).

`status` (read-only) shows whether the profile is selected, the host file and any problem with it, the toolchain, the developer directory, the opt-in toolchain directories, both acceptances, the validation result with the same checks as a launch, whether job membership (`sandbox_check`) is available, and orphaned job directories with the processes that still match their fingerprint. `--json` prints the same as a document.

`remove` deletes the `macos_process_tree` entry **and** sets both acceptances back to false (they are removed from the file) and clears `macos_toolchain_dirs`, so a removed setup leaves no opt-in behind. It reads the host file without validating the saved directories, so a directory that has vanished never blocks the removal. Saved `process_limits` are removed only when they are exactly the limits setup wrote; limits you chose or edited stay and the output says which case applies. The file, and its folder when it is then empty, are deleted when nothing else remains. `remove` also lists orphaned job directories (see [Orphaned jobs](#orphaned-jobs)) and, after confirmation (`--yes` skips the question), ends the processes that still match their fingerprint and deletes those directories by literal path. `--dry-run` shows the plan and changes nothing. If one entry cannot be removed the others are still handled, the failure is printed and the command ends with `cleanup_blocked`; running it again finishes the rest. The toolchain and developer directories themselves are never touched.

`doctor` runs `cargo --version` through the full tree launch (helper, gate, fingerprint, teardown) and reports the profile as "macOS process tree". It exits with status 3 when process tools are unavailable, like the other platforms.

You can also select the profile for one run with `--native-sandbox-config <file>` containing:

```json
{
  "macos_process_tree": {"toolchain": "/path/to/toolchain", "developer_dir": "/path/to/Developer"},
  "macos_path_based_workspace": true,
  "macos_system_task_access": true
}
```

(`supervisor` is an optional third key of `macos_process_tree`.)

## Toolchain directories (Homebrew and others)

By default a job can read and execute only the Rust toolchain, the developer root and the usual system paths, so a tool that lives elsewhere (for example a Homebrew `cmake` or `protoc` in `/opt/homebrew`) cannot run. You can opt in to more directories:

```text
ww sandbox setup --yes --toolchain-dir /opt/homebrew/bin --toolchain-dir /opt/homebrew/Cellar \
  --toolchain-dir /opt/homebrew/opt --toolchain-dir /opt/homebrew/lib \
  --toolchain-dir /opt/homebrew/include --toolchain-dir /opt/homebrew/share   # repeatable, at most 16
```

- **What it grants.** Each directory and everything below it becomes readable and executable inside the tree profile (`file-read*`, `file-map-executable`; running a program needs no grant of its own because the profile has a global `process-exec` allow, so a tool outside every grant fails only because it cannot be read or mapped), plus metadata of its parent directories so paths resolve. Never writable. Only the tree profile gets the grant; the single-process profile is unchanged. This widens what a sandboxed job can read (every file below the directory, including any configuration or credentials a tool keeps there), so it is never implied and you choose each directory yourself. Prefer the narrowest directories. For Homebrew grant the subdirectories `/opt/homebrew/bin`, `Cellar`, `opt`, `lib`, `include` and `share` instead of the whole prefix (binaries in `bin` are links into `Cellar`, so the grant must cover the link target too). Do not grant `/opt/homebrew` itself unless you accept the consequence: `/opt/homebrew/var` and `/opt/homebrew/etc` hold service data and configuration (databases, logs, credentials of installed services), which every job could then read.
- **Where it is saved.** The top-level key `macos_toolchain_dirs` (array of absolute paths) of `native-sandbox.json`. The list given to `setup` replaces the saved one; without the flag the saved list is kept. `status` shows it, `remove` clears it. The paths are saved canonical (links and `..` resolved), sorted, without duplicates.
- **Validation (fail closed, an allowlist).** At setup, at every config load and at every launch, the whole list is refused unless every entry is absolute, exists, is a directory, is UTF-8 and, after resolving links and `..`, is equal to or below one of `/opt`, `/usr/local`, `/nix`, `/Applications`, `/Library/Developer`, `/Library/Java` (compared component by component, never as a text prefix). So the home directory, `~/.cargo`, `~/.local`, `~/Library/Application Support`, the temporary folders and every other place of user data can **never** be granted, whatever their name. Volume aliases of the same files (`/System/Volumes/...`, `/.nofollow`, `/.resolve`, `/.vol`) and `/Users`, `/private/var`, `/private/tmp`, `/Volumes` are refused explicitly as well, and nothing inside or above the home directory is accepted, taken from both `$HOME` and the account database. More than 16 entries are refused too. At every launch an entry that is, contains or lies inside the workspace or the job directory area is refused (`sandbox_unavailable`); `setup` refuses the job directory area up front. A host file whose list is invalid makes runs fail instead of ignoring the list; `ww sandbox setup --toolchain-dir ...` replaces an invalid saved list without first loading it, and `ww sandbox remove` works even then. A link inside a granted directory does not extend the grant: reading or running its target outside the grant fails (tested).
- **PATH.** The sandbox `PATH` stays `<toolchain>/bin:/usr/bin:/bin`. Call such tools by absolute path (`/opt/homebrew/bin/cmake`) or set up the build to do so; ww never edits `PATH` for you.
- **Approvals.** The approval descriptor lists the validated canonical directories (`toolchain_dirs`, absent when none), so changing the list asks for a new approval.
- **Not checked.** Unlike the toolchain, the directories are not required to be owned by you or free of group write (Homebrew is group-writable for the admin group): a user who can change them can change what runs. Keep them writable only by trusted accounts.
- **Implementation.** The directories reach the profile only as `-D TOOLCHAIN_DIR_0` ... `TOOLCHAIN_DIR_15` parameters (empty when unused), never as pasted profile text, so the profile hash stays the same for every list.

## The host file on macOS

Before this profile existed, macOS never read the host file; now it does, as Linux does.

- Location: `$XDG_CONFIG_HOME/werkworker/native-sandbox.json`, else `~/.config/werkworker/native-sandbox.json`. It is read when `--native-sandbox-config` or `--process-limits` is missing, and it is skipped only when both are given. Flags win over the file.
- Trust: it must be a plain file (no link), owned by you or root, with no group or other write bit and no extended ACL entry that lets another account write, in a folder (and every folder down from `werkworker`) owned by you or root with the same properties ([Trusted files](security.md#trusted-files-in-the-configuration-folder)). An existing file that fails a check aborts `run`, `tui`, `rpc` and `doctor` with an error; it is never silently ignored. Passing both `--native-sandbox-config` and `--process-limits` avoids reading it.
- Foreign sections: a `windows_process_tree` or `linux_process_tree` section in the host file (for example in synced dotfiles) makes a process run on macOS fail with `sandbox_unavailable` ("requires native Windows" or "requires Linux"). Remove the section or pass explicit flags. This stays fail-closed on purpose.
- `macos_toolchain_dirs` (see [Toolchain directories](#toolchain-directories-homebrew-and-others)) is a top-level key as well; the file is rejected when it is invalid.
- The two acceptances are top-level keys of the file, one copy, with the same names and meaning as for the single-process mode. A user who runs `setup` therefore also enables the acceptances for single-process runs that read the same file; the saved limits do not change those runs.

## What a job gets

| Layer | Effect |
| --- | --- |
| Helper `ww-macos-tree-supervisor` | The host copies the helper into a host-only job directory, hashes the copy and spawns exactly that copy (a fresh, single-threaded process in its own session). It reads a JSON job description from stdin, forks the final child, supervises the job, tears it down and reports as JSON lines (`ready`, then exactly one `done`). |
| Seatbelt profile | A separate deny-default profile with `process-fork` and `process-exec` allowed; all varying values are `-D` parameters. The profile is inherited by every descendant and cannot be dropped (a nested `sandbox-exec` fails). Details in [the design](macos-process-tree-design.md#4-the-seatbelt-tree-seatbelt-profile) and [security](security.md#macos-process-tree-profile-seatbelt-tree). |
| Start gate | The payload runs as `/bin/sh -c '... read go ... exec "$@"' ww-gate <argv...>`: the shell blocks on a pipe (descriptor 3). The host writes `go` only after it has checked the gate process from outside: it is a direct child of the helper (parent read with `pbi_ppid`, which is retried for up to 10 s while the profile is applied), it is in its own process group, it is a member of the job fingerprint, the host itself is not, the helper's read-back `RLIMIT_NPROC` is in range and, in a network run, both loopback listeners are up. Failure, cancellation, admission timeout (10 s) or loss of the host closes the pipe empty and the payload never starts. |
| Filesystem | Read: the toolchain, the developer root (Xcode `Contents`, or the Command Line Tools), `/private/etc/ssl`, the licence plist `/Library/Preferences/com.apple.dt.Xcode.plist` and the usual system paths. Write: the workspace (when it was assigned write access) and the job's private directory (`HOME`, `TMPDIR`, `CARGO_HOME`, gone with the job). `/dev/null` can be read, written and stat'ed. No home directory (it can never be granted, see the allowlist above), no host `/tmp`, no `~/.cargo`. Opt-in directories (`macos_toolchain_dirs`) are readable and executable, never writable. `/usr/bin/git` (an `xcrun` shim) works without any extra rule because the environment carries `DEVELOPER_DIR`; `git status` and `git log` run in the workspace, and `git init` and `git commit` are denied by the protected-path rules (tested, see [Protected paths](#protected-paths)). |
| Environment | `PATH=<toolchain>/bin:/usr/bin:/bin`, `HOME` and `TMPDIR` in the private directory, `CARGO_HOME=<private>/cargo-home`, `LANG=C.UTF-8`, `DEVELOPER_DIR`, `SDKROOT`. Offline runs also set `CARGO_NET_OFFLINE=true`. Nothing else is inherited from the host. |
| Descriptors and Mach | Only stdio and the gate pipe reach the sandbox; the gate closes its pipe before exec. The Mach checks of the single-process mode run in the final child (host port, special ports, system task-access exception). |
| Browser | Browser sessions are not available: `browser.check` is refused with `sandbox_unavailable`, as for the single-process mode. |

The approval descriptor names `seatbelt-tree` (version 4) and carries the SHA-256 of the profile template, the gate, the helper, `cargo` and `rustc`, the canonical toolchain path, the developer root and SDK, the workspace binding (as in the single-process mode), the membership and limit statements below and the network section. Digests are checked when the approval is prepared and again before dispatch, not at the instant of the mount; a toolchain you own can be changed in that window, so keep it writable only by you.

The workspace binding is the single-process one: the host pins the workspace root and the working directory by descriptor and the helper checks both every 10 ms; a replaced or renamed workspace ends the job with `workspace_conflict`. Seatbelt filters paths, not directory objects, so the path-based assumption of `macos_path_based_workspace` applies in full.

## Protected paths

The profile enforces the [protected-path table](security.md#the-protected-path-table). The rules are part of the hashed profile template, so a change to the table changes the descriptor and asks for approval again. The rules are generated from the table by `src/runtime/macos_protect.rs`, as for the single-process profile.

What the profile does:

- **werkWorker state** (`.werkworker`, and werkWorker's own settings, data, state and store folders inside the workspace) is unreadable and unwritable at any depth. Its metadata stays readable.
- **Repository and auto-run objects** (`.git`, `.husky`, `.vscode`, `.github/workflows`, `.cargo/config.toml` and the others in the table) are readable and not writable, at any depth, whether they exist or not. So `git init`, `git commit` and a new `.vscode` are denied inside the job. `git status` and `git log` still work; writes below `.git` do not (`tests/macos_process_tree.rs:685-730`).
- **Secret files** that exist at launch (`.env*` except the three templates, `*.pem`, `*.key`) are unreadable and unwritable. A secret file that a command creates is not prevented; the check after the run notes it, and it is protected from the next run on.
- The list of protected paths is passed as `-D` parameters. It has a fixed size (16 KiB per slot, 448 KiB in all); a workspace that needs more is refused with `sandbox_scan_limit`.

The full list of rules, the file-name spellings they cover and the limits are in [Commands in the sandbox](security.md#commands-in-the-sandbox) and [Limits of the protected-path policy](security.md#limits-of-the-protected-path-policy).

### Post-run check and review

After every job, once the job's processes are confirmed gone, werkWorker walks the workspace again and compares it with the list it recorded before the start. The profile prevents the writes the table forbids, so the check is the second line: it finds what got through, for example a protected object that was replaced or can no longer be reached, a new repository-shaped folder, or a link named like an entry. Each is a finding. Findings block the next start in that workspace with `sandbox_review_required`.

- `ww sandbox review` lists the findings with an id each. `ww sandbox review --accept-id <id>` records one as reviewed after you have looked at it. `--accept <path>` also works, for scripts or a path you type; never paste a listed path into a command line.
- The tree profile does not ask for the workspace to itself: a launch on this backend is not exclusive (`src/runtime/macos_review.rs:174-178`), unlike a writable launch on Linux.
- A check that could not finish (the second walk failed) leaves a pending check. The next launch or `ww sandbox review` tries the check again.

How the check works, the review store and the cap are in [Post-run check and review](security.md#post-run-check-and-review).

## Network

Without approved hosts a run is offline: no network rule in the profile, `CARGO_NET_OFFLINE=true`. Hosts are approved the same way as on Linux and Windows: the user host list (`ww sandbox net allow --global`, no durable folder identity needed), the hosts of one process (`--net-allow`, `--net-preset`, the `net.proxy` grants of `--grants`) and the switch `--net-off`; they are merged and read for every tool call (see [Network approvals](sandbox-commands.md#network-approvals)). A run with at least one approved host gets the network only through a per-run host proxy, and it fails before the payload starts when the proxy cannot be set up (the approved hosts are never ignored and the run never goes ahead offline). The approval descriptor then shows `network: "proxy"` and `network_proxy: {...}`, plus `hosts_digest`, a digest of the exact approved host set, so a changed host set asks again:

- The host binds the proxy on an ephemeral port on **both** `127.0.0.1` and `[::1]`. A Seatbelt `localhost:PORT` rule matches both, so the host must own both; if either address cannot be bound the run fails with `network_unavailable`, the gate stays closed and the payload never runs. A host without IPv6 loopback therefore cannot run with approved hosts (runs without approved hosts, or with `--net-off`, still work). The gate opens only after both listeners are up.
- The profile allows `network-outbound` to that one port and nothing else: no bind, no inbound, no UDP, no host unix sockets, no DNS. Direct IPv4 and IPv6 TCP, UDP and DNS fail. The DNS claim is proved with a nonce, not with a name that fails anyway: the test owns UDP listeners on `127.0.0.1` and `[::1]`, a host query is shown to reach them, then the payload sends a DNS query for a unique name straight to them and asks the system resolver for it; every call fails and the listeners receive nothing.
- The proxy is the same CONNECT-only allowlist proxy as on Linux ([security](security.md#network-proxy-developer-note)): `407` without the run's credentials, `403` for a host that is not approved, public addresses only.
- The run environment carries `HTTPS_PROXY`, `HTTP_PROXY`, `https_proxy`, `http_proxy` and `PIP_PROXY` (all `http://run:<token>@127.0.0.1:<port>`), empty `NO_PROXY`/`no_proxy`, `SSL_CERT_FILE` and `GIT_SSL_CAINFO` (`/private/etc/ssl/cert.pem`), `GIT_TERMINAL_PROMPT=0`, `GIT_CEILING_DIRECTORIES=/` and `PIP_DISABLE_PIP_VERSION_CHECK=1`. Cargo is online only when both `index.crates.io:443` and `static.crates.io:443` are approved (both approved, from any source; the `rust` preset holds exactly these two): then `CARGO_HTTP_PROXY` and `CARGO_HTTP_CAINFO` are set and `CARGO_NET_OFFLINE` is not; otherwise `CARGO_NET_OFFLINE=true` stays. The certificate bundle is checked first (root-owned, not writable by group or others, inside `/private/etc/ssl` after resolving links); if that fails the run does not start and ends with `sandbox_network_ca_missing` (no offline fallback and no local note).
- The token travels host to helper (stdin) to the payload environment. It is never in an argument list, a log, a receipt or the descriptor. The same-user processes that can read process environments on macOS can read it from the payload's environment, and the loopback port is reachable by every local user; the 256-bit random token compared in constant time is the protection.
- **Output redaction.** The host replaces the token and `base64("run:" + token)` (the form of the `Proxy-Authorization` header) with `<redacted>` in stdout, stderr and live output before anything reaches the tool result, the session store or the provider. Redaction guards against accidental printing, for example a tool that echoes its environment or a request header. It does not protect against a malicious payload that re-encodes the token (hex, reversed, with characters inserted, and so on): such a payload can always read its own environment. The same redaction runs for network runs of the Linux and the Windows process-tree profiles (see [security](security.md#network-proxy-developer-note)).
- Whether Cargo's real TLS download path needs anything the profile does not grant (for example a `mach-lookup` to `trustd`) can only be shown by an online run. The local test suite uses a local upstream; real internet runs happen only in CI (`--network`) or when you approve one. No IPC is opened silently: if Cargo cannot go online the run stays a failure of that tool, not a weaker profile.

## Limits

| Limit | Mechanism | Honest boundary |
| --- | --- | --- |
| Processes | Two bounds. (1) Kernel, per user: in the final child, right before `setrlimit`, the helper counts the user's processes (`proc_listpids`, real user) and sets `RLIMIT_NPROC` to that count minus one plus `limits.processes` (the count already includes the payload root, and the root counts against the budget, like Linux `pids.max`: the kernel refuses the (budget + 1)-th member at creation), clamped to the hard limit (raising it would fail with `EPERM`). It reads the limit back (the kernel may clamp the soft limit further, `kern.maxprocperuid`, for example 8000) and reports it in `ready` together with the count it measured (`nproc_limit`, `nproc_baseline`). The host checks that the limit is plausible **and** that the headroom `nproc_limit - (nproc_baseline - 1)` is at least `limits.processes`; otherwise it never opens the gate and the run fails with `sandbox_unavailable`, naming the effective budget and the cause (your user is close to `kern.maxprocperuid`, or to the hard `RLIMIT_NPROC`, which the message names). (2) Sampled, per job: at every member scan (every 100 ms, or with each memory sample) the helper ends the job when more than `limits.processes` members are alive (receipt `limit: process`, reason `exit`). | `RLIMIT_NPROC` is charged to the real user ID: it counts **all** processes of your user, not the job. The kernel ceiling is only approximate per job: the kernel's per-user count differs from `proc_listpids` by a host-dependent offset (about 12 looser on the development machine), so a burst can exceed the budget by about that offset plus the scan latency; the helper's sampled check is the exact per-job bound. Other programs of yours that start shrink the job's budget, ones that end enlarge it. Threads are not counted (Linux counts tasks). A fork over the limit fails with `EAGAIN` at creation. The per-job bound is sampled: a short burst between two scans can exceed it, and the kernel ceiling stays the only hard bound. |
| Memory | The helper sums `phys_footprint` (`proc_pid_rusage`) of all job members every 250 ms, and every 50 ms while the sum is above 75 % of `memory_bytes`, and ends the job when it exceeds `memory_bytes` (receipt `limit: memory`, reason `exit`). | Sampled, not kernel-enforced: a spike between two samples is possible, and a fast allocation from far below 75 % can still overshoot before the sampling speeds up. `RLIMIT_AS` is not set in the tree profile because Darwin reserves large address ranges and compilers fail. |
| CPU, file size, open files, core | `RLIMIT_CPU` (`cpu_seconds`), `RLIMIT_FSIZE` 1 GiB, `RLIMIT_NOFILE` 1024, `RLIMIT_CORE` 0, set by the helper before `exec`. When the final child (the payload, which the gate `exec`s) is ended by `SIGXCPU`, the receipt says `limit: cpu`. | Per process. macOS has no call that reads these limits of another process, so the host does not re-verify them. Only the wait status of the final child is observable: a descendant that dies of `SIGXCPU` goes to its own parent and is not reported as `limit: cpu`. |
| Wall time | Helper timeout, then teardown. | |

Saved `process_limits` scoping (decision D12): on macOS the limits in the host file apply **only** when the tree profile is selected. Single-process runs keep `--process-limits` or the built-in defaults, so their descriptor, `RLIMIT_AS` and timeout do not change after `ww sandbox setup`. To change limits of single-process runs pass `--process-limits`. `tests/macos_host_config.rs` checks that the single-process descriptor is byte-identical with and without saved limits.

Observations: the receipt's `total_processes` is the peak member count from the helper's scans, which run every 100 ms, so a very short job may report fewer processes than existed (never more). `limit` is `memory` or `process` when the helper's sampler ended the job for that reason, and `cpu` when the final child itself was ended by `SIGXCPU`.

## What is stored

| Item | Where | Lifetime | List / dry run / delete |
| --- | --- | --- | --- |
| Host configuration (including `macos_toolchain_dirs`) | `~/.config/werkworker/native-sandbox.json` (0600, folder 0700 when setup created it) | Until `ww sandbox remove` | `ww sandbox status`, `ww sandbox list`, `ww data list` (as `host-config`); `remove --dry-run`; `remove` |
| Job and private directories, helper copy | `<user temp dir>/werk_tree/<job id>/` and `<job id>.private/`, where the user temp dir is `confstr(_CS_DARWIN_USER_TEMP_DIR)` (not `$TMPDIR`) | One job; the helper removes them after its confirmed teardown, the host removes them otherwise | Orphans are listed by `ww sandbox status` and `ww tmp list`; removed by `ww sandbox remove` and `ww tmp purge` |
| Proxy listeners | `127.0.0.1` and `[::1]`, ephemeral port | One run | Closed by teardown; the tests assert that none is left |

Nothing else: no launch agents, no profiles, no system settings, no accounts. The job directory is 0700 and holds `canary` (empty), `.ww-fence` (empty), `owner.lock`, `workspace.id` (the workspace identity as JSON) and the helper copy.

## Lifecycle and cleanup

### The job fingerprint

macOS offers no unprivileged cgroup or Job Object. The job is identified by its Seatbelt profile instead. The job directory is host-only: the profile grants no write there except `file-write-data` on the literal file `canary`, and `.ww-fence` is not writable at all. A process is a **member** of the job when it exists, belongs to your user, `sandbox_check(pid, NULL)` says it is sandboxed, it **may** write the canary and it **may not** write the fence. An unsandboxed process passes both writes and is excluded by the first rule, another sandbox that may write broadly is excluded by the fence, another job has a different canary path. The payload cannot drop its profile and cannot remove or replace the canary (`EPERM`). Before every scan the helper re-checks the identities (device and inode) of the job directory, canary and fence; a change ends the job as `cleanup_failed` instead of trusting a possibly blind scan.

### Teardown

On every end (exit, start failure, timeout, cancellation, host loss, a dropped future) the helper does:

1. `killpg(pgid, SIGKILL)` on the job's process group (the helper keeps the final child unreaped, so the group id cannot be recycled).
2. Every 20 ms for up to 5 s: list your processes, and for every member send `SIGSTOP`, re-check membership and the process's unique id, then `SIGKILL` (or `SIGCONT` if it no longer matches); reap direct children. This reaches members that left the group (`setsid`, double fork).
3. Success only when **two consecutive scans** find no member, no scan failed and the identities still match. Otherwise the job ends as `cleanup_failed`.
4. After a confirmed teardown the helper removes the private and the job directory (literal paths of this job, identity-checked) and writes the final report line (`done` with `reason`, `cause`, `status`, `peak_processes`, `limit`, `cleanup_confirmed`, `dirs_removed`).

**Supervision failure.** If the helper's own event wait fails while the job runs, the job is ended with reason `supervision_failed` (the tool call fails with `sandbox_unavailable`); cleanup still runs and is confirmed as usual. If the helper stops answering altogether (for example it is suspended), the host gives up waiting for `done` after `timeout_ms` plus 10 s, ends the helper and runs its own fingerprint teardown.

**Host loss.** The helper learns that the host died from the control pipe reaching EOF together with a changed parent or a `NOTE_EXIT` of the host process (within 150 ms); that is reason `host_lost`. A byte on the control pipe, or EOF while the host lives, is a cancellation.

**Helper loss.** If the report pipe ends without a complete `done` line, the host runs the fingerprint scan itself (stop, re-check membership and unique id, kill or continue). The host **never** calls `killpg`: it no longer owns the unreaped final child, so a recycled group id could hit a foreign group of yours. If the scan misses something `killpg` would have caught, the cleanup is reported as unconfirmed, which is the fail-safe direction.

**Dropped future.** The job guard closes the control pipe (the helper tears down), and a thread waits for the report, falls back to the host scan on EOF, and only then releases the workspace lease and removes the directories.

**Lease.** The workspace lease is released only after the cleanup is confirmed (two empty scans). An unconfirmed cleanup ends the tool call with `cleanup_failed` (the error carries the original reason as `cause`) and **keeps the workspace lease**; the host retries the cleanup in the background (every second for up to 10 minutes) and, if it still cannot confirm, keeps the lease until the host process exits instead of releasing it while something may still run in the workspace.

Limits of these guarantees:

- Every guarantee rests on the private `sandbox_check` function and on the fingerprint files. A process that is not sandboxed by this job's profile is not a member and is never touched; a member that a scan cannot see (for example because the scan itself fails) makes the cleanup unconfirmed, never silently successful.
- The helper has no kernel kill-on-close guarantee. If the helper and the host both die, nothing ends the job until the next `ww sandbox status`/`remove` (see below). Because the workspace lease lives in the host process it is gone too, so the host writes the workspace identity (canonical path, device and inode of the workspace root) into the job directory (`workspace.id`, host-only, removed with the directory) before it starts the helper, and every later tree run first looks at the orphaned job directories of your user: if one names the same workspace **and** its fingerprint scan finds live members, the run is refused with `cleanup_required` and a next step pointing to `ww sandbox status` and `ww sandbox remove`. If the scan itself fails the run is refused as well (nothing proves the workspace is quiet). Orphans without live members, of another workspace or without a record (a job of an older version) do not block; they stay listable and removable. The check has limits: it does not cover a single loss while the helper is still alive (it holds `owner.lock` during teardown, and a teardown that then fails leaves an orphan only after a new run may already have started); two separate `ww` processes in the same workspace are not coordinated by it; and nested workspaces are not detected (the match is by the root's device and inode only).
- Scan results are only as fresh as the 20 ms (teardown) and 100 ms (supervision) intervals; a very short-lived member can start and end between two scans (such a process is gone by itself, but it may be missing from `total_processes`).

### Orphaned jobs

An orphan is a job directory whose `owner.lock` can be taken, so no live helper holds it. A directory whose lock is held belongs to a live job of some host and is never listed or touched. Orphans are listed by `ww sandbox status` and `ww tmp list` (age rules of `ww tmp` apply, `--older-than-hours 0` includes recent ones), with the processes that still match their fingerprint. `ww sandbox remove` and `ww tmp purge` end those processes (stop, re-check, kill; never a process group) and then delete the job directory and its `.private` sibling by literal path. They delete nothing when the process scan cannot run or a process survives, and refuse any name that is not a job entry. A directory whose fingerprint files are missing cannot be scanned: it is deleted with a note.

## Residual risks

- **Process oracle.** No Seatbelt operation filters `getpriority`, `getpgid` and `getsid`: the payload can learn whether any pid of your user exists, and its process group and session. It reveals no arguments, environment or memory. `proc_pidinfo`, `kern.procargs2`, `kern.proc.pid`, `proc_pid_rusage` and signals to foreign processes are denied (tested against the host, the helper and another job).
- **Code-signing status.** `csops` with the status or cdhash flavours answers for foreign pids; `process-codesigning*` denies have no effect on it. Again no arguments, environment or memory.
- **IOKit.** `(deny iokit-get-properties)` closes the registry (`IOPlatformSerialNumber`, `IOPlatformUUID`); a real `cargo test` works without it (tested).
- **Descriptor window.** macOS has no `pipe2(O_CLOEXEC)`. The helper's pipes are created with `pipe` and then duplicated with `F_DUPFD_CLOEXEC`; a foreign `Command::spawn` in another host thread between those two calls could pass a raw pipe end on. The codebase has no process-wide spawn lock and none was added; no pipe carries a secret, the inherited end could only keep a pipe open (a flaky test of this window was seen once).
- **sysctl names.** The profile allows `sysctl-read` for an explicit list of names. It was built from names Seatbelt logged as denied for rustc, the linker and `xcodebuild`; the log is lossy, so the list is only partly witnessed. Seatbelt filters sysctls by **name, not by target process**, so the process-specific names `kern.proc.*`, `kern.procargs` and `kern.procargs2` are never in the list. A tool that needs another name fails with a denied sysctl instead of getting a wider profile. The list was exercised on macOS 26 only; macOS 15 is exercised by CI.
- **Process budget.** The kernel bound is per user, not per job (see [Limits](#limits)): other programs of yours influence it, and a fork bomb of this job can still use the whole remaining budget of your user. The per-job bound is sampled every 100 ms, so a burst between two scans can exceed it.
- **Memory.** Sampled every 250 ms (every 50 ms above 75 % of the limit); a fast allocation can exceed the limit between samples.
- **Approved general-purpose hosts** (for example `github.com`) remain a possible exfiltration channel; the proxy cannot see inside the TLS tunnel.
- **Private SPI.** `sandbox_check` can change with any macOS release; the profile then fails closed (`sandbox_unavailable`).
- The sandbox shares the host kernel and is not VM isolation; the path-based workspace binding of the single-process mode applies (see [cross-platform sandbox](cross-platform-sandbox.md#macos-explicit-constrained-mode)).
- Output redaction is not a guarantee against a hostile payload (see [Network](#network)).

## Local versus CI

| Aspect | Local (development Mac) | CI |
| --- | --- | --- |
| Runner | macOS 26.6.2, Xcode at `/Applications/Xcode.app` | The job named `native (macos-14, ...)` runs on `macos-15` (Darwin 24), a versioned `/Applications/Xcode_*.app`; ownership and licence state differ |
| SIP | Enabled | Relaxed on hosted runners |
| Process count of your user | Hundreds of GUI processes | Few; the `RLIMIT_NPROC` baseline differs a lot |
| Network tests | Local upstream only | `scripts/macos-tree-e2e.py --network` with real crates.io |

## Tests

All suites of this profile are serial and, with `REQUIRE_MACOS_TREE=1`, fail instead of skipping when a prerequisite is missing; `REQUIRE_SANDBOX=1` is set next to it in CI.

- `cargo test --locked --test macos_process_tree` (boundaries across fork, `posix_spawn` and exec, permissions, network rows, process budget, orphans, descriptor, `ww sandbox` cleanup, real `cargo test` with a grandchild), `--test macos_tree_run` (lifecycle: timeout, cancel, dropped future, killed helper, killed host, gate failures, network end to end), `--test macos_tree_supervisor` (the helper protocol), `--test macos_host_config` (limit scoping) and `cargo test --locked --lib runtime::macos_tree` (profile, gate, fingerprint, redaction, limit planning).
- `python3 -I scripts/macos-tree-e2e.py` (after `cargo build --bin ww --bin ww-macos-tree-supervisor`) runs a scripted `cargo test --offline` in a generated crate with a grandchild in a private `XDG_CONFIG_HOME`, checks the receipt (`backend` `seatbelt-tree`, exit 0, `total_processes`, `cleanup_confirmed`), searches output, receipts and the session store for the token, and verifies that no job directory, process or listener is left. `--network` additionally approves the `rust` hosts in the user host list of its private configuration folder (`ww sandbox net allow --global --preset rust --yes`, withdrawn again at the end with `net revoke --global` and `ww data purge --kind network-hosts --orphaned`; the script proves that no list, lock or temporary file is left), pins `itoa = "=1.0.11"` and runs cargo online through the proxy; it needs internet access and is configured in CI.
- The CI step "Test the macOS process-tree profile" runs the build, the three integration tests, the library tests and the e2e script once without and once with `--network`.

The sysctl-name test reads the Seatbelt deny log with `log show`. The kernel suppresses repeated reports, so the log can lack the line of the test's own deliberate denial (`kern.hostname`). When it does, the test prints a NOTE and checks only the lines that exist, so it passes without proof. A pass on a machine whose log has no Seatbelt lines therefore does not show that the sysctl list is complete (`tests/macos_process_tree.rs:1567-1677`). If `log show` cannot be read without admin rights, the check is skipped (`:1615-1626`).
