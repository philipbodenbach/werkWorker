# Linux process-tree profile

The Linux process-tree profile runs `process.run` and `process.start` commands so that Cargo can start rustc, the linker and the test binary, and those may start further programs, all inside one boundary that bounds the whole tree: a bubblewrap sandbox in a transient systemd user scope with cgroup v2 limits. Its backend id is `bubblewrap-tree`.

The profile is an explicit host choice. Without `linux_process_tree` in the trusted host configuration the default `bubblewrap` profile stays active and its descriptor, approval hashes and behaviour do not change. Windows has its own profile: [Windows process-tree provisioning](windows-process-tree-provisioning.md).

## Requirements

- bubblewrap (the same launcher the default profile uses; `WERK_WORKER_BWRAP` or `--bubblewrap` select it).
- cgroup v2 mounted at `/sys/fs/cgroup`, Linux 5.14 or newer (`cgroup.kill`).
- A running systemd user manager that delegates the `pids` and `memory` controllers, `/usr/bin/systemd-run`, and `/run/user/<uid>` (private, owned by you, with the `bus` socket). Check the delegation with:

  ```sh
  cat /sys/fs/cgroup/user.slice/user-$(id -u).slice/user@$(id -u).service/cgroup.controllers
  ```

  The output must contain `pids` and `memory`. On a server without a login session run `sudo loginctl enable-linger "$USER"` once.
- A Rust toolchain directory with `bin/cargo` and `bin/rustc` as regular files, owned by you or root and not writable by group or others (a rustup toolchain such as `~/.rustup/toolchains/stable-x86_64-unknown-linux-gnu`).

WSL 2: enable systemd with `[boot]` / `systemd=true` in `/etc/wsl.conf`, then run `wsl --shutdown` once. Without a systemd user session the profile fails before the payload with `sandbox_unavailable` and the message "The Linux process-tree profile needs a systemd user session with cgroup v2 (pids and memory delegated)".

## Setup, status and removal

```text
ww sandbox setup  [--toolchain DIR] [--yes] [--dry-run [--json]]
ww sandbox status [--json]
ww sandbox remove [--yes] [--dry-run] [--json]
```

`setup` validates the toolchain and the systemd user session with the same checks as every launch, and saves one entry, `linux_process_tree.toolchain`, in `$XDG_CONFIG_HOME/werkworker/native-sandbox.json` (else `~/.config/werkworker/native-sandbox.json`). Then it runs the doctor probe (`cargo --version` inside the sandbox) as a self-check. Without `--toolchain` it proposes the rustup default toolchain, read from `$RUSTUP_HOME` or `~/.rustup` (`settings.toml`, `toolchains/`; rustup is never run), and saves it only with `--yes`. If the file has no `process_limits` entry, setup writes coding limits sized for real Cargo builds (300 s timeout, 8 GiB memory for the whole tree, 600 s CPU, 512 tasks including threads; the Windows setup writes the same budget with 64 processes); an existing entry is kept untouched and the output says so. `--dry-run` shows everything without writing; `--json` (with `--dry-run`) prints it machine-readable.

The host file is trusted input: it must be a plain file (no link), owned by you or root, with no group or other write bit, in a folder that is owned by you or root without group or other write bit. Ubuntu's usual umask 002 can leave an existing `~/.config/werkworker` (made by the TUI) at 0775. Only `setup` repairs this: when you own that folder it removes the group/other write bits (`chmod go-w`) and says so, also in `--dry-run`. A folder you do not own is never changed; setup stops with the reason.

`status` shows whether the profile is selected, the toolchain and its validation, cgroup v2 and the session check with the delegated controllers. `remove` deletes the `linux_process_tree` entry and the file and its folder when nothing else remains. Saved `process_limits` are removed only when they are exactly the limits setup wrote; limits you chose or edited stay, and the output says which case applies. Nothing else is persisted: job scopes are transient systemd units that end with their job. `ww sandbox list` and `ww data list` show the file as `host-config`.

You can also select the profile for one run with `--native-sandbox-config <file>` containing `{"linux_process_tree":{"toolchain":"/path/to/toolchain"}}`.

## What a job gets

| Layer | Effect |
| --- | --- |
| systemd user scope `ww-job-<random>.scope` | One cgroup per job: `pids.max` = `limits.processes`, `memory.max` = `limits.memory_bytes`, `memory.swap.max` = 0. Counted are tasks, including threads. |
| Start gate | `systemd-run --scope` executes bubblewrap, which waits (`--block-fd`) until the host has found the scope, verified its limits and written to the gate. A scope that systemd did not create, or created with other limits, never runs the payload (`sandbox_unavailable`). |
| bubblewrap | The same namespaces, mounts and environment as the default profile (no network, private `/tmp` and `/run`, `/workspace` bound by descriptor). |
| Mounts | `/usr` read-only, `/etc/alternatives` read-only (so `/usr/bin/cc` resolves), the toolchain read-only at `/opt/toolchain`. `PATH=/opt/toolchain/bin:/usr/bin:/bin`, `CARGO_HOME=/tmp/cargo-home` (private, gone with the job). |
| Teardown | On exit, timeout, cancel, input failure or a dropped future, the host writes `1` to `cgroup.kill` and waits for `populated 0` in `cgroup.events` (up to 5 s, else `cleanup_failed`) before the workspace lease is released. If the host disappears, bubblewrap `--die-with-parent` and the PID namespace end the job and systemd removes the empty scope. |

All cgroup management happens in the host, outside the sandbox. The approval descriptor names the backend and carries the SHA-256 of bubblewrap, `systemd-run`, `bin/cargo` and `bin/rustc` and the canonical toolchain path; digests are cached until the file changes.

### Limits

`RLIMIT_NPROC` is charged to the real user ID, so it counts all processes of the user and cannot bound one job. `RLIMIT_AS` limits virtual size, which breaks compilers that reserve large address ranges. Both are replaced by the per-job `pids.max` and `memory.max`. The per-process limits `RLIMIT_CPU` (`cpu_seconds`), `RLIMIT_FSIZE` (1 GiB), `RLIMIT_NOFILE` (1024) and `RLIMIT_CORE` (0) and `PR_SET_NO_NEW_PRIVS` stay. `memory.max` also counts page cache of the private `/tmp`; size `memory_bytes` for build output. Rust builds spawn many threads, which is why the setup default is 512 tasks; the generic defaults (128 tasks, 1 GiB, 30 s) are too small for a real build.

Observations: the receipt's `total_processes` is the cgroup's peak task count, and `limit` is `process` when forks were refused (`pids.events`) or `memory` when the OOM killer ran (`memory.events`). They are sampled every 250 ms, and systemd removes an empty scope immediately, so a job that ends in under about 250 ms may report no count at all (unknown, never zero) and a limit hit that kills the whole job at once may go unnoticed.

### Offline cargo

The sandbox has no network, so cargo runs offline: the project may use path dependencies or vendored sources only (`cargo vendor`, with `[source]` replacement in the project). No registry cache is provided. `scripts/linux-tree-e2e.py` shows a minimal offline crate.

### Browser

Browser sessions keep the default profile's isolation. With the process-tree profile selected, the one-shot `browser.check` is refused with `sandbox_unavailable` instead of running with a different boundary.

## Remaining boundaries

- No network at all yet. The plan's next step is a host proxy with a domain allowlist (Unix socket in the sandbox) plus a seccomp filter against further Unix sockets and nested namespaces.
- `/usr` and `/etc/alternatives` are readable, as in the default profile. The rest of the host file system, your home and the host `/tmp` are not visible.
- Toolchain digests are checked when the approval is prepared and again before dispatch, not at the instant of the mount; a toolchain you own can be changed in that window. Keep it writable only by you.
- The cgroup limits bound the user's own scope. They are not a security boundary against a host root and need a user session that the same user controls.

## Tests

`cargo nextest run --locked --test linux_process_tree` (set `REQUIRE_LINUX_TREE=1` to fail instead of skipping when the prerequisites are missing; `WERK_WORKER_TREE_TOOLCHAIN` selects the toolchain) and `python3 scripts/linux-tree-e2e.py` (after `cargo build --bin ww`) run the real kernel checks: a Cargo build with a grandchild, process and memory budgets, timeout, cancel and dropped-future teardown with detached descendants, the unavailable-session and bad-toolchain paths, and the descriptor. The CI job `linux-real-sandbox` enables lingering for its user and runs both.
