# Native child process implementation plan

The installed WerkWorker CLI should run a locally approved toolchain through `process.run`. Cargo must be able to start the compiler, linker and test programs in the same protected process tree. The limits of a job apply before the first instruction of the respective program and hold until the end of all descendants.

## Guideline

All three platforms follow the same pattern that OpenAI Codex and Anthropic's Sandbox Runtime also use: one operating-system sandbox per job that is mandatorily inherited by all children, no direct network, and an owner that ends the whole tree on completion or abort. Containers or VMs remain a possible later additional tier, not the default path. The common interface already exists: `Sandbox::run_managed` selects the platform backend, the backend descriptor is part of the approval hash, and Werk Protocol and the provider integration are independent of it. For child processes, therefore, neither changes to Werk Protocol nor to werk1112 are needed.

A host can start `ww rpc` as an operating-system child and control it over stdin/stdout; the Rust SDK can embed the same engine. This plan concerns the programs that the engine starts for `process.run`. [Host example](../examples/jsonl_client.py) · [Local control protocol](protocol.md) · [Runtime dispatch](../src/runtime.rs)

## Status

| Platform | Implementation | Next step |
| --- | --- | --- |
| Windows | Tree profile implemented: dedicated account, write-restricted token with writer group and Everyone, AppContainer without capabilities, private desktop, host-owned job, account-scoped WFP filters. Setup and removal via `ww-windows-provision --request` / `--deprovision`. The LPAC single-process profile remains the default. | The live run on a Windows 11 host, following [live-test-windows.md](live-test-windows.md) (includes `scripts/windows-tree-e2e.py` with `--bin target\release`). [Setup and boundaries](windows-process-tree-provisioning.md) |
| Linux | Default: bubblewrap starts the program in its own namespaces; the program can start children. Only `/usr` is mounted. `RLIMIT_NPROC` counts tasks of the host UID. Opt-in tree profile `bubblewrap-tree` implemented (section 2, steps 1-4): read-only toolchain mount, one systemd user scope with cgroup v2 `pids.max`/`memory.max` per job behind a fail-closed start gate script, teardown by `cgroup.kill`, a seccomp filter in both Linux profiles, network for approved hosts only through a per-run host proxy (listener opened by the host inside the job's network namespace), Cargo online when `index.crates.io` and `static.crates.io` are approved, `ww sandbox setup/status/remove`, `scripts/linux-tree-e2e.py` (also with `--network`). [Setup and boundaries](linux-process-tree.md) · [Design](linux-network-design.md) | Seccomp filter for the browser launch (follow-up); optional Cargo cache between runs. |
| macOS | Default: single-process profile (`seatbelt-single-process`): a supervisor starts one program, Seatbelt forbids `fork`/`posix_spawn`. Opt-in tree profile `seatbelt-tree` implemented (section 3): a per-job helper starts the payload behind a fail-closed start gate inside a Seatbelt profile that every descendant inherits; job membership by a Seatbelt fingerprint (`sandbox_check`), teardown by fingerprint scan until two empty scans, `RLIMIT_NPROC` per real user and sampled memory, network for approved hosts only through a dual-stack loopback proxy, output redaction of the proxy token, `ww sandbox setup/status/remove`, `scripts/macos-tree-e2e.py` (also with `--network`). [Setup and boundaries](macos-process-tree.md) · [Design](macos-process-tree-design.md) | Optional Cargo cache between runs. The offline and the `--network` end-to-end runs run in CI on macOS 15 and are green (the CI matrix uses `os: macos-15`; the check name still reads macos-14). |

### Cause of the earlier Windows start failure

The tree profile was previously hard-disabled with `sandbox_unqualified`, because every Rust toolchain in the payload ended with `0xC0000142`. The cause was the list of restricting SIDs: it contained only the private writer group. `bcrypt.dll` opens `\Device\KsecDD` with write access when it loads, and this device grants write permissions only to Everyone and the Application Package groups. With Everyone as an additional restricting SID, Cargo starts. Because the AppContainer check ignores Everyone ACEs, ordinary host objects that are writable by Everyone nevertheless stay closed. The unit test `native_bcrypt_import_requires_everyone_restricting_sid` demonstrates cause and fix without provisioning. The routes via PSEC/MXC and HCS containers that were pursued in the meantime are thereby obsolete and have been removed.

## 1. Common proof of product

`scripts/windows-tree-e2e.py` is the template. The offline test project, the local tool approval via `--script` and the evaluation of the tool result from the session store are platform-independent. Provisioning and observation of the processes remain OS-specific.

- The CLI runs `cargo test --offline` in a freshly created crate. The tests start a grandchild process, write in the workspace, and must fail when writing outside and when accessing the network. `executed=true`, exit code 0 and the markers of the tests are checked.
- After the run, everything that was created is removed.
- Linux has its variant, `scripts/linux-tree-e2e.py`; macOS has `scripts/macos-tree-e2e.py`.

## 2. Complete Linux based on Bubblewrap

1. (Done) Check whether Cargo, rustc, linker and sysroot are visible in the read-only `/usr`. If the toolchain lies outside (rustup under `~/.rustup`), mount exactly its directory read-only. Provide private or shared write locations for the Cargo cache, temporary files and build output. [Bubblewrap setup and environment](../src/runtime.rs)
2. (Done) For the strict tree profile, create a delegated cgroup v2 per job, set `pids.max` before the first payload and keep cgroup management outside the sandbox. The counting unit is tasks including threads. On hosts without delegation, this profile returns a clear error before the payload. [cgroup v2](https://www.kernel.org/doc/html/latest/admin-guide/cgroup-v2.html)
3. (Done) Check PID namespace cleanup with abort, timeout and abrupt host loss; in the strict path, end the cgroup as a whole and check `cgroup.events` for `populated 0` before the workspace is assigned again. [Isolation tests](../tests/isolation.rs) · [Lifecycle tests](../tests/native_lifecycle.rs)
4. (Done) Network only through a per-run host proxy with a domain allowlist, plus a seccomp filter in both Linux profiles against nested namespaces, the mount API, `AF_VSOCK` and other unused socket families. The design changed from the plan's Unix socket and relay: the host opens the proxy listener inside the job's network namespace, so nothing of werkWorker runs in the sandbox ([design](linux-network-design.md)). The start gate became a fail-closed script.

Steps 1-4 are implemented as the opt-in `bubblewrap-tree` profile; see [Linux process-tree profile](linux-process-tree.md).

## 3. Extend macOS with a standalone tree profile

Status: implemented as the opt-in `seatbelt-tree` profile; see [macOS process-tree profile](macos-process-tree.md) and the [design](macos-process-tree-design.md). The single-process suite stays the default. Where the implementation differs from the first plan:

1. (Done) A separate Seatbelt profile with `(allow process-fork)` that all children inherit; the inheritance of the file, network, descriptor and Mach boundaries across `fork`, `posix_spawn` and `exec` is checked with a probe built in the workspace and with a real `cargo test` (linker, SDK, test program). [Boundaries and host opt-ins](cross-platform-sandbox.md)
2. (Done, different from the plan) Lifecycle: a per-job helper binary (`ww-macos-tree-supervisor`) owns the job; job membership is a Seatbelt fingerprint (`sandbox_check` against two host-only files), and teardown is `killpg` in the helper followed by a fingerprint scan until two consecutive scans find nothing, which also reaches detached descendants. The host never calls `killpg` itself. There is no equivalent to the Job Object: the process budget is `RLIMIT_NPROC`, which macOS charges to the real user, so it is **per user, not per job** (a documented deviation from the Linux and Windows per-job budgets), and memory is sampled (`phys_footprint` every 250 ms), not kernel-enforced.
3. (Done) Network only to the local proxy port, analogous to Linux: a per-run host proxy on an ephemeral port bound on both `127.0.0.1` and `[::1]` (Seatbelt cannot express IPv4 only), with output redaction of the per-run token.

## Acceptance

| Required case | Expected observation |
| --- | --- |
| Process tree | Root, child and grandchild perform allowed work; Cargo builds and tests offline. |
| Permissions | Writing in the workspace succeeds, outside it fails. Host files and profiles of the host user remain unchanged. |
| Network | Direct TCP/UDP connections over IPv4 and IPv6 fail; DNS requests of the sandbox reach no server. |
| Process budget | At the configured limit, the additional start is rejected at creation. |
| Lifecycle | Regular end, start failure, timeout, abort and host loss leave no processes; the workspace can be assigned again afterwards. |
| Cleanup | Removing a provisioning leaves no accounts, groups, profiles, filters or directories. |
