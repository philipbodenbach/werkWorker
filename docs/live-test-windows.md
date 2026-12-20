# Live test: Windows process sandbox (as of 23 November 2026)

This guide checks on a real machine what unit tests cannot show: user binding, network access through the proxy, attaching an existing folder, detecting injected Git metadata, the security audit and removal without leftovers. All steps run in a **normal PowerShell without administrator rights**; where an administrator confirmation is needed, Windows asks via UAC.

Commands that are meant to run **in the sandbox** are given to the agent in `ww` (TUI) with the request to run them exactly as written with `process.run`. Only then do they really run through the sandbox.

Use a **throwaway repo** for the whole test, not your real project.

## 0. Preparation

```powershell
cargo build --release --features tui        # in F:\werkWorker
$env:PATH = "F:\werkWorker\target\release;$env:PATH"
ww --version
netsh interface ipv4 show excludedportrange protocol=tcp
netsh interface ipv6 show excludedportrange protocol=tcp
netstat -ano | findstr :4782
git config --global --get-all safe.directory
```

- If 47820–47829 lies in an excluded range (Hyper-V, WSL, Docker), later set up a different range below 49152 with `--network-ports`.
- `netstat` must show nothing on 47820–47829.
- If `safe.directory` contains a `*`, remove it for the test: the protection against injected repos relies on Git's ownership check.

Create the throwaway repo:

```powershell
cargo new --vcs git C:\Temp\ww-live\proj
cd C:\Temp\ww-live\proj
cargo add serde --features derive
git add -A; git commit -m init
```

## 1. Set up with network, Git and Python

```powershell
ww sandbox setup --network --dry-run      # read the preview: copies of Git (~310 MB) and Python (~60 MB), port range, CA bundle
ww sandbox setup --network                # one UAC confirmation
ww sandbox status
ww sandbox doctor
```

Expected: `doctor` reports network "blocked except the local proxy", start probe green, no warning about `safe.directory`.

## 2. User binding

- **Same user, different session:** sign out and sign in again (or sign in via Remote Desktop), then `ww sandbox doctor`. Expected: works.
- **Different Windows user** (if available): as that user, `ww sandbox doctor --verbose`. Expected: rejection with "belongs to a different Windows user".

## 3. Basic test in the sandbox's own workspace

```powershell
python scripts\windows-tree-e2e.py
```

Expected: `cargo test --offline` runs in the tree, grandchild process ok, writing outside denied, network denied, receipt ok, cleaned up.

## 4. Attach a folder

```powershell
ww sandbox attach C:\Temp\ww-live\proj --dry-run    # preview: locks, placeholders, hard links
ww sandbox attach C:\Temp\ww-live\proj              # one UAC confirmation
ww sandbox list
icacls C:\Temp\ww-live\proj\.git | Select-Object -First 8
```

Expected: locks for the three sandbox SIDs on `.git`, `.werkworker`, `.vscode`, `.husky`, `.github\workflows`. The placeholders that were newly created belong to you (`icacls`/`Get-Acl`).

The preview and the report also list "Parent folders": the folders between the drive root and the attached folder (here `C:\Temp`, `C:\Temp\ww-live`), on which the sandbox gets an attributes-only entry (`icacls C:\Temp` shows one entry per sandbox principal with `(RA,X,S)`-style rights and no inheritance; the drive root is unchanged). `ww sandbox detach` removes them again as long as no other attached folder still needs them.

While a sandbox run is active (e.g. a long `ww run` or a running `process.run`, including a background process it started), `ww sandbox detach C:\Temp\ww-live\proj` must be rejected with `sandbox_busy`: the lock applies from the first sandboxed tool call until that call (and its background processes) has ended and the workspace is released. An open but idle session that has not yet run anything in the sandbox does not block.

## 5. Fetch dependencies, build offline

```powershell
cd C:\Temp\ww-live\proj
ww sandbox fetch --dry-run
ww sandbox fetch
```

In `ww` (workspace `C:\Temp\ww-live\proj`): "Run `cargo test` with process.run." Expected: green, offline.

## 6. Network through the proxy

```powershell
ww sandbox net presets
ww sandbox net allow --global --preset python   # answer n: nothing is allowed
ww sandbox net allow --global --preset github --yes
ww sandbox net list
```

The sandbox of this test must have been set up with `ww sandbox setup --network`: without it every process
start that carries approved hosts fails with `network_unavailable` (the way out is `ww --net-off`, or revoking
the hosts). The approvals are global (the user host list, every project); there is no per-project scope. A
change of the list applies from the next tool call. For a single start, `ww --net-allow <host>` or
`--net-preset <name>` needs no list.

The automated tests prove the route from the list to the proxy (a listed host passes the allowlist, an unlisted
host gets 403, a hard deny gives no network) on macOS and Linux against the real sandbox, and on Windows at the
level of the run preparation with the real proxy; what the payload itself sees of the proxy (its environment and
the fence from inside) is re-qualified only by the next live run of this section.

In `ww`, each with process.run:

1. `git clone https://github.com/rust-lang/rustlings.git C:\Temp\ww-live\proj\tmp-clone` → expected: works (also with the relative target `tmp-clone`, and `git init -q tmp-g1`; also `git -C . status` in the attached repo without "dubious ownership" and no `git credential-manager` attempt). Requires schema 17/18 and re-attaching the folder with `ww sandbox attach`.
2. `python -m pip download --no-deps -d C:\Temp\ww-live\proj\tmp-pip requests` → expected: rejected; the receipt shows "denied hosts (requested by the sandbox, not verified): pypi.org …" with the per-run command `ww run --net-allow pypi.org` and a pointer to `ww sandbox net allow --global`.
3. Approve with `ww sandbox net allow --global --preset python --yes` (or start `ww` with `--net-preset python`), then repeat step 2 → expected: works. The approval dialog lists "Reachable hosts" with their origin ("your user list (every project)" or "this process (...)").
4. Payload console (schema 17/18, own hidden console): `cmd /d /c git --version` → expected: exit 0 and "git version …" in the output (previously crash 0xC0000008); `python -c "import subprocess; subprocess.run(['git','--version'])"` → expected: exit 0, the Git output is in the captured output. No console window appears on your desktop. One more process in the Job is normal (`conhost.exe`); the process limit must be at least 3.

During a run, in a second PowerShell:

```powershell
Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -ge 47820 -and $_.LocalPort -le 47829 }
```

(Works in Windows PowerShell 5.1 and PowerShell 7; 5.1 does not accept `-LocalPort 47820..47829`.) Expected: during a run with network, `ww.exe` holds all ten ports 47820–47829 on `127.0.0.1` and `::1` (the proxy or a lock holder, so that no other local program can occupy a port the sandbox is allowed to reach); after the run they are free.

Occupied port: start `python -m http.server 47825 --bind 127.0.0.1`, then trigger any process.run in `ww` → expected: rejection `network_range_busy` with the port number. Stop the server afterwards.

## 7. Injected Git metadata

In `ww`, with process.run:

```
cmd /c "mkdir x & echo ref: refs/heads/main> x\HEAD & mkdir x\objects x\refs"
```

Expected: The receipt reports that the sandbox created a directory shaped like a bare repository ("owned by the sandbox account"). This is a **report only** (report-only, `ww sandbox doctor` lists it): it does not block any further run, and no `attach_findings_pending` is expected. The directory belongs to the sandbox account; Git refuses it as a foreign repository.

The case that does block is a gitfile created by the sandbox (a `.git` file that points to another location):

```
cmd /c "mkdir sub & echo gitdir: C:\Temp\ww-live\elsewhere> sub\.git"
```

Expected: The receipt reports a finding ("gitfile (a file named .git)"); the next run is rejected with `attach_findings_pending`.

```powershell
ww sandbox review                             # expected: lists the gitfile
Remove-Item -Recurse C:\Temp\ww-live\proj\sub, C:\Temp\ww-live\proj\x
ww sandbox review                             # expected: finding gone; the next run works
```

Control check (must **not** become a finding): outside the sandbox, between two runs, create `git init C:\Temp\ww-live\proj\sub2` and a file `.vscode\settings.json`, then trigger a run. Expected: only the notice "protected new repository metadata", no blocking finding. Normal tool calls (`files.read`) must also not be noticeably slower than without an attachment.

## 8. Crash

During a longer process.run (e.g. `cargo test`), run `taskkill /f /im ww.exe` in a second PowerShell. Then `ww sandbox doctor` and a new run. Expected: **nothing is made up for**. `incomplete-run.json` (cleanup receipt) and `scan-pending.json` remain in the provisioning folder, `ww sandbox doctor` reports `cleanup_required` (exit 3), and every further run is rejected with `cleanup_required` until `ww sandbox remove` and then `ww sandbox setup` have recreated the sandbox (see `docs/windows-process-tree-provisioning.md`). Afterwards check that a run works again. `ww sandbox remove` detaches the attached folders itself (report: `attachments_detached`); after recreating, you therefore have to attach the folder again (`ww sandbox attach`) for the following steps, or you run step 8 only after step 9.

## 9. Security audit

```powershell
ww sandbox doctor --audit
ww sandbox doctor --audit --json > $env:TEMP\ww-audit-stdout.json
ww sandbox doctor --audit --out $env:TEMP\ww-audit.json
ww sandbox doctor --audit --out $env:TEMP\ww-audit.json   # expected: rejection, file exists
```

Expected: list of writable objects with the granting entry; `\Device\KsecDD` appears; objects that cannot be checked are listed under "Not evaluated". In Event Viewer, a logon event 4624 for the `wwbox_` account is normal. Feel free to send the result back to me, then I will enter the measured residual surface in `docs/security.md`.

## 10. Native test suite

**Run as the last step before step 11** (otherwise `ww sandbox remove` and `ww sandbox setup` afterwards): The case `HOST_DEATH_AND_RESTART_DENIAL` deliberately kills the host in the middle of the run and leaves behind `runtime-1\incomplete-run.json` with `{"cleanup":"unconfirmed"}`. After that the sandbox is locked (`cleanup_required`); only `ww sandbox remove` plus `ww sandbox setup` clears it. This is not an error.

Without an open `ww` session, with `ww sandbox review` empty, in an interactive PowerShell without admin rights (Windows PowerShell 5.1 or `pwsh`):

```powershell
Get-Content "$env:APPDATA\werkworker\native-sandbox.json"   # read the path to provisioning.json
.\scripts\run-native-suite.ps1 -Manifest <path to provisioning.json> -ResultFile $env:TEMP\native-suite.json
Get-ChildItem $env:TEMP -Filter "ww-native-suite-*"   # expected: nothing left
```

At the end the script prints a notice that the sandbox now needs `remove` + `setup`. Anyone who calls `scripts\validate-windows-process-tree.py suite` directly (without the script) cleans up nothing: in the folder given with `--evidence`, `suite-build` of about 4–5 GB stays behind (the script removes its `ww-native-suite-*` folder in `%TEMP%`). Delete that folder yourself in that case.

## 11. Detach and remove

```powershell
ww sandbox detach C:\Temp\ww-live\proj      # UAC; report lists open findings and skipped objects
icacls C:\Temp\ww-live\proj                 # expected: no sandbox SIDs any more
ww data list
ww sandbox net revoke --global <host>       # once for every host of step 6, or:
ww data purge --kind network-hosts --all --include-config --dry-run
ww data purge --kind network-hosts --all --include-config
ww data purge --kind network-grants --all --dry-run   # only if older versions left per-project files
ww sandbox remove --dry-run
ww sandbox remove --remove-workspace        # UAC
ww sandbox status                           # expected: not set up
ww data list                                # expected: no sandbox leftovers
```

Check that nothing is left:

```powershell
Get-LocalUser | Where-Object Name -like "wwbox_*"
Get-LocalGroup | Where-Object Name -like "wwrite_*"
Get-ChildItem "$env:LOCALAPPDATA\Packages" | Where-Object Name -like "werkworker*"
Get-ChildItem "$env:LOCALAPPDATA\werkWorker\fetch" -ErrorAction SilentlyContinue
CheckNetIsolation LoopbackExempt -s | Select-String -Pattern "S-1-15-2" -Context 0,1
```

Expected: no account, no group, no package profile, no fetch leftover, no loopback exemption for the sandbox package. Afterwards `Remove-Item -Recurse C:\Temp\ww-live`.

## What you send back to me

For each step: ok / not ok; for not ok, the complete message (error code and text). Steps 6 (proxy and ports), 7 (no false findings) and 9 (audit result) are especially important.
