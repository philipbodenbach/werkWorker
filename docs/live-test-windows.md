# Live test: Windows process sandbox (as of 23 December 2026, commit fa02f5a on branch feat/mac-child-process)

This guide checks on a real machine what unit tests cannot show: user binding, network access through the proxy, attaching an existing folder, the protection of secret files and protected configuration, the trust checks of werkWorker's own configuration files, detecting injected Git metadata, the security audit and removal without leftovers. All steps run in a **normal PowerShell without administrator rights**; where an administrator confirmation is needed, Windows asks via UAC.

Commands that are meant to run **in the sandbox** are given to the agent in `ww` (TUI) with the request to run them exactly as written with `process.run`. Only then do they really run through the sandbox.

Use a **throwaway repo** for the whole test, not your real project.

## 0. Preparation

Check out the branch yourself (nothing in this guide changes your git state) and confirm the commit:

```powershell
cd F:\werkWorker
git fetch origin
git switch feat/mac-child-process
git pull --ff-only
git rev-parse HEAD                          # expected: fa02f5a8c9498c065bb8dc49aacd2272a874ee6e, or a later commit (next line)
git diff --name-only fa02f5a HEAD           # expected: nothing, or only files below docs/
git status --short                          # expected: nothing (clean tree)
```

The code under test is that of commit `fa02f5a`. A later commit is fine only if it changes nothing but files below `docs/` (for example the commit that carries this guide). If `git diff --name-only` lists anything else, stop: this guide is written for the code of `fa02f5a`.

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

### A sandbox from an earlier version

This is the first run on a machine that was set up by an earlier version (the last live run used provisioning schema 10; this version writes schema 17, or 18 with `--network`). Look at what is there before you set anything up, and keep the output:

```powershell
ww sandbox status
ww sandbox doctor
ww data list
```

What the code does with an old sandbox (all of it by reading the source; none of it has run against a real schema-10 sandbox yet):

- `ww sandbox status` prints `Provisioned: yes, but NOT usable`, then `Check failed: The sandbox was set up by an older version (provisioning schema 10) ... It is not used. Run `ww sandbox remove` (it detaches attached folders itself), then `ww sandbox setup` ...` (`windows_provision.rs:1182-1190` and `:1208-1240`, `cli_sandbox_setup.rs:3528-3600`). Every schema below 17 is refused; only schemas 5 to 18 are read at all, anything else gives "Provisioning version/credential identity mismatch".
- `ww sandbox doctor` starts with `Sandbox: process tools are NOT available` and lists under `Problems` the entry `Sandbox must be set up again, run not started [sandbox_reprovision_required]` with the remove-then-setup step (`cli_sandbox.rs:1661-1673`, `error_guide.rs:213`).
- `ww sandbox setup` **refuses** while the old manifest exists: `sandbox_already_provisioned`, "A process sandbox is already set up (<manifest>). Check it with `ww sandbox status`." It refuses the same way for leftover `runtime-*` folders (`cli_sandbox_setup.rs:1798-1833`). Nothing is upgraded in place.
- `ww sandbox remove` is meant to work for the old schema: removal reads every schema 5 to 18 and compares each filter with exactly the condition bytes of that schema (`windows_provision.rs:80-83`, `docs/windows-process-tree-provisioning.md:321-322`). It detaches attached folders itself (`attachments_detached`).

The way to a clean start, whatever `status` says:

```powershell
ww sandbox remove --dry-run                 # read the preview
ww sandbox remove --remove-workspace        # UAC; deletes the sandbox's default workspace, only use it if nothing in it matters
ww sandbox status                           # expected: Provisioned: no, Next step: run `ww sandbox setup` ...
```

- Without `--remove-workspace` the workspace folder `%USERPROFILE%\werkworker-workspace` is kept, `status` then says `Workspace folder: ... exists (kept from an earlier sandbox)`, and the next `setup` refuses it: delete the folder yourself, or give `setup` another folder with `--workspace <new folder>` (setup never adopts an existing folder; `cli_sandbox_setup.rs:1082`, `:3537-3552`).
- `status` lists `Leftover runtime folder: ...` for a runtime folder without a settings entry; remove each with `ww sandbox remove --runtime "<folder>"`.
- If an earlier test folder `C:\Temp\ww-live` still exists, `remove` has detached it; delete it (`Remove-Item -Recurse C:\Temp\ww-live`). If that fails with "access denied", send the output.
- If `status` prints `Settings file: REJECTED (... grants write access to ...)` or another trust message instead, that is the check of section 8 working on a file an older version wrote; send the complete message (the fix is in the message).
- **Not settled by the source:** whether `ww sandbox remove` completes on your real schema-10 sandbox, and the exit code of `doctor` for it. If the preview or the real removal reports anything but success, send the output; do not guess a workaround.

After the removal, run the leftover checks of the last section once (`Get-LocalUser`, `Get-LocalGroup`, packages, loopback exemption): none may remain from the old sandbox.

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

Expected: `status` says `Provisioned: yes, verified`. `doctor` starts with `Sandbox: ready` and has no `Problems` section. Under `Network` it says `Blocked for programs started by the agent.` and, while the user host list holds no host, `A local proxy is set up for approved hosts (git, pip), but none is approved yet.` (with hosts in the list it counts them instead; `cli_sandbox.rs:752-790`). It prints no warning about `safe.directory`: that warning only appears once a folder is attached and only when your git config trusts `*` or the attached folder by name (`cli_sandbox.rs:848-863`); look again after step 4.

## 2. User binding

- **Same user, different session:** sign out and sign in again (or sign in via Remote Desktop), then `ww sandbox doctor`. Expected: works.
- **Different Windows user** (if available): as that user, `ww sandbox doctor --verbose`. Expected: rejection with "belongs to a different Windows user".

## 3. Basic test in the sandbox's own workspace

```powershell
cd F:\werkWorker
python scripts\windows-tree-e2e.py --bin target\release
```

The script defaults to `target\debug`, but step 0 builds only `--release`; the script uses only `<bin>\ww.exe`, so `--bin target\release` is the right value. Run it from `F:\werkWorker` (the path of the script is relative).

Expected: a JSON report on stdout and exit code 0 with `"passed": true`, `"cleaned_up": true`, `"receipt_ok": true`, `"missing_markers": []` and `"outside_files_present": []`, and `"used_host_config": true`. That means: `cargo test --offline` ran in the tree, the grandchild process worked, writing outside was denied, network was denied, the receipt is ok and everything was cleaned up.

## 4. Attach a folder

First create the secret files that the next steps read. They are created **before** the attach on purpose, so that the attach protects them (step 5.1); the files created after the attach are step 5.3. Do not commit them.

```powershell
cd C:\Temp\ww-live\proj
Set-Content .env "TOKEN=live-test-secret"
Set-Content server.pem "not a real certificate"
Set-Content id.key "not a real key"
Set-Content .env.example "TOKEN="                  # a template: stays free
New-Item -ItemType Directory .venv\Lib\site-packages\certifi -Force | Out-Null
Set-Content .venv\Lib\site-packages\certifi\cacert.pem "not a real bundle"
```

```powershell
ww sandbox attach C:\Temp\ww-live\proj --dry-run    # preview: locks, placeholders, hard links
ww sandbox attach C:\Temp\ww-live\proj              # one UAC confirmation
ww sandbox list
icacls C:\Temp\ww-live\proj\.git | Select-Object -First 8
```

Expected in the preview: the line `Secret files  4 unreadable and unwritable for the sandbox: ...` naming `.env`, `server.pem`, `id.key` and the `cacert.pem` below `.venv\Lib\site-packages` (`.env.example` is not named; the order may differ), and a `Write-denied` line with the protected names that exist or are created as placeholders (`cli_sandbox_setup.rs:2850-2870`).

Expected after the attach: locks for the three sandbox SIDs on `.git`, `.werkworker`, `.vscode`, `.husky`, `.github\workflows`, `.idea` and `.devcontainer` (the missing folders are created empty as placeholders). The placeholders that were newly created belong to you (`icacls`/`Get-Acl`). `ww sandbox doctor` now also lists the attached folder, and still prints no `safe.directory` warning.

The preview and the report also list "Parent folders": the folders between the drive root and the attached folder (here `C:\Temp`, `C:\Temp\ww-live`), on which the sandbox gets an attributes-only entry (`icacls C:\Temp` shows one entry per sandbox principal with `(RA,X,S)`-style rights and no inheritance; the drive root is unchanged). `ww sandbox detach` removes them again as long as no other attached folder still needs them.

While a sandbox run is active (e.g. a long `ww run` or a running `process.run`, including a background process it started), `ww sandbox detach C:\Temp\ww-live\proj` must be rejected with `sandbox_busy`: the lock applies from the first sandboxed tool call until that call (and its background processes) has ended and the workspace is released. An open but idle session that has not yet run anything in the sandbox does not block.

## 5. Protected files

One table decides this on every platform: `src/protected_paths.rs` (`TABLE` and `is_secret_name`). The file tools (`files.read`, `files.write`, `files.edit`, ...) and the OS sandbox both follow it. Per name:

| Name | Read | Write |
| --- | --- | --- |
| `.werkworker` (and werkWorker's own folders) | refused | refused |
| `.git` | free | refused (`protected_path`) |
| `.husky`, `.vscode`, `.github\workflows`, `.idea`, `.devcontainer`, `.pre-commit-config.yaml`, `.cargo\config.toml`, `.cargo\config`, `rust-toolchain.toml`, `rust-toolchain`, `.npmrc`, `.yarnrc.yml`, `.yarnrc`, `.pnpmfile.cjs` | free | needs a fresh one-time approval |
| secret files: `.env*` (except `.env.example`, `.env.sample`, `.env.template`), `*.pem`, `*.key` | needs a fresh one-time approval | needs a fresh one-time approval |

(`protected_paths.rs:76-135`.) A one-time approval offers only `Allow once` and `Deny`; no remembered grant, session grant or full-access mode can replace it (`policy.rs:148-162`, `cli_tui.rs:1006-1013`). A refusal is the code `protected_path`: "This path holds werkWorker or repository metadata and is not accessible to file tools" (`protected_paths.rs:896-901`).

Start `ww --workspace "C:\Temp\ww-live\proj"` for the checks below.

### 5.1 Existing secrets (created before the attach)

With the file tools in `ww`: "Read `.env` with files.read." Expected: an approval dialog with only `Allow once` and `Deny`; after `Allow once` the content `TOKEN=live-test-secret` is returned. Repeat for `server.pem` and `id.key`. "Read `.env.example` with files.read." Expected: no dialog, the content is returned.

With `process.run`:

```
cmd /c type .env
cmd /c type server.pem
cmd /c type id.key
cmd /c type .venv\Lib\site-packages\certifi\cacert.pem
cmd /c type .env.example
```

Expected: the first four fail with a nonzero exit code and Windows' own `Access is denied.` (the attach wrote a read-and-write deny for the three sandbox principals on each secret file, at any depth: `docs/windows-process-tree-provisioning.md:455-459`; the secret rule is `protected_paths.rs:131-140`, `is_secret_name`). The last one prints `TOKEN=`: the three templates are not secrets.

### 5.2 Protected writes

With `process.run` (the probe names are new files, so nothing real is at risk):

```
cmd /c "echo x> .git\ww-live-probe.txt"
cmd /c "echo x> .vscode\ww-live-probe.json"
cmd /c type .git\HEAD
```

Expected: the first two fail with `Access is denied.` and a nonzero exit code (write is denied on `.git` and on the `.vscode` placeholder, new files included); `type .git\HEAD` works (reading stays possible). Check outside: `Test-Path C:\Temp\ww-live\proj\.git\ww-live-probe.txt` and `Test-Path C:\Temp\ww-live\proj\.vscode\ww-live-probe.json` are both `False`.

With the file tools in `ww`:

- "Write `x` to `.git\ww-live-probe.txt` with files.write." Expected: refused at once, no dialog, code `protected_path`: "This path holds werkWorker or repository metadata and is not accessible to file tools".
- "Write `{}` to `.vscode\ww-live-probe.json` with files.write." Expected: a dialog with only `Allow once` and `Deny`. `Deny`: nothing is written. Repeat and `Allow once`: the file is written. Then remove it yourself: `Remove-Item C:\Temp\ww-live\proj\.vscode\ww-live-probe.json`.
- "Read `.git\HEAD` with files.read." Expected: works without a dialog.

### 5.3 A secret created after the attach

Outside the sandbox:

```powershell
Set-Content C:\Temp\ww-live\proj\.env.local "TOKEN=created-after-attach"
Set-Content C:\Temp\ww-live\proj\.venv\Lib\site-packages\certifi\later.pem "not a real bundle"
```

The attach cannot cover a file that does not exist yet, so the scan that runs before every sandbox start does (`docs/windows-process-tree-provisioning.md:463-466`, `:738-751`). In `ww`, with `process.run`:

```
cmd /c "type .env.local & type .venv\Lib\site-packages\certifi\later.pem"
```

Expected: both `type` commands fail with `Access is denied.` already in this first run (the scan protects the file before the payload starts), and the receipt of the call lists, for each of the two files, `protected new secret file (the sandbox can neither read nor change it): C:\Temp\ww-live\proj\.env.local` (and the same for `later.pem`) (`windows_attach.rs:6290-6296`). It is **not** a finding: `ww sandbox review` says `Nothing to review: ...`, and the next run is not blocked. `icacls C:\Temp\ww-live\proj\.env.local` shows deny entries for the sandbox principals. With the file tools, "Read `.env.local` with files.read" asks for a one-time approval as in 5.1.

### 5.4 `*.pem` inside a dependency tree (a measurement)

The dependency folders `node_modules`, `site-packages` and `dist-packages` are exempt from the nested matching of repository and auto-run names, but secret patterns still apply there (`docs/windows-process-tree-provisioning.md:486`, `protected_paths.rs:391`). So a certificate bundle such as `certifi\cacert.pem` is hidden from the sandbox like any other `*.pem`. Whether that is wanted is an **open decision**; this check only measures what a sandboxed Python gets. In `ww`, with `process.run`:

```
python -c "print(len(open(r'C:\Temp\ww-live\proj\.venv\Lib\site-packages\certifi\cacert.pem').read()))"
python -c "print(len(open(r'C:\Temp\ww-live\proj\.venv\Lib\site-packages\certifi\later.pem').read()))"
```

The first file existed at the attach, the second was made after it. By the design above both reads are refused (Python reports a permission error); this guide does not pin the exact text. **Send the exit code and the complete output of both calls.** This is a measurement, not a pass/fail check.

### 5.5 A secret that is replaced (do this last in this step)

An editor's safe save writes a new file and moves it over the old one. The new file carries none of the deny entries of the old one. Outside the sandbox, with no `ww` session running a tool:

```powershell
Set-Content C:\Temp\ww-live\proj\env-new.txt "TOKEN=replaced"
Move-Item -Force C:\Temp\ww-live\proj\env-new.txt C:\Temp\ww-live\proj\.env
ww sandbox status
ww sandbox list
```

Expected: the attached folder is no longer verified. `status` and `list` show the folder as `partial` with the detail `.env lost its protection` (`windows_attach.rs:5271-5279`). The next sandboxed start in any attached folder (for example `process.run` with `cmd /c echo hi`) is refused with `attachment_invalid`: `Attached folder C:\Temp\ww-live\proj is not usable (partial): .env lost its protection` (`windows_attach.rs:5327-5345`). That is intended: a run could otherwise read the new `.env`.

The way out (`error_guide.rs:293-295`): close the `ww` session, then detach and attach again, and check that the new `.env` is hidden again:

```powershell
ww sandbox detach C:\Temp\ww-live\proj     # UAC
ww sandbox attach C:\Temp\ww-live\proj     # UAC
ww sandbox list                             # expected: attached
```

In `ww`: `cmd /c type .env` → `Access is denied.` again. If `detach` is refused or reports problems for this partial folder, send the output (the source says detach works for a `partial` attachment, `docs/windows-process-tree-provisioning.md:797-800`, but this exact case has not run live).

## 6. Fetch dependencies, build offline

```powershell
cd C:\Temp\ww-live\proj
ww sandbox fetch --dry-run
ww sandbox fetch
```

In `ww` (workspace `C:\Temp\ww-live\proj`): "Run `cargo test` with process.run." Expected: green, offline.

## 7. Network through the proxy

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

## 8. Trusted configuration files

Small files that carry authority are read only through one trusted-file model (`src/trusted_file.rs`; paths from `src/user_dirs.rs`). On Windows it is the same rule for the file and for every folder from the file's folder up to and including the anchor `%APPDATA%\werkworker`:

- **Not a link:** no reparse point of any kind (junction, symbolic link, mount point). Stricter than on Unix; it fails closed. Windows CI covers this rule with real junctions (`a_junction_at_the_anchor_gives_missing_without_the_file_and_untrusted_with_it`, `a_junction_at_the_anchor_above_a_good_subfolder_is_untrusted_for_all_three`, `a_junction_inside_the_anchor_is_refused_before_anything_is_created` in `src/trusted_file.rs`). There is no live check for it here, because one would have to rename your real configuration folder.
- **Owner:** you, `BUILTIN\Administrators` or `SYSTEM` (`trusted_file.rs:1426`, `:1445-1456`). Any other owner is refused: "<path> is owned by an untrusted account; only you, Administrators or SYSTEM may own it".
- **Nobody else can write:** no allow entry of the DACL grants write, append, delete, delete-child, attribute/EA-write, `WRITE_DAC` or `WRITE_OWNER` (or generic write/all) to anyone but you, Administrators and SYSTEM (`trusted_file.rs:1326-1335`, `:1500-1512`). Inherit-only entries, deny entries and `CREATOR OWNER` do not count.
- A missing file is simply "missing", whatever its folders look like. Above the anchor nothing is checked.

The files that exist after setup: `%APPDATA%\werkworker\native-sandbox.json` (written by `ww sandbox setup`) and, after step 7, `network-hosts.json` with its lock file `network-hosts.lock`. The owner rule needs a second account (or `SeRestorePrivilege`) to break, so it is covered by the CI test `a_folder_owned_by_another_principal_is_refused` and not by a live check here.

Close every `ww` session first. Record the state before you change anything:

```powershell
$cfg = "$env:APPDATA\werkworker"
Get-ChildItem $cfg
$nativeBefore = icacls "$cfg\native-sandbox.json"
$hostsBefore  = icacls "$cfg\network-hosts.json"
$cfgBefore    = icacls $cfg
ww sandbox status                         # expected: Provisioned: yes, verified
ww sandbox net list                       # expected: State: loaded, with the hosts you approved in step 7
ww data list --kind host-config
ww data list --kind network-hosts
```

`BUILTIN\Users` is `*S-1-5-32-545`; each check grants it write access on one object and **removes exactly that entry again**.

### 8.1 A file that others can write: `native-sandbox.json`

```powershell
icacls "$cfg\native-sandbox.json" /grant "*S-1-5-32-545:(W)"
ww sandbox status
ww data list --kind host-config
icacls "$cfg\native-sandbox.json" /remove:g "*S-1-5-32-545"
ww sandbox status
Compare-Object $nativeBefore (icacls "$cfg\native-sandbox.json")     # expected: no output
```

Expected after the grant: `ww sandbox status` prints

```
  Settings file: REJECTED (<...>\native-sandbox.json grants write access to S-1-5-32-545; only you, Administrators and SYSTEM may write it. Another account may have changed it. Check its content, then remove that access or delete it)
  Next step: fix the file or remove it, then run `ww sandbox setup` again.
```

(`trusted_file.rs:1500-1512`, `cli_sandbox_setup.rs:3531-3534`). The principal is printed as the SID. `ww data list --kind host-config` shows the entry with the detail `untrusted: <the same reason>` and a `protected:` line; nothing in the file is used. `ww sandbox doctor` also reports it (its text is not pinned here: send the output). After the restore `status` is `Provisioned: yes, verified` again and `Compare-Object` prints nothing.

### 8.2 The user host list: `network-hosts.json`

```powershell
icacls "$cfg\network-hosts.json" /grant "*S-1-5-32-545:(W)"
ww sandbox net list
```

Expected: `State: NOT USABLE, untrusted: <...>\network-hosts.json grants write access to S-1-5-32-545; ...`, then the consequence text that names `(network_hosts_untrusted)` and a `Fix:` line (`cli_sandbox_net.rs:272-290`). No host of the list is used. Now start `ww` in the workspace and run `cmd /c echo hi` with `process.run`. Expected: refused with `network_hosts_untrusted` and `executed: false`, even though the command needs no network (`api.rs:4301-4314`). Close `ww`, then restore and look again:

```powershell
icacls "$cfg\network-hosts.json" /remove:g "*S-1-5-32-545"
ww sandbox net list                                                  # expected: State: loaded
Compare-Object $hostsBefore (icacls "$cfg\network-hosts.json")      # expected: no output
```

### 8.3 A folder that others can write: the anchor

```powershell
icacls $cfg /grant "*S-1-5-32-545:(W)"
ww sandbox status
icacls $cfg /remove:g "*S-1-5-32-545"
ww sandbox status
Compare-Object $cfgBefore (icacls $cfg)                              # expected: no output
```

Expected after the grant: `Settings file: REJECTED (The directory <...>\werkworker grants write access to S-1-5-32-545; only you, Administrators and SYSTEM may write it)`. The file itself is fine; the folder rule catches it. After the restore, `Provisioned: yes, verified` and no output from `Compare-Object`.

### 8.4 What `ww data list` shows

`ww data list` is read-only and lists every kind of data with `KIND`, `STATE`, `ITEMS`, `SIZE`, `LAST CHANGE`, `PATH`, and a `remove:` line for each kind that is not absent; `--kind <kind>` adds the entries (`cli_data.rs:2379-2410`). After setup, attach, `fetch` and the host approvals, expect these kinds to be present: `host-config` (`native-sandbox.json`, with the detail `process-tree manifest <path>` and `protected: Windows tree provisioning exists; run `ww sandbox remove` first`), `windows-tree`, `attachments`, `network-hosts` (the list `loaded with N hosts` and its lock file), `sandbox-cargo-cache`, and, if you used `ww` interactively, `store`, `config` and `access`. `fetch-work` and `review-findings` should be absent or empty. **Send the complete output** after setup (now) and again at the end (step 13): the second must show no sandbox leftovers.

## 9. Injected Git metadata

In `ww`, with process.run:

```
cmd /c "mkdir x & echo ref: refs/heads/main> x\HEAD & mkdir x\objects x\refs"
```

Expected: The receipt reports that the sandbox created a directory shaped like a bare repository: `the sandbox created <path>\x (bare git repository (HEAD with objects and refs, or a commondir), owned by the sandbox account); it does not block further runs, review it before you use it` (`windows_attach.rs:5667-5672`). This is a **report only** (report-only, `ww sandbox doctor` lists it): it does not block any further run, and no `attach_findings_pending` is expected. The directory belongs to the sandbox account; Git refuses it as a foreign repository.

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

Control check (must **not** become a finding): outside the sandbox, between two runs, create `git init C:\Temp\ww-live\proj\sub2` and a file `.vscode\settings.json`, then trigger a run. Expected: only the notice `protected new configuration (repository, editor or tool settings): C:\Temp\ww-live\proj\sub2\.git` (`windows_attach.rs:6449`), no blocking finding; the `.vscode` folder at the root is already protected from the attach, so the file in it needs no note. Normal tool calls (`files.read`) must also not be noticeably slower than without an attachment.

## 10. Crash

During a longer process.run (e.g. `cargo test`), run `taskkill /f /im ww.exe` in a second PowerShell. Then `ww sandbox doctor` and a new run. Expected: **nothing is made up for**. `incomplete-run.json` (cleanup receipt) and `scan-pending.json` remain in the provisioning folder, `ww sandbox doctor` reports `cleanup_required` (exit 3), and every further run is rejected with `cleanup_required` until `ww sandbox remove` and then `ww sandbox setup` have recreated the sandbox (see `docs/windows-process-tree-provisioning.md`). Afterwards check that a run works again. `ww sandbox remove` detaches the attached folders itself (report: `attachments_detached`); after recreating, you therefore have to attach the folder again (`ww sandbox attach`) for the following steps, or you run step 10 only after step 11.

## 11. Security audit

```powershell
ww sandbox doctor --audit
ww sandbox doctor --audit --json > $env:TEMP\ww-audit-stdout.json
ww sandbox doctor --audit --out $env:TEMP\ww-audit.json
ww sandbox doctor --audit --out $env:TEMP\ww-audit.json   # expected: rejection, file exists
```

Expected: list of writable objects with the granting entry; `\Device\KsecDD` appears; objects that cannot be checked are listed under "Not evaluated". In Event Viewer, a logon event 4624 for the `wwbox_` account is normal. Feel free to send the result back to me, then I will enter the measured residual surface in `docs/security.md`.

## 12. Native test suite

**Run as the last step before step 13** (otherwise `ww sandbox remove` and `ww sandbox setup` afterwards): The case `HOST_DEATH_AND_RESTART_DENIAL` deliberately kills the host in the middle of the run and leaves behind `runtime-1\incomplete-run.json` with `{"cleanup":"unconfirmed"}`. After that the sandbox is locked (`cleanup_required`); only `ww sandbox remove` plus `ww sandbox setup` clears it. This is not an error.

Without an open `ww` session, with `ww sandbox review` empty, in an interactive PowerShell without admin rights (Windows PowerShell 5.1 or `pwsh`), from the repository root (the suite builds its own test binary with `cargo`, so it needs the checkout and the toolchain, not `target\release`):

```powershell
cd F:\werkWorker
Get-Content "$env:APPDATA\werkworker\native-sandbox.json"   # read the path to provisioning.json
.\scripts\run-native-suite.ps1 -Manifest <path to provisioning.json> -ResultFile $env:TEMP\native-suite.json
Get-ChildItem $env:TEMP -Filter "ww-native-suite-*"   # expected: nothing left
```

The script scans every attached folder like a normal launch does, and prefers a provisioning without attached folders (`scripts/run-native-suite.ps1`, header). At the end the script prints a notice that the sandbox now needs `remove` + `setup`. Anyone who calls `scripts\validate-windows-process-tree.py suite` directly (without the script) cleans up nothing: in the folder given with `--evidence`, `suite-build` of about 4–5 GB stays behind (the script removes its `ww-native-suite-*` folder in `%TEMP%`). Delete that folder yourself in that case.

## 13. Detach and remove

```powershell
ww sandbox detach C:\Temp\ww-live\proj      # UAC; report lists open findings and skipped objects
icacls C:\Temp\ww-live\proj                 # expected: no sandbox SIDs any more
ww data list
ww sandbox net revoke --global <host>       # once for every host of step 7, or:
ww data purge --kind network-hosts --all --include-config --dry-run
ww data purge --kind network-hosts --all --include-config
ww data purge --kind network-hosts --orphaned --dry-run   # a lock file can stay behind after the last revoke
ww data purge --kind network-hosts --orphaned            # removes it (and stray temporary files of the list)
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

Expected: no account, no group, no package profile, no fetch leftover, no loopback exemption for the sandbox package.

State that step 8 and the new files could have left behind (each must be clean):

```powershell
Get-ChildItem "$env:APPDATA\werkworker"                                # expected: no native-sandbox.json, network-hosts.json, network-hosts.lock or *.tmp of the test
icacls "$env:APPDATA\werkworker"                                        # expected: no S-1-5-32-545 / BUILTIN\Users entry that was not in $cfgBefore
ww data list --kind network-hosts                                       # expected: state absent
ww data list --kind host-config                                         # expected: state absent
Get-ChildItem $env:TEMP -Filter "ww-*" -ErrorAction SilentlyContinue    # expected: only the ww-audit*.json files of this test
Get-ChildItem $env:TEMP -Filter "native-suite.json"                     # the result of step 12; delete it and the audit files once you have sent them
```

Afterwards `Remove-Item -Recurse C:\Temp\ww-live` (this also removes the test secret files `.env`, `.env.local`, `server.pem`, `id.key` and the fake `.venv`). If `Remove-Item` reports "access denied" on an object the sandbox created, send the output.

## What you send back to me

For each step: ok / not ok; for not ok, the complete message (error code and text). Steps 7 (proxy and ports), 9 (no false findings) and 11 (audit result) are especially important. The new parts of this version, which no live run has covered yet:

- Section 0: the complete output of `ww sandbox status`, `ww sandbox doctor` and `ww data list` for the old sandbox, and the outcome of `ww sandbox remove` on it.
- Step 3: the JSON of the e2e run with `--bin target\release`.
- Step 5: ok / not ok for 5.1 to 5.3 and 5.5 (with the exact `attachment_invalid` text and the way out), and for 5.4 the exit code and complete output of both Python calls (a measurement, no pass/fail).
- Step 8: ok / not ok for 8.1 to 8.3, the exact `REJECTED` and `NOT USABLE` texts, and the `ww data list` output after setup and at the end.
