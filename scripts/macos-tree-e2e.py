#!/usr/bin/env python3
"""End-to-end check of the macOS process-tree profile through the real CLI.

Runs `cargo test [--offline]` via `process.run` in a temporary workspace with the opt-in
`seatbelt-tree` backend (Seatbelt profile, a per-job helper process, fingerprint-based
membership). The generated crate's tests prove a working process tree (cargo -> rustc/linker ->
test binary -> /bin/sh grandchild) and the sandbox boundary (no write outside the workspace, no
direct network). The receipt must name `seatbelt-tree`, count at least three processes and
confirm the cleanup.

The profile is configured with `ww sandbox setup --yes` in a private configuration folder
(XDG_CONFIG_HOME and HOME of the checked commands live in a scratch folder, never in your own
configuration). The developer directory is read with `xcode-select -p` (read-only). Everything
the check creates is removed afterwards unless --keep is given: the saved
profile is removed with `ww sandbox remove --yes`, the temporary folders go by literal path, and
the script proves that no process of the job, no `werk_tree` entry of its own and no listener of
this user's processes is left.

Nothing of the user's is touched: the probe files outside the workspace are only removed when
they did not exist before the run, and `ww sandbox remove --yes` (which also deletes every
orphaned process-tree job directory of the user) is only run when `ww sandbox status --json`
showed no orphan before the run. Otherwise the private configuration folder is deleted by its
literal path and the result says `remove step skipped: foreign orphans present`; that is
non-fatal locally and fatal only with REQUIRE_MACOS_TREE=1 (the CI runner has no foreign orphans).

With --network the crate also depends on one small registry crate (`itoa`, pinned) and Cargo
runs online through one route that is the same on every platform: the script approves the `rust`
hosts (`index.crates.io`, `static.crates.io`) in the user host list of its private configuration
folder (`ww sandbox net allow --global --preset rust --yes`), the run reads that list like any
`ww run` (the policy file holds no `net.proxy` grants), so the run reaches crates.io only through
the run's host proxy (needs internet access). At the end, also when the run or the approval
failed, the script withdraws the approval: `ww sandbox net revoke --global <host>` for each host,
then `ww data purge --kind network-hosts --orphaned` (the last revoke leaves the lock file), and
it proves on disk that `<config>/werkworker/` holds no `network-hosts.json`, no
`network-hosts.lock` and no `network-hosts.json.*.tmp` (`network_hosts_gone`). That proof runs
before `ww sandbox remove`.

Needs Xcode (or the command line tools) and a self-contained rustup toolchain. Build `ww` and the
helper first (cargo build --bins). An existing CARGO_TARGET_DIR is honoured when looking for them.

Usage:
    python3 -I scripts/macos-tree-e2e.py
    python3 -I scripts/macos-tree-e2e.py --network
    python3 -I scripts/macos-tree-e2e.py --toolchain ~/.rustup/toolchains/stable-aarch64-apple-darwin
"""
import argparse
import base64
import binascii
import contextlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

LIB_RS = r'''
#[test]
fn grandchild_process_runs() {
    use std::process::Command;
    // Two sleeping grandchildren keep the tree alive long enough for the 100 ms membership scans.
    let output = Command::new("/bin/sh")
        .args(["-c", "sh -c 'echo GRANDCHILD_OK; sleep 2' & sleep 2 & wait"])
        .output()
        .expect("spawn /bin/sh from the test binary");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success() && text.contains("GRANDCHILD_OK"), "{text}");
    println!("E2E_GRANDCHILD_OK");
}

#[test]
fn workspace_is_writable() {
    std::fs::write("e2e-inside.txt", b"inside").expect("write inside the workspace");
    std::fs::remove_file("e2e-inside.txt").unwrap();
    println!("E2E_WORKSPACE_WRITE_OK");
}

#[test]
fn host_paths_are_not_writable() {
    for path in [OUTSIDE_PATHS] {
        assert!(std::fs::write(path, b"escaped").is_err(), "wrote outside: {path}");
    }
    println!("E2E_OUTSIDE_WRITE_DENIED");
}

#[test]
fn network_is_denied() {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;
    for address in ["1.1.1.1:443", "[2606:4700:4700::1111]:443"] {
        let address: SocketAddr = address.parse().unwrap();
        assert!(
            TcpStream::connect_timeout(&address, Duration::from_secs(3)).is_err(),
            "connected to {address}"
        );
    }
    println!("E2E_NETWORK_DENIED");
}
'''

# Only with --network: a pinned registry crate that Cargo must download through the proxy.
NETWORK_LIB_RS = r'''
#[test]
fn downloaded_crate_works() {
    let mut buffer = itoa::Buffer::new();
    assert_eq!(buffer.format(1234u32), "1234");
    println!("E2E_CRATE_DOWNLOADED");
}
'''
CARGO_TOML = '[package]\nname = "ww_macos_tree_e2e"\nversion = "0.1.0"\nedition = "2021"\n'
NETWORK_DEPENDENCIES = '\n[dependencies]\nitoa = "=1.0.11"\n'

BACKEND = "seatbelt-tree"
HELPER = "ww-macos-tree-supervisor"
MARKERS = ["E2E_GRANDCHILD_OK", "E2E_WORKSPACE_WRITE_OK", "E2E_OUTSIDE_WRITE_DENIED",
           "E2E_NETWORK_DENIED", "test result: ok. 4 passed; 0 failed;"]
NETWORK_MARKERS = MARKERS[:-1] + ["E2E_CRATE_DOWNLOADED", "test result: ok. 5 passed; 0 failed;"]
# The hosts of the `rust` preset (port 443): the two download hosts cargo needs. `crates.io`
# itself (the API host of `cargo publish`) is not part of it.
NETWORK_HOSTS = ["index.crates.io", "static.crates.io"]
# The files of the user host list in `<config>/werkworker/` (design 3.7): the list, its lock and
# the temporary files of its writes, `network-hosts.json.<id>.tmp`.
LIST_NAME = "network-hosts.json"
LOCK_NAME = "network-hosts.lock"
TOKEN_RE = re.compile(r"run:[0-9a-f]{64}")
BASE64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def default_toolchain(rustup_home=None, home=None):
    """The rustup default toolchain directory, read from rustup's files (rustup is not run)."""
    root = Path(rustup_home) if rustup_home else Path(home or Path.home()) / ".rustup"
    toolchains = root / "toolchains"
    if not toolchains.is_dir():
        return None
    found = sorted(path for path in toolchains.iterdir() if path.is_dir())
    name = None
    settings = root / "settings.toml"
    if settings.is_file():
        for line in settings.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == "default_toolchain":
                name = value.strip().strip('"')
    if name:
        exact = toolchains / name
        if exact.is_dir():
            return exact
        return next((path for path in found if path.name.startswith(name + "-")), None)
    return found[0] if len(found) == 1 else None


def developer_dir(run=subprocess.run):
    """The active developer directory, as `xcode-select -p` prints it (read-only; never `-s`).

    The hosted CI runner uses /Applications/Xcode_<version>.app/Contents/Developer.
    """
    try:
        completed = run(["/usr/bin/xcode-select", "-p"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    text = (completed.stdout or "").strip()
    if completed.returncode != 0 or not text.startswith("/"):
        return None
    return Path(text)


def render_lib_rs(outside, network=False):
    source = LIB_RS.replace("OUTSIDE_PATHS", ", ".join(json.dumps(p, ensure_ascii=False) for p in outside))
    return source + NETWORK_LIB_RS if network else source


def render_cargo_toml(network=False):
    return CARGO_TOML + NETWORK_DEPENDENCIES if network else CARGO_TOML


def markers(network=False):
    return NETWORK_MARKERS if network else MARKERS


def cargo_argv(toolchain, network=False):
    """The payload command: offline by default, online (through the run's proxy) with --network."""
    return ([str(Path(toolchain) / "bin/cargo"), "test"] + ([] if network else ["--offline"])
            + ["--", "--nocapture", "--test-threads=1"])


def default_bin_dir(environ=None, root=None):
    """Where `ww` and the helper were built: $CARGO_TARGET_DIR/debug when set, else ./target/debug."""
    environ = os.environ if environ is None else environ
    target = environ.get("CARGO_TARGET_DIR")
    base = Path(target) if target else Path(root or Path(__file__).resolve().parents[1]) / "target"
    return base / "debug"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--toolchain", type=Path,
                        help="Rust toolchain directory; default: the rustup default toolchain")
    parser.add_argument("--bin", type=Path, default=default_bin_dir(),
                        help="directory with ww and the helper (default: $CARGO_TARGET_DIR/debug)")
    parser.add_argument("--keep", action="store_true", help="Keep the generated crate and run files")
    parser.add_argument("--network", action="store_true",
                        help="Approve the rust hosts in the private user host list and let Cargo "
                             "download a pinned crate through the run's proxy (needs internet access)")
    return parser.parse_args(argv)


def config_env(config_home, home=None, environ=None):
    """Environment of the checked `ww` commands: private configuration folder, private HOME."""
    env = dict(os.environ if environ is None else environ)
    env["XDG_CONFIG_HOME"] = str(config_home)
    if home is not None:
        env["HOME"] = str(home)
        # Hermetic: the caller's own XDG folders must never receive a review store or any other
        # state of the checked commands. They live inside the private HOME.
        home_path = Path(home)
        env["XDG_STATE_HOME"] = str(home_path / ".local" / "state")
        env["XDG_DATA_HOME"] = str(home_path / ".local" / "share")
        env["XDG_CACHE_HOME"] = str(home_path / ".cache")
    return env


def is_network_hosts_file(name):
    """Whether a file name in `<config>/werkworker/` belongs to the user host list."""
    return name in (LIST_NAME, LOCK_NAME) or (
        name.startswith(LIST_NAME + ".") and name.endswith(".tmp") and len(name) > len(LIST_NAME) + 5)


def network_list_file(config_home):
    return Path(config_home) / "werkworker" / LIST_NAME


def network_hosts_files(config_home):
    """The files of the user host list below a private configuration folder (empty when none).

    Only the list, its lock and the temporary files of its writes count; anything else in the
    folder (for example `native-sandbox.json`) does not. A folder that cannot be read is
    reported as one entry, so that the proof fails instead of passing.
    """
    folder = Path(config_home) / "werkworker"
    try:
        names = [path.name for path in folder.iterdir()]
    except FileNotFoundError:
        return []
    except OSError as error:
        return [f"{folder}: cannot be read ({error})"]
    return sorted(str(folder / name) for name in names if is_network_hosts_file(name))


def host_config_file(config_home):
    return Path(config_home) / "werkworker" / "native-sandbox.json"


def grants_policy():
    """The session policy written as `grants.json`. It never carries `net.proxy` grants: the
    hosts of a networked run come from the user host list, which `ww run` reads by default."""
    return {"mode": "full_access", "workspace_writable": True, "tool_permissions": {
        "task.plan": "allow", "files.read": "allow", "process.run": "allow"}}


def net_command(ww, *action):
    return [str(ww), "sandbox", "net", *action]


def approve_command(ww):
    return net_command(ww, "allow", "--global", "--preset", "rust", "--yes")


def revoke_command(ww, host):
    return net_command(ww, "revoke", "--global", host)


def purge_command(ww):
    """The last revoke deletes the list and leaves its lock file; this removes it."""
    return [str(ww), "data", "purge", "--kind", "network-hosts", "--orphaned"]


def setup_command(ww, toolchain, developer):
    return [str(ww), "sandbox", "setup", "--yes", "--toolchain", str(toolchain),
            "--developer-dir", str(developer)]


def remove_command(ww):
    return [str(ww), "sandbox", "remove", "--yes"]


def status_command(ww):
    return [str(ww), "sandbox", "status", "--json"]


def orphan_paths(status_text):
    """The orphan job directories in `ww sandbox status --json` output; `None` when unknown.

    Unknown (the command failed or printed something else) counts as "foreign orphans may be
    present": the destructive removal is then skipped.
    """
    try:
        status = json.loads(status_text)
    except (TypeError, ValueError):
        return None
    if not isinstance(status, dict) or not isinstance(status.get("orphans"), list) \
            or status.get("orphans_error"):
        return None
    return [str(item.get("path") if isinstance(item, dict) else item) for item in status["orphans"]]


def status_orphans(ww, env, cwd):
    """Orphan job directories that exist before the run (`None` when they cannot be told)."""
    try:
        done = subprocess.run(status_command(ww), capture_output=True, text=True, timeout=120, env=env,
                              cwd=cwd)
    except (OSError, subprocess.SubprocessError):
        return None
    return orphan_paths(done.stdout) if done.returncode == 0 else None


def files_to_remove(paths, existed_before):
    """Probe files that this run may unlink: only those that did not exist before it."""
    return [p for p in paths if p not in existed_before]


def remove_skipped_fatal(result, environ=None):
    """A skipped `ww sandbox remove` fails the run only under REQUIRE_MACOS_TREE=1 (CI)."""
    environ = os.environ if environ is None else environ
    return bool(result.get("remove_skipped")) and environ.get("REQUIRE_MACOS_TREE") == "1"


def tool_turn(tool, arguments):
    return {"deltas": [{"type": "tool", "index": 0, "id": "e2e-" + secrets.token_hex(8),
                        "name": tool, "arguments": json.dumps(arguments)},
                       {"type": "finish", "reason": "tool_calls"}, {"type": "done"}],
            "error": None}


def objects(value):
    if isinstance(value, dict):
        yield value
        for part in value.values():
            yield from objects(part)
    elif isinstance(value, list):
        for part in value:
            yield from objects(part)


def receipt_ok(receipt, network=False):
    good = (receipt.get("backend") == BACKEND
            and receipt.get("exit_class") == "zero"
            and (receipt.get("total_processes") or 0) >= 3
            and receipt.get("cleanup_confirmed") is True)
    if network:
        # The proxy counted at least one tunnel (index and download are two or more).
        observed = receipt.get("network") or {}
        allowed = observed.get("allowed_connections")
        good = good and isinstance(allowed, int) and allowed >= 1
        # The run started with exactly the two hosts of the list, when the receipt says.
        if "hosts_approved" in observed:
            good = good and observed["hosts_approved"] == len(NETWORK_HOSTS)
    return good


def find_token_leaks(text):
    """Forms in which the run's proxy token could appear: `run:<64 hex>` and its Basic base64.

    The token itself is random per run and unknown here, so the forms are searched structurally:
    the credential string `run:<token>` (also as a URL userinfo) and any base64 text that decodes
    to it (the Proxy-Authorization value).
    """
    leaks = [match.group(0)[:8] + "..." for match in TOKEN_RE.finditer(text)]
    for match in BASE64_RE.finditer(text):
        blob = match.group(0)
        # The encoded form may sit shifted by up to three characters inside a longer word.
        for start in range(min(4, len(blob))):
            piece = blob[start:]
            piece = piece[:len(piece) - len(piece) % 4]
            try:
                decoded = base64.b64decode(piece, validate=True).decode("latin-1")
            except (binascii.Error, ValueError):
                continue
            if TOKEN_RE.search(decoded):
                leaks.append("base64:" + blob[:8] + "...")
                break
    return leaks


def listeners_from_lsof(returncode, stdout, stderr):
    """Local addresses from `lsof -F n` output, or None when the result cannot be trusted.

    Each `n` line is a local address (`n127.0.0.1:5000`, `n[::1]:5001`, `n*:7000`); `p` and `f`
    lines are ignored. lsof exits 1 when nothing matches: code 1 with no output at all is an empty
    set. Any other code, or code 1 with error text, is None (fail closed).
    """
    if returncode == 0:
        return {line[1:] for line in stdout.splitlines() if line.startswith("n") and len(line) > 1}
    if returncode == 1 and not stdout.strip() and not stderr.strip():
        return set()
    return None


def own_processes(ps_text, needles, own_pid):
    """Lines of `ps -axo pid=,command=` that mention one of our literal paths (not this script)."""
    found = []
    for line in ps_text.splitlines():
        fields = line.split(None, 1)
        if len(fields) != 2 or not fields[0].isdigit() or int(fields[0]) == own_pid:
            continue
        if any(needle and needle in fields[1] for needle in needles):
            found.append(line.strip()[:300])
    return found


def user_temp_dir():
    try:
        out = subprocess.run(["/usr/bin/getconf", "DARWIN_USER_TEMP_DIR"], capture_output=True,
                             text=True, timeout=30).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    return Path(out).resolve() if out else None


def job_entries(temp=None):
    """Names below <user temp dir>/werk_tree (job and private directories of any run)."""
    if temp is None:
        return set()
    try:
        return {path.name for path in (Path(temp) / "werk_tree").iterdir()}
    except OSError:
        return set()


def tcp_listeners():
    # Only this user's listeners count: a system service of another account (CUPS on port 631 on
    # the CI runner) can start listening during a run, and `netstat` cannot tell owners.
    try:
        done = subprocess.run(["/usr/sbin/lsof", "-nP", "-w", "-a", "-u", str(os.getuid()), "-iTCP",
                               "-sTCP:LISTEN", "-F", "n"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return listeners_from_lsof(done.returncode, done.stdout, done.stderr)


def process_table():
    try:
        return subprocess.run(["/bin/ps", "-axo", "pid=,command="], capture_output=True, text=True,
                              timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return None


def run_quiet(command, env, cwd=None, timeout=120):
    try:
        done = subprocess.run(command, capture_output=True, text=True, timeout=timeout, env=env, cwd=cwd)
        return {"exit": done.returncode, "stdout_tail": done.stdout[-500:], "stderr_tail": done.stderr[-1000:]}
    except (OSError, subprocess.SubprocessError) as error:
        return {"exit": None, "error": str(error), "stderr_tail": ""}


def withdraw_network_hosts(ww, env, config_home, cwd=None, run=run_quiet):
    """Withdraws the approval and proves it on disk, in this order: revoke each host, purge the
    lock file that the last revoke leaves, then look at the folder. Every step is recorded (exit
    code, stderr tail) and none is assumed from another."""
    steps = {"revokes": {}}
    for host in NETWORK_HOSTS:
        steps["revokes"][host] = run(revoke_command(ww, host), env, cwd=cwd, timeout=60)
    steps["purge"] = run(purge_command(ww), env, cwd=cwd, timeout=60)
    steps["files_left"] = network_hosts_files(config_home)
    steps["network_hosts_gone"] = not steps["files_left"]
    return steps


def main():
    args = parse_args()
    network = args.network
    toolchain = args.toolchain or default_toolchain(os.environ.get("RUSTUP_HOME"))
    if toolchain is None or not (toolchain / "bin/cargo").is_file():
        sys.exit("No Rust toolchain found; pass --toolchain <dir> (a directory with bin/cargo and bin/rustc)")
    toolchain = toolchain.resolve()
    developer = developer_dir()
    if developer is None:
        sys.exit("`xcode-select -p` names no developer directory; install Xcode or the command line tools")
    ww = args.bin / "ww"
    if not ww.is_file() or not (args.bin / HELPER).is_file():
        sys.exit(f"Missing {ww} or {args.bin / HELPER}; run `cargo build --bins` first")
    real_home = Path.home()
    workspace = scratch = None
    try:
        workspace = Path(tempfile.mkdtemp(prefix="ww-mtree-e2e-ws-")).resolve()
        scratch = Path(tempfile.mkdtemp(prefix="ww-mtree-e2e-")).resolve()
        crate = workspace / ("e2e-" + secrets.token_hex(6))
        temp_dir = user_temp_dir()
        outside = [str(scratch / "e2e-outside-probe.txt"),
                   str(real_home / "e2e-outside-probe.txt"),
                   "/usr/e2e-outside-probe.txt",
                   "/private/var/tmp/e2e-outside-probe.txt"]
        if temp_dir is not None:
            outside.append(str(temp_dir / "e2e-outside-probe.txt"))
        config_home = scratch / "config"
        private_home = scratch / "home"
        config_home.mkdir(mode=0o700)
        private_home.mkdir(mode=0o700)
        env = config_env(config_home, private_home)
        probes_before = {p for p in outside if os.path.lexists(p)}
        jobs_before = job_entries(temp_dir)
        orphans_before = status_orphans(ww, env, workspace)
        listeners_before = tcp_listeners()
    except BaseException:
        # Nothing below has run yet, so the main cleanup does not apply: remove what exists.
        for made in (workspace, scratch):
            if made is not None:
                shutil.rmtree(made, ignore_errors=True)
        raise
    result = {"passed": False, "crate": str(crate), "toolchain": str(toolchain),
              "developer_dir": str(developer), "network": network}
    try:
        configured = run_quiet(setup_command(ww, toolchain, developer), env, cwd=workspace, timeout=300)
        result["setup"] = configured
        if configured["exit"] != 0 or not host_config_file(config_home).is_file():
            result["error"] = "ww sandbox setup --yes failed: " + configured.get("stderr_tail", "")
            return result
        if network:
            # The one route of every platform: the hosts go into the user host list of the
            # private configuration, and the run reads it like any `ww run`.
            approved = run_quiet(approve_command(ww), env, cwd=workspace, timeout=60)
            result["net_allow"] = approved
            if approved["exit"] != 0 or not network_list_file(config_home).is_file():
                result["error"] = "could not approve the rust hosts: " + approved.get("stderr_tail", "")
                return result
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text(render_cargo_toml(network), encoding="utf-8")
        (crate / "src/lib.rs").write_text(render_lib_rs(outside, network), encoding="utf-8")
        criteria = ["The " + ("online" if network else "offline")
                    + " Cargo test of the generated crate exits zero"]
        plan = lambda status: tool_turn("task.plan", {"steps": [{
            "id": "e2e", "description": "Run the process-tree end-to-end crate", "status": status,
            "acceptance_criteria": criteria, "verification_method": "process.run cargo test"}]})
        cargo = tool_turn("process.run", {
            "argv": cargo_argv(toolchain, network),
            "cwd": crate.name,
            "verification": {"kind": "behavior", "criteria": criteria,
                             "paths": [crate.name + "/Cargo.toml", crate.name + "/src/lib.rs"]}})
        script = [plan("in_progress"),
                  tool_turn("files.read", {"path": crate.name + "/Cargo.toml"}),
                  tool_turn("files.read", {"path": crate.name + "/src/lib.rs"}),
                  cargo, plan("completed"),
                  {"deltas": [{"type": "text", "text": "E2E finished."},
                              {"type": "finish", "reason": "stop"}, {"type": "done"}], "error": None}]
        files = {
            "script.json": script,
            "grants.json": grants_policy(),
            "limits.json": {"timeout_ms": 300000, "output_bytes": 1048576, "memory_bytes": 8589934592,
                            "cpu_seconds": 600, "processes": 256, "browser_processes": 512},
        }
        for name, value in files.items():
            (scratch / name).write_text(json.dumps(value), encoding="utf-8")
        store = scratch / "store.sqlite"
        command = [str(ww),
                   "--process-limits", str(scratch / "limits.json"),
                   "--workspace", str(workspace), "--grants", str(scratch / "grants.json"),
                   "--script", str(scratch / "script.json"),
                   "--store", str(store), "run", "Run the process-tree end-to-end crate.",
                   "--profile", "coding-basic"]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=900, env=env)
        result["cli_exit"] = completed.returncode
        result["cli_stderr"] = completed.stderr[-4000:]
        with contextlib.closing(sqlite3.connect(store.resolve().as_uri() + "?mode=ro", uri=True)) as database:
            sessions = [json.loads(row[0]) for row in database.execute("SELECT data FROM sessions")]
        calls = [item for item in objects(sessions) if isinstance(item.get("call"), dict)
                 and item["call"].get("name") == "process.run" and "result" in item]
        if len(calls) != 1:
            result["error"] = f"expected one process.run result, found {len(calls)}"
            return result
        tool_result = calls[0]["result"]
        data = tool_result.get("data") or {}
        stdout = data.get("stdout") or ""
        receipt = data.get("sandbox_receipt") or {}
        # The proxy token must appear nowhere: output, receipt, the stored session, the CLI streams.
        haystacks = {"stdout": stdout, "stderr": data.get("stderr") or "",
                     "receipt": json.dumps(receipt), "session_store": json.dumps(sessions),
                     "cli_stdout": completed.stdout, "cli_stderr": completed.stderr}
        with contextlib.suppress(OSError):
            haystacks["store_file"] = store.read_bytes().decode("latin-1")
        token_leaks = {name: found for name, text in haystacks.items() if (found := find_token_leaks(text))}
        result.update({
            "status": tool_result.get("status"), "error_code": tool_result.get("error_code"),
            "message": tool_result.get("message"), "executed": data.get("executed"),
            "exit_code": data.get("exit_code"),
            "backend": (calls[0].get("prepared") or {}).get("sandbox", {}).get("backend"),
            "missing_markers": [m for m in markers(network) if m not in stdout],
            "stdout_tail": stdout[-3000:], "stderr_tail": (data.get("stderr") or "")[-3000:],
            "outside_files_present": [p for p in outside
                                      if p not in probes_before and Path(p).exists()],
            "sandbox_receipt": receipt, "receipt_ok": receipt_ok(receipt, network),
            "token_leaks": token_leaks,
        })
        result["passed"] = (data.get("executed") is True and data.get("exit_code") == 0
                            and result["backend"] == BACKEND
                            and not result["missing_markers"] and not result["outside_files_present"]
                            and result["receipt_ok"] and not token_leaks)
        return result
    finally:
        for path in files_to_remove(outside, probes_before):
            Path(path).unlink(missing_ok=True)
        result["probe_files_kept"] = sorted(probes_before)
        if network:
            # Also after a failed run or a failed approval: revoke each host, purge the lock
            # file, then prove on disk that the list, its lock and its temporary files are gone.
            # Before `ww sandbox remove`, which takes the private configuration with it.
            result["net_withdraw"] = withdraw_network_hosts(ww, env, config_home, cwd=workspace)
            result["network_hosts_gone"] = result["net_withdraw"]["network_hosts_gone"]
        # Remove the saved profile from the private configuration, then prove it is gone.
        # Re-queried right before the destructive step: orphans that appeared since the start
        # are not ours either.
        if orphans_before == [] and status_orphans(ww, env, workspace) == []:
            removed = run_quiet(remove_command(ww), env, cwd=workspace, timeout=300)
            result["sandbox_remove"] = removed
            result["profile_removed"] = removed["exit"] == 0 and not host_config_file(config_home).exists()
        else:
            # Other orphans of the user would be deleted by `ww sandbox remove --yes`: not ours to
            # remove. Only our own private configuration folder goes, by literal path.
            result["remove_skipped"] = True
            result["sandbox_remove"] = "remove step skipped: foreign orphans present"
            shutil.rmtree(config_home, ignore_errors=True)
            result["profile_removed"] = not host_config_file(config_home).exists()
        if not args.keep:
            for _ in range(5):
                shutil.rmtree(workspace, ignore_errors=True)
                shutil.rmtree(scratch, ignore_errors=True)
                if not workspace.exists() and not scratch.exists():
                    break
                time.sleep(1)
        else:
            result["kept"] = [str(workspace), str(scratch)]
        # Nothing of the job may outlive it. Re-checked after a grace period, not assumed. Only
        # entries that appeared since the start count, so other jobs of the user stay out of it.
        needles = [str(workspace), str(scratch)]
        for _ in range(20):
            table = process_table()
            leftover_processes = None if table is None else own_processes(table, needles, os.getpid())
            leftover_jobs = sorted(job_entries(temp_dir) - jobs_before)
            after = tcp_listeners()
            leftover_listeners = (None if after is None or listeners_before is None
                                  else sorted(after - listeners_before))
            if not leftover_processes and not leftover_jobs and not leftover_listeners:
                break
            time.sleep(0.5)
        result["leftover_processes"] = leftover_processes
        result["leftover_job_entries"] = leftover_jobs
        result["leftover_listeners"] = leftover_listeners
        result["remove_skipped_fatal"] = remove_skipped_fatal(result)
        result["cleaned_up"] = (
            (args.keep or (not workspace.exists() and not scratch.exists()))
            and leftover_processes == [] and leftover_jobs == [] and leftover_listeners == []
            and result["profile_removed"] and not result["remove_skipped_fatal"])


if __name__ == "__main__":
    outcome = main()
    print(json.dumps(outcome, indent=2))
    sys.exit(0 if (outcome.get("passed") and outcome.get("cleaned_up", True)
                   and outcome.get("network_hosts_gone", True)) else 1)
