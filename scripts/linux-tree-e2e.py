#!/usr/bin/env python3
"""End-to-end check of the Linux process-tree profile through the real CLI.

Runs `cargo test --offline` via `process.run` in a temporary workspace with the opt-in
`bubblewrap-tree` backend (a per-job systemd user scope with cgroup v2 limits and a read-only
toolchain at /opt/toolchain). The generated crate's tests prove a working process tree
(cargo -> rustc/linker -> test binary -> /bin/sh grandchild) and the sandbox boundary (no write
outside the workspace, no direct network). The receipt must name `bubblewrap-tree`, count at
least three tasks and confirm the cleanup. Everything the check creates is removed afterwards
unless --keep is given; the host configuration of the user is never touched, because the
sandbox is selected with --native-sandbox-config.

With --network the crate also depends on one small registry crate (`itoa`, pinned) and Cargo
runs online: the script approves the `rust` host group for its own temporary workspace
(`ww sandbox net allow --preset rust --project --yes`), so the run reaches crates.io only
through the run's host proxy (needs internet access). The approval is saved in a private
configuration folder (XDG_CONFIG_HOME of the checked commands lives in the scratch folder, never
in your own configuration), is revoked host by host at the end, also when the run fails, and the
script proves that the grants file is gone.

Needs bubblewrap, a systemd user session with delegated pids and memory controllers and a
Rust toolchain (see docs/linux-process-tree.md). Build `ww` first (cargo build --bin ww).

Usage:
    python3 scripts/linux-tree-e2e.py
    python3 scripts/linux-tree-e2e.py --network
    python3 scripts/linux-tree-e2e.py --toolchain ~/.rustup/toolchains/stable-x86_64-unknown-linux-gnu
"""
import argparse
import contextlib
import json
import os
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
    let output = Command::new("/bin/sh")
        .args(["-c", "sh -c 'echo GRANDCHILD_OK'"])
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
CARGO_TOML = '[package]\nname = "ww_tree_e2e"\nversion = "0.1.0"\nedition = "2021"\n'
NETWORK_DEPENDENCIES = '\n[dependencies]\nitoa = "=1.0.11"\n'

BACKEND = "bubblewrap-tree"
MARKERS = ["E2E_GRANDCHILD_OK", "E2E_WORKSPACE_WRITE_OK", "E2E_OUTSIDE_WRITE_DENIED",
           "E2E_NETWORK_DENIED", "test result: ok. 4 passed; 0 failed;"]
NETWORK_MARKERS = MARKERS[:-1] + ["E2E_CRATE_DOWNLOADED", "test result: ok. 5 passed; 0 failed;"]
# `ww sandbox net allow --preset rust`: the hosts of the preset, revoked one by one at the end.
NETWORK_HOSTS = ["index.crates.io", "static.crates.io", "crates.io"]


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


def render_lib_rs(outside, network=False):
    source = LIB_RS.replace("OUTSIDE_PATHS", ", ".join(json.dumps(p, ensure_ascii=False) for p in outside))
    return source + NETWORK_LIB_RS if network else source


def render_cargo_toml(network=False):
    return CARGO_TOML + NETWORK_DEPENDENCIES if network else CARGO_TOML


def markers(network=False):
    return NETWORK_MARKERS if network else MARKERS


def cargo_argv(network=False):
    """The payload command: offline by default, online (through the run's proxy) with --network."""
    return (["/opt/toolchain/bin/cargo", "test"] + ([] if network else ["--offline"])
            + ["--", "--nocapture", "--test-threads=1"])


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--toolchain", type=Path,
                        help="Rust toolchain directory; default: the rustup default toolchain")
    parser.add_argument("--bin", type=Path, default=Path(__file__).resolve().parents[1] / "target/debug")
    parser.add_argument("--keep", action="store_true", help="Keep the generated crate and run files")
    parser.add_argument("--network", action="store_true",
                        help="Approve the rust hosts for the test workspace and let Cargo download "
                             "a pinned crate through the run's proxy (needs internet access)")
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


def grants_files(config_home):
    """The saved network approvals below a private configuration folder (empty when none)."""
    folder = Path(config_home) / "werkworker" / "workspace-access"
    try:
        return sorted(str(path) for path in folder.glob("net-v2-*.json"))
    except OSError:
        return []


def net_command(ww, workspace, *action):
    return [str(ww), "--workspace", str(workspace), "sandbox", "net", *action]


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
        allowed = (receipt.get("network") or {}).get("allowed_connections")
        good = good and isinstance(allowed, int) and allowed >= 1
    return good


def job_scopes():
    uid = os.geteuid()
    app = Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice")
    try:
        return sorted(p.name for p in app.iterdir() if p.name.startswith("ww-job-"))
    except OSError:
        return []


def main():
    args = parse_args()
    network = args.network
    toolchain = args.toolchain or default_toolchain(os.environ.get("RUSTUP_HOME"))
    if toolchain is None or not (toolchain / "bin/cargo").is_file():
        sys.exit("No Rust toolchain found; pass --toolchain <dir> (a directory with bin/cargo and bin/rustc)")
    toolchain = toolchain.resolve()
    workspace = Path(tempfile.mkdtemp(prefix="ww-tree-e2e-ws-")).resolve()
    scratch = Path(tempfile.mkdtemp(prefix="ww-tree-e2e-")).resolve()
    crate = workspace / ("e2e-" + secrets.token_hex(6))
    outside = [str(scratch / "e2e-outside-probe.txt"),
               "/usr/e2e-outside-probe.txt",
               "/opt/toolchain/e2e-outside-probe.txt"]
    ww = args.bin / "ww"
    # Hermetic in both modes (design 15.5 M-6): the configuration (with --network it holds the
    # approval), HOME, the state home (the review store of the guarded launch), the data and
    # the cache folders all live inside the scratch folder; nothing of it can reach the user's
    # own folders. Every checked command runs with this environment.
    config_home = scratch / "config"
    private_home = scratch / "home"
    config_home.mkdir(mode=0o700)
    private_home.mkdir(mode=0o700)
    env = config_env(config_home, private_home)
    result = {"passed": False, "crate": str(crate), "toolchain": str(toolchain), "network": network}
    try:
        if network:
            allowed = subprocess.run(
                net_command(ww, workspace, "allow", "--preset", "rust", "--project", "--yes"),
                capture_output=True, text=True, timeout=60, env=env)
            result["net_allow_exit"] = allowed.returncode
            if allowed.returncode != 0 or len(grants_files(config_home)) != 1:
                result["error"] = "could not approve the rust hosts: " + allowed.stderr[-1000:]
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
            "argv": cargo_argv(network),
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
            "native.json": {"linux_process_tree": {"toolchain": str(toolchain)}},
            "grants.json": {"mode": "full_access", "workspace_writable": True, "tool_permissions": {
                "task.plan": "allow", "files.read": "allow", "process.run": "allow"}},
            "limits.json": {"timeout_ms": 300000, "output_bytes": 1048576, "memory_bytes": 4294967296,
                            "cpu_seconds": 600, "processes": 256, "browser_processes": 512},
        }
        for name, value in files.items():
            (scratch / name).write_text(json.dumps(value), encoding="utf-8")
        store = scratch / "store.sqlite"
        command = [str(ww),
                   "--native-sandbox-config", str(scratch / "native.json"),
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
        result.update({
            "status": tool_result.get("status"), "error_code": tool_result.get("error_code"),
            "message": tool_result.get("message"), "executed": data.get("executed"),
            "exit_code": data.get("exit_code"),
            "backend": (calls[0].get("prepared") or {}).get("sandbox", {}).get("backend"),
            "missing_markers": [m for m in markers(network) if m not in stdout],
            "stdout_tail": stdout[-3000:], "stderr_tail": (data.get("stderr") or "")[-3000:],
            "outside_files_present": [p for p in outside if Path(p).exists()],
            "sandbox_receipt": receipt, "receipt_ok": receipt_ok(receipt, network),
        })
        result["passed"] = (data.get("executed") is True and data.get("exit_code") == 0
                            and result["backend"] == BACKEND
                            and not result["missing_markers"] and not result["outside_files_present"]
                            and result["receipt_ok"])
        return result
    finally:
        for path in outside:
            Path(path).unlink(missing_ok=True)
        if network:
            # Revoke host by host (also after a failed run or a failed approval), then prove on
            # disk that no grants file is left. Never assumed from the exit codes.
            for host in NETWORK_HOSTS:
                try:
                    revoked = subprocess.run(net_command(ww, workspace, "revoke", host),
                                             capture_output=True, text=True, timeout=60, env=env)
                    result.setdefault("revokes", {})[host] = {
                        "exit": revoked.returncode, "stderr_tail": revoked.stderr[-500:]}
                except (OSError, subprocess.SubprocessError) as error:
                    result.setdefault("revoke_errors", []).append(f"{host}: {error}")
            result["grants_left"] = grants_files(config_home)
            result["grants_revoked"] = not result["grants_left"]
        if not args.keep:
            for _ in range(5):
                shutil.rmtree(workspace, ignore_errors=True)
                shutil.rmtree(scratch, ignore_errors=True)
                if not workspace.exists() and not scratch.exists():
                    break
                time.sleep(1)
            # The job scope ends with the job; a leftover would be a cleanup failure.
            for _ in range(20):
                if not job_scopes():
                    break
                time.sleep(0.5)
            # Re-checked on disk after the last attempt, not assumed.
            result["cleaned_up"] = (not workspace.exists() and not scratch.exists()
                                    and not job_scopes())
        else:
            result["kept"] = [str(workspace), str(scratch)]


if __name__ == "__main__":
    outcome = main()
    print(json.dumps(outcome, indent=2))
    sys.exit(0 if (outcome.get("passed") and outcome.get("cleaned_up", True)
                   and outcome.get("grants_revoked", True)) else 1)
