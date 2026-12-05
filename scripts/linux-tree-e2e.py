#!/usr/bin/env python3
"""End-to-end check of the Linux process-tree profile through the real CLI.

Runs `cargo test --offline` via `process.run` in a temporary workspace with the opt-in
`bubblewrap-tree` backend (a per-job systemd user scope with cgroup v2 limits and a read-only
toolchain at /opt/toolchain). The generated crate's tests prove a working process tree
(cargo -> rustc/linker -> test binary -> /bin/sh grandchild) and the sandbox boundary (no write
outside the workspace, no network). The receipt must name `bubblewrap-tree`, count at least
three tasks and confirm the cleanup. Everything the check creates is removed afterwards unless
--keep is given; the host configuration of the user is never touched, because the sandbox is
selected with --native-sandbox-config.

Needs bubblewrap, a systemd user session with delegated pids and memory controllers and a
Rust toolchain (see docs/linux-process-tree.md). Build `ww` first (cargo build --bin ww).

Usage:
    python3 scripts/linux-tree-e2e.py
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

BACKEND = "bubblewrap-tree"
MARKERS = ["E2E_GRANDCHILD_OK", "E2E_WORKSPACE_WRITE_OK", "E2E_OUTSIDE_WRITE_DENIED",
           "E2E_NETWORK_DENIED", "test result: ok. 4 passed; 0 failed;"]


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


def render_lib_rs(outside):
    return LIB_RS.replace("OUTSIDE_PATHS", ", ".join(json.dumps(p, ensure_ascii=False) for p in outside))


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


def receipt_ok(receipt):
    return (receipt.get("backend") == BACKEND
            and receipt.get("exit_class") == "zero"
            and (receipt.get("total_processes") or 0) >= 3
            and receipt.get("cleanup_confirmed") is True)


def job_scopes():
    uid = os.geteuid()
    app = Path(f"/sys/fs/cgroup/user.slice/user-{uid}.slice/user@{uid}.service/app.slice")
    try:
        return sorted(p.name for p in app.iterdir() if p.name.startswith("ww-job-"))
    except OSError:
        return []


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--toolchain", type=Path,
                        help="Rust toolchain directory; default: the rustup default toolchain")
    parser.add_argument("--bin", type=Path, default=Path(__file__).resolve().parents[1] / "target/debug")
    parser.add_argument("--keep", action="store_true", help="Keep the generated crate and run files")
    args = parser.parse_args()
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
    result = {"passed": False, "crate": str(crate), "toolchain": str(toolchain)}
    try:
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "ww_tree_e2e"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
        (crate / "src/lib.rs").write_text(render_lib_rs(outside), encoding="utf-8")
        criteria = ["The offline Cargo test of the generated crate exits zero"]
        plan = lambda status: tool_turn("task.plan", {"steps": [{
            "id": "e2e", "description": "Run the process-tree end-to-end crate", "status": status,
            "acceptance_criteria": criteria, "verification_method": "process.run cargo test"}]})
        cargo = tool_turn("process.run", {
            "argv": ["/opt/toolchain/bin/cargo", "test", "--offline", "--", "--nocapture", "--test-threads=1"],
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
        command = [str(args.bin / "ww"),
                   "--native-sandbox-config", str(scratch / "native.json"),
                   "--process-limits", str(scratch / "limits.json"),
                   "--workspace", str(workspace), "--grants", str(scratch / "grants.json"),
                   "--script", str(scratch / "script.json"),
                   "--store", str(store), "run", "Run the process-tree end-to-end crate.",
                   "--profile", "coding-basic"]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=900)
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
            "missing_markers": [m for m in MARKERS if m not in stdout],
            "stdout_tail": stdout[-3000:], "stderr_tail": (data.get("stderr") or "")[-3000:],
            "outside_files_present": [p for p in outside if Path(p).exists()],
            "sandbox_receipt": receipt, "receipt_ok": receipt_ok(receipt),
        })
        result["passed"] = (data.get("executed") is True and data.get("exit_code") == 0
                            and result["backend"] == BACKEND
                            and not result["missing_markers"] and not result["outside_files_present"]
                            and result["receipt_ok"])
        return result
    finally:
        for path in outside:
            Path(path).unlink(missing_ok=True)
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
    sys.exit(0 if outcome.get("passed") and outcome.get("cleaned_up", True) else 1)
