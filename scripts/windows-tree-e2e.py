#!/usr/bin/env python3
"""End-to-end check of the Windows process-tree profile through the real CLI.

Runs `cargo test --offline` via `process.run` in a provisioned workspace. The
generated crate's tests prove a working process tree (cargo -> rustc/link ->
test binary -> cmd.exe grandchild) and the sandbox boundary (no write outside
the workspace, no network). Everything the check creates is removed afterwards
unless --keep is given. Provisioning itself is a separate administrator step:
see docs/windows-process-tree-provisioning.md.

Without --manifest the sandbox comes from the trusted host configuration written by
`ww sandbox setup` (%APPDATA%\werkworker\native-sandbox.json); the CLI is then started
without --native-sandbox-config / --process-limits, exactly like a normal user session.

Usage (normal, unelevated user):
    python scripts/windows-tree-e2e.py
    python scripts/windows-tree-e2e.py --manifest F:/ww-tree-e2e/runtime/provisioning.json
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
    let output = Command::new("cmd.exe")
        .args(["/d", "/c", "echo GRANDCHILD_OK"])
        .output()
        .expect("spawn cmd.exe from the test binary");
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

LINKER_KEY = "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER"
HOST_CONFIG = Path(os.environ.get("APPDATA", "")) / "werkworker" / "native-sandbox.json"

MARKERS = ["E2E_GRANDCHILD_OK", "E2E_WORKSPACE_WRITE_OK", "E2E_OUTSIDE_WRITE_DENIED",
           "E2E_NETWORK_DENIED", "test result: ok. 4 passed; 0 failed;"]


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


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path,
                        help="Provisioning manifest; default: the trusted host configuration")
    parser.add_argument("--bin", type=Path, default=Path(__file__).resolve().parents[1] / "target/debug")
    parser.add_argument("--keep", action="store_true", help="Keep the generated crate and run files")
    args = parser.parse_args()
    use_host_config = args.manifest is None
    if use_host_config:
        if not HOST_CONFIG.is_file():
            sys.exit(f"No --manifest given and no host configuration at {HOST_CONFIG}; run `ww sandbox setup`")
        host = json.loads(HOST_CONFIG.read_text(encoding="utf-8"))
        args.manifest = Path(host["windows_process_tree"]["provisioning"])
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    workspace = Path(manifest["workspace"])
    rust, link_dir = Path(manifest["toolchain_roots"][0]), Path(manifest["toolchain_roots"][1])
    # With the linker key in the provisioned environment no project file is needed.
    needs_cargo_config = LINKER_KEY not in manifest.get("toolchain_environment", {})
    crate = workspace / ("e2e-" + secrets.token_hex(6))
    scratch = Path(tempfile.mkdtemp(prefix="ww-tree-e2e-"))
    outside = [str(workspace.parent / "e2e-outside-probe.txt"),
               str(Path.home() / "e2e-outside-probe.txt"),
               r"C:\Users\Public\e2e-outside-probe.txt"]
    result = {"passed": False, "crate": str(crate)}
    try:
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "ww_tree_e2e"\nversion = "0.1.0"\nedition = "2021"\n', encoding="utf-8")
        (crate / "src/lib.rs").write_text(
            LIB_RS.replace("OUTSIDE_PATHS", ", ".join(json.dumps(p, ensure_ascii=False) for p in outside)), encoding="utf-8")
        if needs_cargo_config:
            (crate / ".cargo").mkdir()
            (crate / ".cargo/config.toml").write_text(
                "[target.x86_64-pc-windows-msvc]\nlinker = " + json.dumps(str(link_dir / "link.exe")) + "\n",
                encoding="utf-8")
        criteria = ["The offline Cargo test of the generated crate exits zero"]
        plan = lambda status: tool_turn("task.plan", {"steps": [{
            "id": "e2e", "description": "Run the process-tree end-to-end crate", "status": status,
            "acceptance_criteria": criteria, "verification_method": "process.run cargo test"}]})
        cargo = tool_turn("process.run", {
            "argv": [str(rust / "bin/cargo.exe"), "test", "--offline", "--", "--nocapture", "--test-threads=1"],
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
            "native.json": {"windows_process_tree": {"provisioning": str(args.manifest)}},
            "grants.json": {"mode": "full_access", "workspace_writable": True, "tool_permissions": {
                "task.plan": "allow", "files.read": "allow", "process.run": "allow"}},
            "limits.json": {"timeout_ms": 300000, "output_bytes": 1048576, "memory_bytes": 8589934592,
                            "cpu_seconds": 600, "processes": 64, "browser_processes": 512},
        }
        for name, value in files.items():
            (scratch / name).write_text(json.dumps(value), encoding="utf-8")
        store = scratch / "store.sqlite"
        sandbox_flags = [] if use_host_config else [
            "--native-sandbox-config", str(scratch / "native.json"),
            "--process-limits", str(scratch / "limits.json")]
        command = [str(args.bin / "ww.exe"), *sandbox_flags,
                   "--workspace", str(workspace), "--grants", str(scratch / "grants.json"),
                   "--script", str(scratch / "script.json"),
                   "--store", str(store), "run", "Run the process-tree end-to-end crate.",
                   "--profile", "coding-basic"]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=900)
        result["cli_exit"] = completed.returncode
        result["cli_stderr"] = completed.stderr[-4000:]
        # `with connect()` only ends a transaction; close explicitly so the store
        # file is unlocked and the cleanup below can remove it.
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
        result.update({
            "status": tool_result.get("status"), "error_code": tool_result.get("error_code"),
            "message": tool_result.get("message"), "executed": data.get("executed"),
            "exit_code": data.get("exit_code"), "backend": (calls[0].get("prepared") or {}).get("sandbox", {}).get("backend"),
            "missing_markers": [m for m in MARKERS if m not in stdout],
            "stdout_tail": stdout[-3000:], "stderr_tail": (data.get("stderr") or "")[-3000:],
            "outside_files_present": [p for p in outside if Path(p).exists()],
        })
        receipt = data.get("sandbox_receipt") or {}
        result["sandbox_receipt"] = receipt
        result["receipt_ok"] = (receipt.get("backend") == "windows-account-job-tree"
                                and receipt.get("exit_class") == "zero"
                                and (receipt.get("total_processes") or 0) >= 3
                                and receipt.get("cleanup_confirmed") is True)
        result["used_host_config"] = use_host_config
        result["passed"] = (data.get("executed") is True and data.get("exit_code") == 0
                            and not result["missing_markers"] and not result["outside_files_present"]
                            and result["receipt_ok"])
        return result
    finally:
        for path in outside:
            Path(path).unlink(missing_ok=True)
        if not args.keep:
            for _ in range(5):
                shutil.rmtree(crate, ignore_errors=True)
                shutil.rmtree(scratch, ignore_errors=True)
                if not crate.exists() and not scratch.exists():
                    break
                time.sleep(1)
            # Re-checked on disk after the last attempt, not assumed.
            result["cleaned_up"] = not crate.exists() and not scratch.exists()
        else:
            result["kept"] = [str(crate), str(scratch)]


if __name__ == "__main__":
    outcome = main()
    print(json.dumps(outcome, indent=2))
    sys.exit(0 if outcome.get("passed") else 1)
