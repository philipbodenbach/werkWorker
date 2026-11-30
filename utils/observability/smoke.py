"""Exercise the built CLI against an isolated exporter with an empty temporary store."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

parser = argparse.ArgumentParser()
parser.add_argument("--binary", default="target/debug/ww.exe" if os.name == "nt" else "target/debug/ww")
args = parser.parse_args()
binary = str(Path(args.binary).resolve())
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
url = f"http://127.0.0.1:{port}"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
env = os.environ.copy()
env["WERKWORKER_OBSERVE_API_KEY"] = "observability-smoke-fixture"
key = env["WERKWORKER_OBSERVE_API_KEY"]


def get(path, headers):
    with opener.open(urllib.request.Request(url + path, headers=headers), timeout=2) as response:
        return response, response.read().decode()


with tempfile.TemporaryDirectory(prefix="werkworker-observability-smoke-") as directory:
    store = Path(directory) / "sessions.sqlite"
    # A non-loopback listen address must be refused before anything binds.
    refused = subprocess.run(
        [binary, "observe", "serve", "--listen", f"0.0.0.0:{port}", "--store", str(store)],
        env=env, capture_output=True, text=True, timeout=20,
    )
    assert refused.returncode != 0 and "loopback" in refused.stderr, refused.stderr
    log_path = Path(directory) / "server.log"
    with log_path.open("wb") as log:
        server = subprocess.Popen(
            [binary, "observe", "serve", "--listen", f"127.0.0.1:{port}", "--store", str(store)],
            stdout=log, stderr=log, env=env,
        )
        try:
            deadline = time.monotonic() + 20
            while True:
                try:
                    response, metrics = get("/metrics", {"Authorization": "Bearer " + key})
                    break
                except (urllib.error.URLError, TimeoutError, ConnectionError):
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("isolated exporter did not start: " + log_path.read_text(errors="replace")[-2000:])
                    time.sleep(0.1)
            assert response.headers["Content-Type"] == "text/plain; version=0.0.4; charset=utf-8"
            assert response.headers["Cache-Control"] == "no-store"
            assert "werkworker_runs_active 0" in metrics
            assert "werkworker_uptime_seconds" in metrics
            assert "NaN" not in metrics
            for path in ("/metrics", "/werkworker/v1/observability"):
                try:
                    opener.open(url + path, timeout=2)
                except urllib.error.HTTPError as error:
                    assert error.code == 401, error.code
                else:
                    raise AssertionError(path + " accepted an unauthenticated request")
            response, body = get("/werkworker/v1/observability", {"X-API-Key": key})
            envelope = json.loads(body)
            assert envelope["protocol"] == {"major": 1, "minor": 0}
            assert envelope["request_id"].startswith("req_ww_")
            assert response.headers["X-Werkworker-Protocol-Version"] == "1.0"
            assert envelope["data"]["schema_version"] == 1
            assert envelope["data"]["totals"]["runs_active"] == 0
            assert not store.exists(), "the exporter must never create a store"
            print("Passed: isolated exporter, 401 without key, metrics and JSON envelope; no store created, no model needed")
        finally:
            # Only the child created above is signalled. Never discover/stop other processes.
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait(timeout=5)
