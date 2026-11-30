"""Validate shipped monitoring assets without external Python dependencies."""
import json
import re
from pathlib import Path

root = Path(__file__).resolve().parent
dashboard = json.loads((root / "grafana-dashboard.json").read_text(encoding="utf-8"))
assert dashboard["uid"] == "werkworker-observability"
assert dashboard["title"] == "werkWorker \u00b7 Agent & Sandbox"
assert dashboard["__inputs"][0]["name"] == "DS_PROMETHEUS"
ids = set()
for panel in dashboard["panels"]:
    assert isinstance(panel["id"], int) and panel["id"] not in ids
    ids.add(panel["id"])
    assert panel["datasource"]["uid"] == "${DS_PROMETHEUS}"
    assert panel["fieldConfig"]["defaults"]["custom"]["spanNulls"] is False
    for target in panel["targets"]:
        expr = target["expr"]
        assert 'job="werkworker"' in expr and "werkworker_" in expr, expr
        # Every counter must be wrapped in rate(); a bare _total never graphs usefully.
        for match in re.finditer(r"werkworker_\w+_total\{[^}]*\}(\[[^\]]*\])?", expr):
            assert match.group(1) == "[$__rate_interval]", expr
            assert expr[: match.start()].endswith("rate("), expr
assert len(ids) >= 14
expressions = [t["expr"] for p in dashboard["panels"] for t in p["targets"]]
assert any(e.startswith("time() - werkworker_process_last_success_timestamp_seconds{") for e in expressions)
assert not any("sandbox_available" in e for e in expressions), "unfed metric"
assert 'job="werk"' not in json.dumps(dashboard), "belongs to the werk1112 dashboard"
config = (root / "prometheus.yml").read_text(encoding="utf-8")
assert "job_name: werkworker" in config
assert "metrics_path: /metrics" in config
assert "credentials_file: ./werkworker-api-key" in config
assert '127.0.0.1:9464' in config
assert "sk-werk-" not in config
print(f"Validated {len(ids)} Grafana panels and Prometheus configuration")
