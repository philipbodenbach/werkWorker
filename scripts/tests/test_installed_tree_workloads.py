import copy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).resolve().parents[1] / "validate-windows-process-tree.py"
SPEC = importlib.util.spec_from_file_location("installed_tree", SCRIPT)
validator = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(validator)


class InstalledWorkloads(unittest.TestCase):
    def test_cargo_comes_from_manifest_even_outside_the_provision_directory(self):
        with TemporaryDirectory() as temp:
            rust = Path(temp) / "machine-rust"
            (rust / "bin").mkdir(parents=True)
            cargo = rust / "bin" / "cargo.exe"
            manifest = {"toolchain_roots": [str(rust)]}
            with self.assertRaises(FileNotFoundError):
                validator.provisioned_cargo(manifest)
            cargo.touch()
            self.assertEqual(validator.provisioned_cargo(manifest), cargo.resolve())

    def test_network_loopback_evidence_is_required_for_a_networked_provisioning(self):
        loopback = "NATIVE_TREE_NETWORK_LOOPBACK_OK"
        self.assertNotIn(loopback, validator.required_markers(None, False))
        self.assertIn(loopback, validator.required_markers(None, True))
        self.assertEqual(
            validator.required_markers("network-loopback", True),
            ["NATIVE_TREE_DIAGNOSTIC_ONLY_PASSED network-loopback", loopback])
        self.assertEqual(validator.required_markers("dns", True),
                         ["NATIVE_TREE_DIAGNOSTIC_ONLY_PASSED dns"])

    def test_console_and_crash_cells_have_required_evidence(self):
        full = validator.required_markers(None, False)
        for marker in ("NATIVE_TREE_CONSOLE_GIT_OK", "NATIVE_TREE_CONSOLE_CHILD_OUTPUT_OK",
                       "NATIVE_TREE_CONSOLE_HOST_OK", "NATIVE_TREE_CONSOLE_EXEMPTION_OK"):
            self.assertIn(marker, full)
        for cell, marker in (("console-git", "NATIVE_TREE_CONSOLE_GIT_OK"),
                             ("console-child", "NATIVE_TREE_CONSOLE_CHILD_OUTPUT_OK"),
                             ("console-host", "NATIVE_TREE_CONSOLE_HOST_OK"),
                             ("console-exemption", "NATIVE_TREE_CONSOLE_EXEMPTION_OK"),
                             ("crash", "NATIVE_TREE_CRASH_SILENT_OK")):
            self.assertEqual(validator.required_markers(cell, False),
                             ["NATIVE_TREE_DIAGNOSTIC_ONLY_PASSED " + cell, marker])

    def test_list_receipt_is_bound_to_one_exact_request(self):
        turn = validator.tool_turn("process.run", {"argv": ["probe.exe", "--list"], "cwd": "fresh"})
        request = turn["deltas"][0]
        item = {"call": {"id": request["id"], "arguments": json.loads(request["arguments"])},
                "result": {"data": {"executed": True, "stdout": validator.ORIGINAL_PROBE_LIST + "\r\n"}}}

        def verdict(calls):
            return validator.workload_verdict(
                calls, turn, lambda row: row["result"]["data"]["executed"] is True,
                lambda output: output.splitlines() == validator.ORIGINAL_PROBE_LIST.splitlines())

        self.assertEqual(verdict([item]), "PASS")
        self.assertEqual(verdict([]), "NOT_RUN")
        self.assertEqual(verdict([item, item]), "FAIL")
        swapped = copy.deepcopy(item)
        swapped["call"]["arguments"]["argv"] = ["cargo.exe", "--version"]
        self.assertEqual(verdict([swapped]), "FAIL")
        item["result"]["data"]["stdout"] = "8 tests, 0 benchmarks"
        self.assertEqual(verdict([item]), "FAIL")
        item["result"]["data"]["executed"] = False
        self.assertEqual(verdict([item]), "NOT_RUN")

    def test_wrong_probe_refuses_before_workspace_or_cli(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            wrong = root / "wrong.exe"
            wrong.write_bytes(b"not the reference probe")
            manifest = root / "manifest.json"
            manifest.write_text("{}", encoding="utf-8")
            args = SimpleNamespace(installed_bin=root, manifest=manifest, rust_probe=wrong,
                                   evidence=root, source=root)
            with patch.object(validator, "execute", side_effect=AssertionError("Unexpected launch")):
                self.assertEqual(validator.installed_start(args, {}), 1)
            receipt = json.loads((root / "installed-start-result.json").read_text(encoding="utf-8"))
            self.assertEqual(receipt["stage"], "original_probe_input")
            self.assertEqual(receipt["status"], "NOT_RUN")
            self.assertFalse(receipt["passed"])
