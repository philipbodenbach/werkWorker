"""The Windows process-tree CI layout: hosted checks plus a manual-only native acceptance job."""

from pathlib import Path
import os
import shutil
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
ACCEPTANCE = WORKFLOW.split("\n  windows_process_tree:\n", 1)[1]
HOSTED = WORKFLOW.split(
    "      - name: Check the Windows process-tree implementation without a provisioned host\n", 1
)[1].split("\n      - name:", 1)[0]


class WindowsProcessTreeCi(unittest.TestCase):
    def test_native_acceptance_never_runs_on_pull_request_or_push(self):
        self.assertIn(
            "    if: ${{ github.event_name == 'workflow_dispatch' && inputs.windows11_acceptance }}\n",
            ACCEPTANCE,
        )
        self.assertIn("    runs-on: werkworker-windows11-psec-x64\n", ACCEPTANCE)
        self.assertNotIn("windows-2022", ACCEPTANCE)
        self.assertIn("scripts/run-native-suite.ps1", ACCEPTANCE)

    def test_hosted_windows_checks_catch_breaking_changes_without_a_provision(self):
        self.assertIn("if: ${{ !cancelled() && runner.os == 'Windows' }}", HOSTED)
        for fragment in (
            '"--bin", "ww-windows-provision", "--bin", "ww-windows-runner"',
            '"--test", "windows_process_tree"',
            'REQUIRE_WINDOWS_PROCESS_TREE: "0"',
        ):
            self.assertIn(fragment, HOSTED)
        self.assertNotIn("--ignored", HOSTED)

    def test_process_tree_scripts_parse(self):
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if shell is None:
            self.skipTest("no PowerShell")
        command = (
            "$bad = 0; foreach ($f in $env:WW_PS_FILES -split '\\|') { $e = $null; $t = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e); "
            "$e | ForEach-Object { Write-Error ($f + ': ' + $_.Message); $bad++ } }; exit $bad"
        )
        files = [ROOT / "scripts" / name for name in ("test-windows-process-tree.ps1", "run-native-suite.ps1")]
        env = dict(os.environ, WW_PS_FILES="|".join(map(str, files)))
        result = subprocess.run([shell, "-NoProfile", "-Command", command], env=env,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
