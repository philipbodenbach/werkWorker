import json
import shutil
import subprocess
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'run-native-suite.ps1'
SHELL = shutil.which('pwsh') or shutil.which('powershell')

# A real --nocapture shape: tests that print output have their verdict on a later line.
LOG = """running 3 tests
test ordinary_registry_control_changes_only_the_named_generation ... ok
test native_dns_control_uses_only_explicit_loopback_server ... ok
test native_behavior ... NATIVE_TREE_LIFECYCLE_OK normal
NATIVE_TREE_LIFECYCLE_OK timeout
SECRET-OUTPUT
FAILED

failures:

---- native_behavior stdout ----
SECRET-OUTPUT

failures:
    native_behavior

test result: FAILED. 2 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 9.00s
"""


@unittest.skipUnless(SHELL, 'PowerShell is required')
class NativeSuiteScriptTests(unittest.TestCase):
    def run_ps(self, body):
        command = f". '{SCRIPT}' -Manifest x -ResultFile y; {body}"
        return subprocess.run([SHELL, '-NoProfile', '-Command', command],
                              capture_output=True, text=True, timeout=60)

    def verdicts(self, log):
        import tempfile
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'suite.log'
            path.write_text(log, encoding='utf-8')
            done = self.run_ps(f"Get-SuiteVerdicts -LogText (Get-Content -Raw -LiteralPath '{path}') "
                               "| ConvertTo-Json -Depth 5 -Compress")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn('SECRET-OUTPUT', done.stdout)
        return json.loads(done.stdout)

    def test_verdicts_cover_tests_that_print_output_and_take_failures_from_the_list(self):
        verdicts = self.verdicts(LOG)
        results = {t['name']: t['result'] for t in verdicts['tests']}
        self.assertEqual(results, {
            'ordinary_registry_control_changes_only_the_named_generation': 'ok',
            'native_dns_control_uses_only_explicit_loopback_server': 'ok',
            'native_behavior': 'FAILED',
        })
        totals = verdicts['totals']
        self.assertEqual((totals['passed'], totals['failed'], totals['ignored']), (2, 1, 0))
        self.assertEqual(totals['suites_failed'], 1)

    def test_totals_add_up_over_several_test_binaries(self):
        verdicts = self.verdicts(
            "test a ... ok\ntest result: ok. 1 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out\n"
            "test b ... ignored\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n")
        self.assertEqual([t['result'] for t in verdicts['tests']], ['ok', 'ignored'])
        self.assertEqual(verdicts['totals']['ignored'], 3)
        self.assertEqual(verdicts['totals']['suites_failed'], 0)

    def test_acceptance_evidence_comes_from_the_validator_receipt(self):
        text = SCRIPT.read_text(encoding='utf-8')
        self.assertIn('missing_acceptance_evidence', text)
        self.assertNotIn('NATIVE_TREE_LIFECYCLE_OK', text)
        self.assertIn('FileMode]::CreateNew', text)

    def test_the_script_never_pushes_or_changes_git_state(self):
        text = SCRIPT.read_text(encoding='utf-8')
        for forbidden in ('git ', 'gh ', 'RunAs'):
            self.assertNotIn(forbidden, text)


if __name__ == '__main__':
    unittest.main()
