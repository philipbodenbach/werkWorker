"""Helpers of scripts/macos-tree-e2e.py, the macOS CI step and the helper packaging checks."""

from pathlib import Path
import base64
import importlib.util
import json
import os
import stat
import subprocess
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


E2E = load("macos_tree_e2e", "scripts/macos-tree-e2e.py")
SMOKE = load("smoke_install", "scripts/smoke-install.py")
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
STEP = WORKFLOW.split("      - name: Test the macOS process-tree profile\n", 1)[1].split("\n      - name:", 1)[0]
TOKEN = "0123456789abcdef" * 4


class Toolchain(unittest.TestCase):
    def tree(self, names, settings=None):
        home = Path(tempfile.mkdtemp(prefix="ww-e2e-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(home, ignore_errors=True))
        for name in names:
            (home / ".rustup/toolchains" / name).mkdir(parents=True)
        if settings is not None:
            (home / ".rustup/settings.toml").write_text(settings, encoding="utf-8")
        return home

    def test_setting_names_the_directory_or_its_channel_prefix(self):
        home = self.tree(["stable-aarch64-apple-darwin", "1.72.0-aarch64-apple-darwin"],
                         'version = "12"\ndefault_toolchain = "1.72.0"\n')
        self.assertEqual(E2E.default_toolchain(home=home).name, "1.72.0-aarch64-apple-darwin")

    def test_without_a_setting_only_a_single_toolchain_is_a_proposal(self):
        self.assertIsNone(E2E.default_toolchain(home=self.tree(["a-x", "b-x"])))
        self.assertEqual(E2E.default_toolchain(home=self.tree(["a-x"])).name, "a-x")

    def test_the_developer_directory_comes_from_xcode_select_print_only(self):
        calls = []

        def fake(command, **kwargs):
            calls.append(command)
            return subprocess.CompletedProcess(command, 0, "/Applications/Xcode_16.2.app/Contents/Developer\n", "")

        self.assertEqual(E2E.developer_dir(fake), Path("/Applications/Xcode_16.2.app/Contents/Developer"))
        self.assertEqual(calls, [["/usr/bin/xcode-select", "-p"]])
        bad = lambda command, **kwargs: subprocess.CompletedProcess(command, 2, "", "error")
        self.assertIsNone(E2E.developer_dir(bad))
        self.assertIsNone(E2E.developer_dir(lambda command, **kwargs: subprocess.CompletedProcess(command, 0, "x\n", "")))
        source = (ROOT / "scripts/macos-tree-e2e.py").read_text(encoding="utf-8")
        self.assertNotIn('"-s"', source)


class Scenario(unittest.TestCase):
    def test_outside_paths_are_embedded_as_rust_string_literals(self):
        source = E2E.render_lib_rs(["/usr/x.txt", "/tmp/a b/\"q\""])
        self.assertIn('for path in ["/usr/x.txt", "/tmp/a b/\\"q\\""]', source)
        self.assertNotIn("OUTSIDE_PATHS", source)
        for marker in E2E.MARKERS[:-1]:
            self.assertIn(marker, source)

    def test_receipt_must_name_the_tree_backend_and_confirm_cleanup(self):
        good = {"backend": "seatbelt-tree", "exit_class": "zero", "total_processes": 3,
                "cleanup_confirmed": True}
        self.assertTrue(E2E.receipt_ok(good))
        for change in ({"backend": "seatbelt"}, {"exit_class": "nonzero"}, {"total_processes": 2},
                       {"total_processes": None}, {"cleanup_confirmed": False}):
            self.assertFalse(E2E.receipt_ok({**good, **change}), change)

    def test_the_network_receipt_needs_a_counted_tunnel(self):
        good = {"backend": "seatbelt-tree", "exit_class": "zero", "total_processes": 3,
                "cleanup_confirmed": True}
        self.assertFalse(E2E.receipt_ok(good, network=True))
        for network in ({"allowed_connections": 0}, {"allowed_connections": None}, {}):
            self.assertFalse(E2E.receipt_ok({**good, "network": network}, network=True), network)
        self.assertTrue(E2E.receipt_ok({**good, "network": {"allowed_connections": 1}}, network=True))

    def test_offline_by_default_online_with_one_pinned_crate(self):
        self.assertFalse(E2E.parse_args([]).network)
        self.assertTrue(E2E.parse_args(["--network"]).network)
        offline = E2E.cargo_argv("/tc", False)
        self.assertEqual(offline[:3], [str(Path("/tc") / "bin/cargo"), "test", "--offline"])
        online = E2E.cargo_argv("/tc", True)
        self.assertNotIn("--offline", online)
        self.assertEqual(online[-3:], ["--", "--nocapture", "--test-threads=1"])
        self.assertNotIn("itoa", E2E.render_cargo_toml(False))
        self.assertIn('itoa = "=1.0.11"', E2E.render_cargo_toml(True))
        self.assertIn("test result: ok. 5 passed; 0 failed;", E2E.markers(True))
        self.assertIs(E2E.markers(False), E2E.MARKERS)
        for marker in E2E.markers(True)[:-1]:
            self.assertIn(marker, E2E.render_lib_rs(["/usr/x"], True))

    def test_the_bin_dir_follows_cargo_target_dir_and_never_a_fixed_path(self):
        self.assertEqual(E2E.default_bin_dir({"CARGO_TARGET_DIR": "/some/where"}), Path("/some/where/debug"))
        self.assertEqual(E2E.default_bin_dir({}, root="/repo"), Path("/repo/target/debug"))
        source = (ROOT / "scripts/macos-tree-e2e.py").read_text(encoding="utf-8")
        self.assertNotIn("Library/Caches", source)

    def test_grants_policy_approves_the_rust_hosts_only_with_network(self):
        offline = E2E.grants_policy(False)
        self.assertNotIn("grants", offline)
        self.assertEqual(offline["mode"], "full_access")
        self.assertIs(offline["workspace_writable"], True)
        self.assertEqual(offline["tool_permissions"],
                         {"task.plan": "allow", "files.read": "allow", "process.run": "allow"})
        online = E2E.grants_policy(True)
        self.assertEqual({k: v for k, v in online.items() if k != "grants"}, offline)
        self.assertEqual([g["resource"] for g in online["grants"]],
                         ["index.crates.io:443", "static.crates.io:443", "crates.io:443"])
        for grant in online["grants"]:
            self.assertEqual({k: v for k, v in grant.items() if k != "resource"}, {
                "tool": "net.proxy", "version": "1", "arguments_hash": None,
                "expires_at_ms": None, "preapproved": True})
            self.assertEqual(len(grant), 6)
        self.assertEqual(json.loads(json.dumps(online)), online)

    def test_commands_use_the_real_cli_flags_and_the_private_configuration(self):
        self.assertEqual(E2E.setup_command("/x/ww", "/tc", "/dev"),
                         ["/x/ww", "sandbox", "setup", "--yes", "--toolchain", "/tc", "--developer-dir", "/dev"])
        self.assertEqual(E2E.remove_command("/x/ww"), ["/x/ww", "sandbox", "remove", "--yes"])
        env = E2E.config_env("/c", "/h", {"PATH": "/bin", "HOME": "/real"})
        self.assertEqual((env["XDG_CONFIG_HOME"], env["HOME"], env["PATH"]), ("/c", "/h", "/bin"))
        self.assertEqual(E2E.host_config_file("/c"), Path("/c/werkworker/native-sandbox.json"))

    def test_grants_are_looked_up_in_the_private_configuration_folder(self):
        home = Path(tempfile.mkdtemp(prefix="ww-e2e-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(home, ignore_errors=True))
        self.assertEqual(E2E.grants_files(home), [])
        folder = home / "werkworker" / "workspace-access"
        folder.mkdir(parents=True)
        (folder / "net-v2-abc.json").write_text("{}", encoding="utf-8")
        (folder / "other.json").write_text("{}", encoding="utf-8")
        self.assertEqual(E2E.grants_files(home), [str(folder / "net-v2-abc.json")])


class Foreign(unittest.TestCase):
    def test_orphans_are_read_from_the_status_json_and_unknown_is_not_empty(self):
        self.assertEqual(E2E.status_command("/x/ww"), ["/x/ww", "sandbox", "status", "--json"])
        self.assertEqual(E2E.orphan_paths('{"orphans":[]}'), [])
        self.assertEqual(E2E.orphan_paths('{"orphans":[{"path":"/t/werk_tree/a"}]}'), ["/t/werk_tree/a"])
        for bad in ("", "not json", "[]", '{"orphans":null}', '{"orphans":[],"orphans_error":"boom"}'):
            self.assertIsNone(E2E.orphan_paths(bad), bad)

    def test_only_probe_files_that_did_not_exist_are_removed(self):
        paths = ["/a", "/b", "/c"]
        self.assertEqual(E2E.files_to_remove(paths, {"/b"}), ["/a", "/c"])
        self.assertEqual(E2E.files_to_remove(paths, set(paths)), [])

    def test_a_skipped_remove_is_fatal_only_under_require_macos_tree(self):
        skipped = {"remove_skipped": True}
        self.assertFalse(E2E.remove_skipped_fatal(skipped, {}))
        self.assertTrue(E2E.remove_skipped_fatal(skipped, {"REQUIRE_MACOS_TREE": "1"}))
        self.assertFalse(E2E.remove_skipped_fatal({}, {"REQUIRE_MACOS_TREE": "1"}))

    def test_the_destructive_remove_runs_only_without_foreign_orphans(self):
        source = (ROOT / "scripts/macos-tree-e2e.py").read_text(encoding="utf-8")
        finally_part = source[source.index("    finally:"):]
        gate = "if orphans_before == [] and status_orphans(ww, env, workspace) == []:"
        self.assertIn(gate, finally_part)
        self.assertLess(finally_part.index(gate), finally_part.index("remove_command(ww)"))
        self.assertIn("remove step skipped: foreign orphans present", finally_part)
        self.assertIn("files_to_remove(outside, probes_before)", finally_part)
        self.assertNotIn("for path in outside:", finally_part)


class TokenSearch(unittest.TestCase):
    def test_the_credential_and_its_basic_form_are_found(self):
        self.assertEqual(E2E.find_token_leaks("nothing to see, sha " + TOKEN), [])
        self.assertTrue(E2E.find_token_leaks(f"http://run:{TOKEN}@127.0.0.1:1"))
        basic = base64.b64encode(f"run:{TOKEN}".encode()).decode()
        self.assertTrue(E2E.find_token_leaks("Proxy-Authorization: Basic " + basic))
        self.assertTrue(E2E.find_token_leaks("xx" + basic + "yy"))
        self.assertEqual(E2E.find_token_leaks("Basic " + base64.b64encode(b"user:password-text").decode()), [])


class Observation(unittest.TestCase):
    def test_listeners_and_processes_of_our_own_paths(self):
        netstat = ("Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)\n"
                   "tcp4       0      0  127.0.0.1.5000         *.*                    LISTEN\n"
                   "tcp6       0      0  ::1.5001               *.*                    LISTEN\n"
                   "tcp4       0      0  127.0.0.1.5002         127.0.0.1.80           ESTABLISHED\n")
        self.assertEqual(E2E.listeners(netstat), {"127.0.0.1.5000", "::1.5001"})
        table = " 10 /x/ww --workspace /tmp/own\n 11 /usr/bin/other\n 12 python3 /tmp/own\n"
        self.assertEqual(E2E.own_processes(table, ["/tmp/own"], own_pid=12), ["10 /x/ww --workspace /tmp/own"])
        self.assertEqual(E2E.own_processes(table, [""], own_pid=1), [])

    def test_job_entries_of_a_missing_area_are_empty(self):
        self.assertEqual(E2E.job_entries(None), set())
        self.assertEqual(E2E.job_entries(Path(tempfile.gettempdir()) / "ww-no-such-dir"), set())

    def test_cleanup_is_in_a_finally_block_and_proven_afterwards(self):
        source = (ROOT / "scripts/macos-tree-e2e.py").read_text(encoding="utf-8")
        main = source[source.index("def main()"):]
        self.assertLess(main.index("    try:"), main.index("    finally:"))
        finally_part = main[main.index("    finally:"):]
        for fragment in ("grants_files(config_home)", "remove_command(ww)",
                         "shutil.rmtree(workspace", "shutil.rmtree(scratch", "own_processes(",
                         "job_entries(temp_dir) - jobs_before", "after - listeners_before"):
            self.assertIn(fragment, finally_part)
        self.assertIn('outcome.get("no_saved_grants", True)', source)
        for fragment in ("net_command", '"allow", "--preset"', '"revoke"', "grants_revoked"):
            self.assertNotIn(fragment, source)
        self.assertNotIn("~/.config/werkworker", main[:main.index("    finally:")])


class MacosCiStep(unittest.TestCase):
    def test_the_step_is_macos_only_requires_the_profile_and_keeps_the_job_label(self):
        self.assertIn("        if: ${{ !cancelled() && runner.os == 'macOS' }}\n", STEP)
        self.assertIn('          REQUIRE_MACOS_TREE: "1"\n', STEP)
        self.assertIn("        shell: python\n", STEP)
        self.assertLess(WORKFLOW.index("name: Test native platform integration"),
                        WORKFLOW.index("name: Test the macOS process-tree profile"))
        self.assertIn("check_name: native (macos-14, macos, aarch64-apple-darwin, macos-aarch64.tar.gz)", WORKFLOW)

    def test_step_builds_then_tests_then_runs_the_e2e_offline_before_online(self):
        order = ['"--bin", "ww", "--bin", "ww-macos-tree-supervisor"', '"--test", "macos_process_tree"',
                 '"--test", "macos_tree_run"', '"--test", "macos_tree_supervisor"',
                 '"runtime::macos_tree"', '"--test", "macos_host_config"', '"native_host_config"',
                 '"cli_sandbox_macos", "macos_tree_tests"', '["python3", "scripts/macos-tree-e2e.py"]',
                 '["python3", "scripts/macos-tree-e2e.py", "--network"]']
        positions = [STEP.index(fragment) for fragment in order]
        self.assertEqual(positions, sorted(positions))

    def test_linux_and_windows_steps_are_unchanged_in_kind(self):
        self.assertIn("if: runner.os == 'Linux'", WORKFLOW.split("name: Test the Linux process-tree profile")[1][:80])
        self.assertIn("python3 scripts/linux-tree-e2e.py --network", WORKFLOW)


class HelperPackaging(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Windows cannot set POSIX mode 0755; the helper ships only in the macOS archive")
    def test_the_smoke_check_accepts_only_a_0755_regular_helper_of_the_archive(self):
        directory = Path(tempfile.mkdtemp(prefix="ww-smoke-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(directory, ignore_errors=True))
        install = directory / "bin"
        install.mkdir()
        helper = install / SMOKE.MACOS_HELPER
        helper.write_text("#!/bin/sh\nexit 3\n")
        os.chmod(helper, 0o755)
        archive = directory / "a.tar.gz"
        with tarfile.open(archive, "w:gz") as package:
            package.add(helper, arcname=SMOKE.MACOS_HELPER)
        report = SMOKE.verify_macos_helper(archive, install)
        self.assertEqual((report["mode"], report["exit_code"]), ("0755", 3))
        os.chmod(helper, 0o775)
        with self.assertRaisesRegex(ValueError, "0755"):
            SMOKE.verify_macos_helper(archive, install)
        os.chmod(helper, 0o755)
        helper.write_text("#!/bin/sh\nexit 3\n# changed\n")
        os.chmod(helper, 0o755)
        with self.assertRaisesRegex(ValueError, "mismatch"):
            SMOKE.verify_macos_helper(archive, install)
        self.assertTrue(stat.S_ISREG(helper.lstat().st_mode))


if __name__ == "__main__":
    unittest.main()
