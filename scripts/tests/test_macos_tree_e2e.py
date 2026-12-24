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

    def test_the_network_receipt_names_the_two_listed_hosts_when_it_names_a_count(self):
        good = {"backend": "seatbelt-tree", "exit_class": "zero", "total_processes": 3,
                "cleanup_confirmed": True}
        net = {"allowed_connections": 2, "hosts_approved": 2}
        self.assertTrue(E2E.receipt_ok({**good, "network": net}, network=True))
        for count in (0, 1, 3, 4, None):
            self.assertFalse(E2E.receipt_ok({**good, "network": {**net, "hosts_approved": count}},
                                            network=True), count)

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

    def test_the_policy_never_carries_net_proxy_grants_and_the_hosts_are_the_rust_preset(self):
        policy = E2E.grants_policy()
        self.assertNotIn("grants", policy)
        self.assertNotIn("net.proxy", json.dumps(policy))
        self.assertEqual(policy["mode"], "full_access")
        self.assertIs(policy["workspace_writable"], True)
        self.assertEqual(policy["tool_permissions"],
                         {"task.plan": "allow", "files.read": "allow", "process.run": "allow"})
        self.assertEqual(json.loads(json.dumps(policy)), policy)
        # The `rust` preset: the two download hosts, not the API host `crates.io`.
        self.assertEqual(E2E.NETWORK_HOSTS, ["index.crates.io", "static.crates.io"])

    def test_the_approval_route_is_global_preset_rust_then_revoke_then_purge(self):
        self.assertEqual(E2E.approve_command("/x/ww"),
                         ["/x/ww", "sandbox", "net", "allow", "--global", "--preset", "rust", "--yes"])
        self.assertEqual(E2E.revoke_command("/x/ww", "h.example"),
                         ["/x/ww", "sandbox", "net", "revoke", "--global", "h.example"])
        self.assertEqual(E2E.purge_command("/x/ww"),
                         ["/x/ww", "data", "purge", "--kind", "network-hosts", "--orphaned"])

    def test_commands_use_the_real_cli_flags_and_the_private_configuration(self):
        self.assertEqual(E2E.setup_command("/x/ww", "/tc", "/dev"),
                         ["/x/ww", "sandbox", "setup", "--yes", "--toolchain", "/tc", "--developer-dir", "/dev"])
        self.assertEqual(E2E.remove_command("/x/ww"), ["/x/ww", "sandbox", "remove", "--yes"])
        env = E2E.config_env("/c", "/h", {"PATH": "/bin", "HOME": "/real"})
        self.assertEqual((env["XDG_CONFIG_HOME"], env["HOME"], env["PATH"]), ("/c", "/h", "/bin"))
        self.assertEqual(E2E.host_config_file("/c"), Path("/c/werkworker/native-sandbox.json"))

    def test_the_proof_on_disk_counts_the_list_its_lock_and_its_temporary_files_only(self):
        home = Path(tempfile.mkdtemp(prefix="ww-e2e-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(home, ignore_errors=True))
        # No folder at all: nothing is left.
        self.assertEqual(E2E.network_hosts_files(home), [])
        folder = home / "werkworker"
        folder.mkdir(parents=True)
        for other in ("native-sandbox.json", "config.json", "network-hosts.json.bak",
                      "network-hosts.tmp", "network-hosts.lock.old", "xnetwork-hosts.json"):
            (folder / other).write_text("{}", encoding="utf-8")
        (folder / "workspace-access").mkdir()
        (folder / "workspace-access" / "network-hosts.json").write_text("{}", encoding="utf-8")
        self.assertEqual(E2E.network_hosts_files(home), [])
        for counted in ("network-hosts.json", "network-hosts.lock",
                        "network-hosts.json." + "0123456789abcdef" * 2 + ".tmp"):
            (folder / counted).write_text("", encoding="utf-8")
            self.assertIn(str(folder / counted), E2E.network_hosts_files(home), counted)
        self.assertEqual(len(E2E.network_hosts_files(home)), 3)

    def test_an_unreadable_folder_is_not_a_proof(self):
        home = Path(tempfile.mkdtemp(prefix="ww-e2e-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(home, ignore_errors=True))
        # `werkworker` is a file, not a folder: it cannot be listed, so the proof must fail.
        (home / "werkworker").write_text("", encoding="utf-8")
        self.assertEqual(len(E2E.network_hosts_files(home)), 1)

    def test_the_withdrawal_revokes_each_host_then_purges_then_proves(self):
        home = Path(tempfile.mkdtemp(prefix="ww-e2e-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(home, ignore_errors=True))
        folder = home / "werkworker"
        folder.mkdir()
        calls = []

        def fake(command, env, cwd=None, timeout=None):
            calls.append(command)
            # The proof is taken after the last command: the lock file goes with the purge.
            if command[1:3] == ["data", "purge"]:
                (folder / "network-hosts.lock").unlink()
            return {"exit": 0, "stdout_tail": "", "stderr_tail": ""}

        (folder / "network-hosts.lock").write_text("", encoding="utf-8")
        steps = E2E.withdraw_network_hosts("/x/ww", {}, home, run=fake)
        self.assertEqual(calls, [E2E.revoke_command("/x/ww", h) for h in E2E.NETWORK_HOSTS]
                         + [E2E.purge_command("/x/ww")])
        self.assertEqual(list(steps["revokes"]), E2E.NETWORK_HOSTS)
        self.assertEqual(steps["purge"]["exit"], 0)
        self.assertEqual(steps["files_left"], [])
        self.assertIs(steps["network_hosts_gone"], True)

    def test_a_leftover_fails_the_proof_whatever_the_exit_codes_say(self):
        home = Path(tempfile.mkdtemp(prefix="ww-e2e-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(home, ignore_errors=True))
        folder = home / "werkworker"
        folder.mkdir()
        (folder / "network-hosts.json").write_text("{}", encoding="utf-8")
        ok = lambda command, env, cwd=None, timeout=None: {"exit": 0, "stderr_tail": ""}
        steps = E2E.withdraw_network_hosts("/x/ww", {}, home, run=ok)
        self.assertIs(steps["network_hosts_gone"], False)
        self.assertEqual(steps["files_left"], [str(folder / "network-hosts.json")])
        # Failing steps do not make a clean folder look dirty either: the proof is on disk.
        folder.joinpath("network-hosts.json").unlink()
        bad = lambda command, env, cwd=None, timeout=None: {"exit": 1, "stderr_tail": "boom"}
        steps = E2E.withdraw_network_hosts("/x/ww", {}, home, run=bad)
        self.assertIs(steps["network_hosts_gone"], True)
        self.assertEqual({h: s["exit"] for h, s in steps["revokes"].items()},
                         {h: 1 for h in E2E.NETWORK_HOSTS})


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
        lsof = "p100\nf4\nn127.0.0.1:5000\np101\nf5\nn[::1]:5001\nf6\nn*:7000\n"
        self.assertEqual(E2E.listeners_from_lsof(0, lsof, ""), {"127.0.0.1:5000", "[::1]:5001", "*:7000"})
        table = " 10 /x/ww --workspace /tmp/own\n 11 /usr/bin/other\n 12 python3 /tmp/own\n"
        self.assertEqual(E2E.own_processes(table, ["/tmp/own"], own_pid=12), ["10 /x/ww --workspace /tmp/own"])
        self.assertEqual(E2E.own_processes(table, [""], own_pid=1), [])

    def test_lsof_return_code_rules(self):
        self.assertEqual(E2E.listeners_from_lsof(0, "p1\nn*:80\n", ""), {"*:80"})
        self.assertEqual(E2E.listeners_from_lsof(0, "", ""), set())
        self.assertEqual(E2E.listeners_from_lsof(1, "", ""), set())
        self.assertIsNone(E2E.listeners_from_lsof(1, "", "lsof: WARNING: something"))
        self.assertIsNone(E2E.listeners_from_lsof(1, "p1\nn*:80\n", ""))
        self.assertIsNone(E2E.listeners_from_lsof(2, "", ""))

    def test_job_entries_of_a_missing_area_are_empty(self):
        self.assertEqual(E2E.job_entries(None), set())
        self.assertEqual(E2E.job_entries(Path(tempfile.gettempdir()) / "ww-no-such-dir"), set())

    def test_cleanup_is_in_a_finally_block_and_proven_afterwards(self):
        source = (ROOT / "scripts/macos-tree-e2e.py").read_text(encoding="utf-8")
        main = source[source.index("def main()"):]
        self.assertLess(main.index("    try:"), main.index("    finally:"))
        finally_part = main[main.index("    finally:"):]
        for fragment in ("withdraw_network_hosts(ww, env, config_home", "remove_command(ww)",
                         "shutil.rmtree(workspace", "shutil.rmtree(scratch", "own_processes(",
                         "job_entries(temp_dir) - jobs_before", "after - listeners_before"):
            self.assertIn(fragment, finally_part)
        # The withdrawal and its proof come before `ww sandbox remove`.
        self.assertLess(finally_part.index("withdraw_network_hosts("), finally_part.index("remove_command(ww)"))
        self.assertIn('outcome.get("network_hosts_gone", True)', source)
        # No saved per-folder approvals and no `--project` route any more.
        for fragment in ("grants_files", "net-v2", "no_saved_grants", "grants_revoked", '"--project"',
                         '"--session"'):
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
