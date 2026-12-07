"""Helpers of scripts/linux-tree-e2e.py and the Linux process-tree CI step."""

from pathlib import Path
import importlib.util
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("linux_tree_e2e", ROOT / "scripts/linux-tree-e2e.py")
E2E = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(E2E)
WORKFLOW = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
STEP = WORKFLOW.split("      - name: Test the Linux process-tree profile\n", 1)[1].split("\n      - name:", 1)[0]


class DefaultToolchain(unittest.TestCase):
    def tree(self, names, settings=None):
        home = Path(tempfile.mkdtemp(prefix="ww-e2e-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(home, ignore_errors=True))
        for name in names:
            (home / ".rustup/toolchains" / name).mkdir(parents=True)
        if settings is not None:
            (home / ".rustup/settings.toml").write_text(settings, encoding="utf-8")
        return home

    def test_setting_names_the_directory_or_its_channel_prefix(self):
        home = self.tree(["stable-x86_64-unknown-linux-gnu", "1.72.0-x86_64-unknown-linux-gnu"],
                         'version = "12"\ndefault_toolchain = "1.72.0"\n')
        self.assertEqual(E2E.default_toolchain(home=home).name, "1.72.0-x86_64-unknown-linux-gnu")
        exact = self.tree(["stable-x86_64-unknown-linux-gnu"],
                          'default_toolchain = "stable-x86_64-unknown-linux-gnu"\n')
        self.assertEqual(E2E.default_toolchain(home=exact).name, "stable-x86_64-unknown-linux-gnu")

    def test_without_a_setting_only_a_single_toolchain_is_a_proposal(self):
        self.assertIsNone(E2E.default_toolchain(home=self.tree(["a-x", "b-x"])))
        self.assertEqual(E2E.default_toolchain(home=self.tree(["a-x"])).name, "a-x")
        self.assertIsNone(E2E.default_toolchain(home=Path(tempfile.gettempdir()) / "ww-no-such-home"))

    def test_rustup_home_wins(self):
        other = self.tree(["only-x"])
        self.assertEqual(
            E2E.default_toolchain(rustup_home=other / ".rustup", home="/nonexistent").name, "only-x")


class Scenario(unittest.TestCase):
    def test_outside_paths_are_embedded_as_rust_string_literals(self):
        source = E2E.render_lib_rs(["/usr/x.txt", "/tmp/a b/\"q\""])
        self.assertIn('for path in ["/usr/x.txt", "/tmp/a b/\\"q\\""]', source)
        self.assertNotIn("OUTSIDE_PATHS", source)
        for marker in E2E.MARKERS[:-1]:
            self.assertIn(marker, source)

    def test_receipt_must_name_the_tree_backend_and_confirm_cleanup(self):
        good = {"backend": "bubblewrap-tree", "exit_class": "zero", "total_processes": 3,
                "cleanup_confirmed": True}
        self.assertTrue(E2E.receipt_ok(good))
        for change in ({"backend": "bubblewrap"}, {"exit_class": "nonzero"}, {"total_processes": 2},
                       {"total_processes": None}, {"cleanup_confirmed": False}):
            self.assertFalse(E2E.receipt_ok({**good, **change}), change)

    def test_tool_turns_and_object_walk(self):
        turn = E2E.tool_turn("process.run", {"argv": ["x"]})
        self.assertEqual(turn["deltas"][0]["name"], "process.run")
        nested = {"a": [{"call": {"name": "n"}, "result": 1}], "b": {"c": {}}}
        self.assertIn({"call": {"name": "n"}, "result": 1}, list(E2E.objects(nested)))


class NetworkMode(unittest.TestCase):
    def test_without_the_flag_the_run_stays_offline(self):
        args = E2E.parse_args([])
        self.assertFalse(args.network)
        self.assertEqual(E2E.cargo_argv(False)[:3], ["/opt/toolchain/bin/cargo", "test", "--offline"])
        self.assertNotIn("itoa", E2E.render_cargo_toml(False))
        self.assertNotIn("itoa", E2E.render_lib_rs(["/usr/x"], False))
        self.assertIs(E2E.markers(False), E2E.MARKERS)

    def test_the_flag_runs_cargo_online_with_one_pinned_crate(self):
        self.assertTrue(E2E.parse_args(["--network"]).network)
        argv = E2E.cargo_argv(True)
        self.assertEqual(argv[:2], ["/opt/toolchain/bin/cargo", "test"])
        self.assertNotIn("--offline", argv)
        self.assertEqual(argv[-3:], ["--", "--nocapture", "--test-threads=1"])
        self.assertIn('itoa = "=1.0.11"', E2E.render_cargo_toml(True))
        source = E2E.render_lib_rs(["/usr/x"], True)
        for marker in E2E.markers(True)[:-1]:
            self.assertIn(marker, source)
        self.assertIn("test result: ok. 5 passed; 0 failed;", E2E.markers(True))
        self.assertNotIn("test result: ok. 4 passed; 0 failed;", E2E.markers(True))

    def test_the_network_receipt_needs_a_counted_tunnel(self):
        good = {"backend": "bubblewrap-tree", "exit_class": "zero", "total_processes": 3,
                "cleanup_confirmed": True}
        self.assertTrue(E2E.receipt_ok(good))
        self.assertFalse(E2E.receipt_ok(good, network=True))
        for network in ({"allowed_connections": 0}, {"allowed_connections": None}, {}):
            self.assertFalse(E2E.receipt_ok({**good, "network": network}, network=True), network)
        self.assertTrue(E2E.receipt_ok({**good, "network": {"allowed_connections": 2}}, network=True))

    def test_net_commands_use_the_real_cli_flags_and_the_rust_hosts(self):
        command = E2E.net_command("/x/ww", "/w", "allow", "--preset", "rust", "--project", "--yes")
        self.assertEqual(command, ["/x/ww", "--workspace", "/w", "sandbox", "net", "allow",
                                   "--preset", "rust", "--project", "--yes"])
        self.assertEqual(E2E.NETWORK_HOSTS, ["index.crates.io", "static.crates.io", "crates.io"])

    def test_grants_are_looked_up_in_the_private_configuration_folder(self):
        home = Path(tempfile.mkdtemp(prefix="ww-e2e-test-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(home, ignore_errors=True))
        self.assertEqual(E2E.grants_files(home), [])
        folder = home / "werkworker" / "workspace-access"
        folder.mkdir(parents=True)
        (folder / "net-v2-abc.json").write_text("{}", encoding="utf-8")
        (folder / "other.json").write_text("{}", encoding="utf-8")
        self.assertEqual(E2E.grants_files(home), [str(folder / "net-v2-abc.json")])
        self.assertEqual(E2E.config_env(home)["XDG_CONFIG_HOME"], str(home))

    def test_the_revoke_runs_in_a_finally_block_and_is_proven_on_disk(self):
        source = (ROOT / "scripts/linux-tree-e2e.py").read_text(encoding="utf-8")
        main = source[source.index("def main()"):]
        self.assertLess(main.index("    try:"), main.index("    finally:"))
        finally_part = main[main.index("    finally:"):]
        for fragment in ("for host in NETWORK_HOSTS", '"revoke", host', "grants_files(config_home)",
                         '"grants_revoked"'):
            self.assertIn(fragment, finally_part)
        self.assertIn('outcome.get("grants_revoked", True)', source)


class LinuxCiStep(unittest.TestCase):
    def test_step_runs_only_on_linux_after_the_existing_sandbox_tests(self):
        self.assertIn("if: runner.os == 'Linux'", STEP)
        self.assertLess(WORKFLOW.index("name: Lint and test with real Linux sandbox"),
                        WORKFLOW.index("name: Test the Linux process-tree profile"))

    def test_step_prepares_a_user_session_and_requires_the_profile(self):
        for fragment in ('sudo loginctl enable-linger "$USER"', "/run/user/$uid/bus",
                         'export XDG_RUNTIME_DIR="/run/user/$uid"',
                         'REQUIRE_LINUX_TREE: "1"',
                         "cargo nextest run --locked --test linux_process_tree",
                         "python3 scripts/linux-tree-e2e.py --network"):
            self.assertIn(fragment, STEP)

    def test_library_tests_of_the_linux_modules_run_with_the_profile_required(self):
        # The gate, listener and filter tests live in the library and skip without the profile.
        self.assertIn("cargo nextest run --locked --lib --no-fail-fast", STEP)
        self.assertIn("test(/linux_tree|linux_netns|linux_seccomp/)", STEP)
        self.assertLess(STEP.index("--lib"), STEP.index("python3 scripts/linux-tree-e2e.py"))

    def test_the_e2e_runs_offline_first_and_then_online(self):
        lines = [line.strip() for line in STEP.splitlines()]
        self.assertEqual(lines.count("python3 scripts/linux-tree-e2e.py"), 1)
        self.assertLess(lines.index("python3 scripts/linux-tree-e2e.py"),
                        lines.index("python3 scripts/linux-tree-e2e.py --network"))

    def test_the_wait_for_the_bus_is_bounded(self):
        self.assertIn("seq 1 60", STEP)


if __name__ == "__main__":
    unittest.main()
