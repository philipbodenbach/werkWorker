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
                         "python3 scripts/linux-tree-e2e.py"):
            self.assertIn(fragment, STEP)

    def test_the_wait_for_the_bus_is_bounded(self):
        self.assertIn("seq 1 60", STEP)


if __name__ == "__main__":
    unittest.main()
