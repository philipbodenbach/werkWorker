"""Exercise native build entrypoints and packaging with a disposable toolchain."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


@unittest.skipUnless(os.name == 'posix' and shutil.which('bash') and shutil.which('tar'),
                     'Unix build fixtures require POSIX bash and tar')
class NativeBuildTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='worker-build-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repo = self.root / 'repo with spaces'
        scripts = self.repo / 'scripts'
        scripts.mkdir(parents=True)
        for name in ('build-unix.sh', 'build-linux.sh', 'build-macos.sh', 'package-release.sh'):
            shutil.copy2(ROOT / 'scripts' / name, scripts / name)
        (self.repo / 'Cargo.toml').write_text('[package]\nversion = "1.2.3"\n')
        for name in ('README.md', 'LICENSE', 'NOTICE'):
            (self.repo / name).write_text(name + ' fixture\n')
        (self.repo / 'docs').mkdir()
        (self.repo / 'docs/cli.md').write_text('canonical reference\n')
        self.trace = self.root / 'trace.jsonl'
        mockbin = self.root / 'mockbin'
        mockbin.mkdir()
        stubs = {
            'uname': "import os, sys\nprint(os.environ['FAKE_OS'] if sys.argv[1] == '-s' else os.environ['FAKE_ARCH'])\n",
            'rustc': "import os\nprint('host: ' + os.environ['FAKE_RUST_HOST'])\n",
            'cc': "pass\n",
            'xcrun': "print('/fixture/clang')\n",
            'cargo': '''import json, os, sys
from pathlib import Path
with open(os.environ['BUILD_TRACE'], 'a') as trace:
    trace.write(json.dumps(['cargo', *sys.argv[1:]]) + '\\n')
if os.environ.get('CARGO_FAIL'):
    sys.exit(17)
build = Path(os.environ.get('CARGO_TARGET_DIR', 'target')) / os.environ['FAKE_RUST_HOST'] / 'release'
build.mkdir(parents=True, exist_ok=True)
names = ['werk-worker', 'ww']
if 'apple' in os.environ['FAKE_RUST_HOST'] and not os.environ.get('FAKE_NO_HELPER'):
    names.append('ww-macos-tree-supervisor')
for name in names:
    binary = build / name
    binary.write_text('#!/bin/sh\\necho "' + name + ' 1.2.3"\\n')
    if os.environ.get('FAKE_SEAM') == name:
        with open(binary, 'a') as handle:
            handle.write('# WW_TEST_TREE_TEMP_DIR\\n')
    binary.chmod(0o755)
''',
        }
        for name, source in stubs.items():
            executable = mockbin / name
            executable.write_text('#!/usr/bin/env python3\n' + source)
            executable.chmod(0o755)
        (scripts / 'generate-cli-reference.py').write_text('''import json, os, sys
from pathlib import Path
assert Path(sys.argv[1]).is_file()
output = Path(sys.argv[sys.argv.index('--output-dir') + 1])
assert output.resolve() != Path('docs').resolve()
with open(os.environ['BUILD_TRACE'], 'a') as trace:
    trace.write(json.dumps(['reference', str(output)]) + '\\n')
if os.environ.get('REFERENCE_FAIL'):
    sys.exit(23)
(output / 'cli.md').write_text('temporary reference')
''')
        self.env = dict(os.environ, PATH=str(mockbin) + os.pathsep + os.environ['PATH'],
                        BUILD_TRACE=str(self.trace), FAKE_OS='Linux', FAKE_ARCH='x86_64',
                        FAKE_RUST_HOST='x86_64-unknown-linux-gnu',
                        CARGO_TARGET_DIR=str(self.root / 'custom target with spaces'))
        self.archive = self.repo / 'releases/werkWorker-v1.2.3-linux-x86_64.tar.gz'

    def run_script(self, name, *args):
        return subprocess.run(['bash', str(self.repo / 'scripts' / name), *args],
                              cwd=self.root, env=self.env, text=True, capture_output=True)

    def events(self):
        return [json.loads(line) for line in self.trace.read_text().splitlines()]

    def test_linux_build_from_outside_checkout_uses_custom_target_and_cleans_reference(self):
        result = self.run_script('build-linux.sh')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.events()[0], ['cargo', 'build-linux'])
        self.assertFalse(Path(self.events()[1][1]).exists())
        for binary in ('werk-worker', 'ww'):
            self.assertTrue((Path(self.env['CARGO_TARGET_DIR']) /
                             self.env['FAKE_RUST_HOST'] / 'release' / binary).is_file())
        self.assertEqual((self.repo / 'docs/cli.md').read_text(), 'canonical reference\n')
        self.assertFalse(self.archive.exists())

    def test_macos_uses_apple_silicon_build_and_validates_reference(self):
        self.env.update(FAKE_OS='Darwin', FAKE_ARCH='arm64', FAKE_RUST_HOST='aarch64-apple-darwin')
        result = self.run_script('build-macos.sh')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.events()[0], ['cargo', 'build-macos-apple-silicon'])
        self.assertFalse(Path(self.events()[1][1]).exists())

    def test_macos_build_needs_the_process_tree_helper(self):
        self.env.update(FAKE_OS='Darwin', FAKE_ARCH='arm64', FAKE_RUST_HOST='aarch64-apple-darwin')
        build = Path(self.env['CARGO_TARGET_DIR']) / 'aarch64-apple-darwin' / 'release'
        self.assertEqual(self.run_script('build-macos.sh').returncode, 0)
        self.assertTrue((build / 'ww-macos-tree-supervisor').is_file())
        (build / 'ww-macos-tree-supervisor').unlink()
        self.env['FAKE_NO_HELPER'] = '1'
        result = self.run_script('build-macos.sh')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('ww-macos-tree-supervisor', result.stderr)
        # Linux builds neither need nor look for it.
        self.env.update(FAKE_OS='Linux', FAKE_ARCH='x86_64', FAKE_RUST_HOST='x86_64-unknown-linux-gnu')
        self.assertEqual(self.run_script('build-linux.sh').returncode, 0)

    def test_macos_archive_carries_the_helper_with_mode_0755_and_linux_does_not(self):
        self.env.update(FAKE_OS='Darwin', FAKE_ARCH='arm64', FAKE_RUST_HOST='aarch64-apple-darwin')
        result = self.run_script('package-release.sh', 'macos')
        self.assertEqual(result.returncode, 0, result.stderr)
        archive = self.repo / 'releases/werkWorker-v1.2.3-macos-aarch64.tar.gz'
        with tarfile.open(archive) as package:
            self.assertEqual(set(package.getnames()), {'werk-worker', 'ww', 'ww-macos-tree-supervisor',
                                                       'README.md', 'LICENSE', 'NOTICE'})
            for name in ('werk-worker', 'ww', 'ww-macos-tree-supervisor'):
                member = package.getmember(name)
                self.assertTrue(member.isfile())
                self.assertEqual(member.mode, 0o755, name)
        self.assertEqual(self.run_script('package-release.sh', 'linux').returncode, 1)  # wrong host

    def test_a_binary_with_the_test_seam_fails_the_build(self):
        self.env.update(FAKE_OS='Darwin', FAKE_ARCH='arm64', FAKE_RUST_HOST='aarch64-apple-darwin')
        for name in ('werk-worker', 'ww', 'ww-macos-tree-supervisor'):
            with self.subTest(binary=name):
                self.env['FAKE_SEAM'] = name
                result = self.run_script('build-macos.sh')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('WW_TEST_TREE_TEMP_DIR', result.stderr)
                self.assertIn(name, result.stderr)
        del self.env['FAKE_SEAM']
        self.assertEqual(self.run_script('build-macos.sh').returncode, 0)

    def test_windows_build_script_checks_the_test_seam_in_every_binary(self):
        text = (ROOT / 'scripts/build-windows.ps1').read_text()
        self.assertIn('WW_TEST_TREE_TEMP_DIR', text)
        self.assertIn('[System.IO.File]::ReadAllBytes', text)
        self.assertIn('[System.Text.Encoding]::ASCII', text)
        # One call per executable loop: the two commands and the two helpers.
        self.assertEqual(text.count('Assert-NoTestSeam $BinaryPath'), 2)

    def test_wrong_host_stops_before_build(self):
        result = self.run_script('build-macos.sh')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('native host', result.stderr)
        self.assertFalse(self.trace.exists())

    def test_wrong_rust_toolchain_stops_before_build(self):
        self.env['FAKE_RUST_HOST'] = 'aarch64-unknown-linux-gnu'
        result = self.run_script('build-linux.sh')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('native x86_64-unknown-linux-gnu Rust toolchain', result.stderr)
        self.assertFalse(self.trace.exists())

    def test_failed_build_or_reference_preserves_existing_archive(self):
        self.archive.parent.mkdir()
        self.archive.write_bytes(b'old archive')
        for failure in ('CARGO_FAIL', 'REFERENCE_FAIL'):
            with self.subTest(failure=failure):
                self.env[failure] = '1'
                result = self.run_script('package-release.sh', 'linux')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.archive.read_bytes(), b'old archive')
                del self.env[failure]
        self.assertFalse(Path(self.events()[-1][1]).exists())

    def test_package_calls_build_once_and_writes_archive_with_checksum(self):
        result = self.run_script('package-release.sh', 'linux')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([event[0] for event in self.events()], ['cargo', 'reference'])
        with tarfile.open(self.archive) as archive:
            self.assertEqual(set(archive.getnames()), {'werk-worker', 'ww', 'README.md', 'LICENSE', 'NOTICE'})
        digest = hashlib.sha256(self.archive.read_bytes()).hexdigest()
        self.assertEqual(Path(str(self.archive) + '.sha256').read_text().split(), [digest, self.archive.name])


POWERSHELL = shutil.which('pwsh') or (shutil.which('powershell.exe') if os.name == 'nt' else None)


@unittest.skipUnless(POWERSHELL, 'PowerShell parser is unavailable')
class WindowsBuildSyntaxTests(unittest.TestCase):
    def test_windows_build_and_package_scripts_parse(self):
        for name in ('build-windows.ps1', 'package-release.ps1', 'install.ps1'):
            with self.subTest(script=name):
                env = dict(os.environ, WORKER_PS_SCRIPT=str(ROOT / 'scripts' / name))
                result = subprocess.run([POWERSHELL, '-NoProfile', '-Command',
                    '$parseErrors = $null; $parseTokens = $null; '
                    '[System.Management.Automation.Language.Parser]::ParseFile('
                    '$env:WORKER_PS_SCRIPT, [ref]$parseTokens, [ref]$parseErrors) | Out-Null; '
                    'if ($parseErrors.Count) { $parseErrors | Out-String | Write-Error; exit 1 }'],
                    env=env, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class InstallerSmokeTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='worker-smoke-script-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.version = runpy.run_path(str(ROOT / 'scripts/smoke-install.py'))['package_version']

    def test_version_is_taken_only_from_the_package_section(self):
        manifest = self.root / 'Cargo.toml'
        manifest.write_text('[workspace.package]\nversion = "9.9.9"\n'
                            '[package]\nname = "fixture"\nversion = "1.2.3"\n'
                            '[dependencies]\nversion = "8.8.8"\n')
        self.assertEqual(self.version(manifest), '1.2.3')
        for content in ('[package]\nname = "fixture"\n[dependencies]\nversion = "1.2.3"\n',
                        '[package]\nversion = "1.2.3"\nversion = "2.3.4"\n',
                        '[package]\nversion = "1.2.3-preview"\n'):
            manifest.write_text(content)
            with self.assertRaises(ValueError):
                self.version(manifest)

    def test_retained_installation_refuses_existing_directory(self):
        archive = self.root / 'not-opened.zip'
        archive.write_bytes(b'not used because the destination already exists')
        destination = self.root / 'existing'
        destination.mkdir()
        marker = destination / 'session.sqlite'
        marker.write_bytes(b'preserve existing data')
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/smoke-install.py'),
                                 str(archive), '--retain', str(destination)],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('FileExistsError', result.stderr)
        self.assertEqual(marker.read_bytes(), b'preserve existing data')
        self.assertEqual(list(destination.iterdir()), [marker])


if __name__ == '__main__':
    unittest.main()
