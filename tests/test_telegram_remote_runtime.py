import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from lab import telegram_remote as remote


class RuntimeTests(unittest.TestCase):
    def test_unit_and_restricted_client_use_isolated_python(self):
        self.assertIn('ExecStart=/opt/mobocloud-telegram/venv-crypto-50.0.0/bin/python ', remote.UNIT_TEXT)

    def test_builds_verified_runtime_once_with_scoped_venv_prerequisite(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / 'app' / 'bridge.py'
            app.parent.mkdir()
            app.write_text('previous service source')
            calls = []
            failed = False

            def run(args, **kwargs):
                nonlocal failed
                calls.append(args)
                if args[:3] == ['/usr/bin/python3', '-m', 'venv']:
                    if not failed:
                        failed = True
                        raise subprocess.CalledProcessError(1, args)
                    target = Path(args[-1]) / 'bin'
                    target.mkdir()
                    (target / 'python').write_text('fixture executable')
                return subprocess.CompletedProcess(args, 0)

            with patch.object(remote, 'APP', app), patch.object(remote, 'managed_directory', side_effect=lambda path, mode: path.mkdir(mode=mode, exist_ok=True)), patch.object(remote.subprocess, 'run', side_effect=run):
                runtime = remote.ensure_runtime()
                self.assertEqual(runtime, app.parent / 'venv-crypto-50.0.0' / 'bin' / 'python')
                self.assertTrue(runtime.exists())
                self.assertEqual(app.read_text(), 'previous service source')
                self.assertTrue(any(args[:2] == ['/usr/bin/apt-get', 'install'] and args[-1] == 'python3-venv' for args in calls))
                self.assertTrue(any('cryptography==50.0.0' in args and '--only-binary=:all:' in args for args in calls))
                self.assertFalse(any('systemctl' in str(args) or 'nginx' in str(args) for args in calls))
                calls.clear()
                self.assertEqual(remote.ensure_runtime(), runtime)
                self.assertEqual(len(calls), 1)  # Check import/version and round trip, no reinstall.

    def test_dependency_failure_preserves_existing_service_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = Path(tmp) / 'app' / 'bridge.py'
            app.parent.mkdir()
            app.write_text('previous source')
            with patch.object(remote, 'APP', app), patch.object(remote, 'managed_directory', side_effect=lambda path, mode: path.mkdir(mode=mode, exist_ok=True)), patch.object(remote.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, ['fixture'])):
                with self.assertRaises(remote.SetupError):
                    remote.ensure_runtime()
            self.assertEqual(app.read_text(), 'previous source')
            self.assertEqual(sorted(p.name for p in app.parent.iterdir()), ['bridge.py'])
