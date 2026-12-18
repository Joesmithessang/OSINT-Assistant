import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import bootstrap
import package_release


class DistributionTests(unittest.TestCase):
    def bundle(self, root):
        (root / 'vendor').mkdir()
        path = root / 'vendor' / 'example.py'
        path.write_bytes(b'# example')
        (root / 'bundled-libraries.json').write_text(json.dumps({'files': {
            'vendor/example.py': hashlib.sha256(path.read_bytes()).hexdigest()}}))
        return path

    def test_bundle_runs_in_current_process_ignoring_old_venv(self):
        with patch('bootstrap.bundled_libraries', return_value=True), patch('bootstrap.launch', return_value=0) as launch, patch('bootstrap.subprocess.run') as child, patch('sys.argv', ['bootstrap.py', 'web', '--open-browser']):
            self.assertEqual(bootstrap.main(), 0)
            launch.assert_called_once_with('web', ['--open-browser'])
            child.assert_not_called()

    def test_corrupt_bundle_does_not_launch_or_download(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.bundle(root).write_bytes(b'changed')
            with patch.object(bootstrap, 'ROOT', root), patch('bootstrap.launch') as launch, patch('bootstrap.subprocess.run') as child, patch('sys.argv', ['bootstrap.py', 'web']), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(bootstrap.main(), 1)
                launch.assert_not_called()
                child.assert_not_called()

    def test_absent_manifest_is_not_treated_as_source_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'vendor').mkdir()
            with patch.object(bootstrap, 'ROOT', root), self.assertRaises(ValueError):
                bootstrap.bundled_libraries()

    def test_no_setup_for_distribution(self):
        with patch('bootstrap.bundled_libraries', return_value=True), patch('bootstrap.subprocess.run') as child, patch('bootstrap.venv.EnvBuilder') as create, patch('sys.argv', ['bootstrap.py', 'setup']), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(bootstrap.main(), 0)
            child.assert_not_called()
            create.assert_not_called()

    def test_release_source_allowlist(self):
        files = [p.relative_to(package_release.ROOT).as_posix() for p in package_release.source_files()]
        for name in ('Start.cmd', 'docs/OSINT-Assistant-Analyst-Guide.docx', 'tools/build_release.py', 'requirements-bundle.txt'):
            self.assertIn(name, files)
        self.assertNotIn('Setup.cmd', files)
        self.assertTrue(all(not p.startswith(('investigations/', '.venv/', 'vendor/', 'local-data/')) for p in files))
