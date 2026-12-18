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


class OfflineSetupTests(unittest.TestCase):
    def bundle(self, root):
        (root / '.venv').mkdir()
        (root / 'wheelhouse').mkdir()
        name = 'example-1.0-py3-none-any.whl'
        (root / 'wheelhouse' / name).write_bytes(b'test wheel')
        (root / 'wheelhouse' / 'manifest.json').write_text(json.dumps({'wheels': [
            {'filename': name, 'sha256': hashlib.sha256(b'test wheel').hexdigest()}
        ]}), encoding='utf-8')
        return root / 'wheelhouse' / name

    def test_automatic_offline_install_has_no_index_or_dependencies(self):
        with tempfile.TemporaryDirectory(prefix='offline space ') as tmp:
            root = Path(tmp)
            self.bundle(root)
            with patch.object(bootstrap, 'ROOT', root), patch.object(bootstrap, 'environment_python', return_value=Path(__file__)), patch('bootstrap.subprocess.run') as run, patch('sys.argv', ['bootstrap.py', 'setup']):
                run.return_value.returncode = 0
                self.assertEqual(bootstrap.main(), 0)
                command = run.call_args_list[0].args[0]
                for flag in ('--no-index', '--no-deps', '--require-hashes', '--isolated'):
                    self.assertIn(flag, command)
                self.assertIn('file:///', (root / '.venv' / 'offline-requirements.txt').read_text())
                self.assertIn('check', run.call_args_list[1].args[0])

    def test_tampered_bundle_never_installs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.bundle(root).write_bytes(b'changed')
            with patch.object(bootstrap, 'ROOT', root), patch.object(bootstrap, 'environment_python', return_value=Path(__file__)), patch('bootstrap.subprocess.run') as run, patch('sys.argv', ['bootstrap.py', 'setup']), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(bootstrap.main(), 1)
                run.assert_not_called()

    def test_explicit_offline_missing_bundle_fails_before_creation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(bootstrap, 'ROOT', Path(tmp)), patch('sys.argv', ['bootstrap.py', 'setup', '--offline']), patch('bootstrap.venv.EnvBuilder') as builder, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                bootstrap.main()
            builder.assert_not_called()

    def test_manifest_cannot_reference_another_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.bundle(root)
            (root / 'wheelhouse' / 'manifest.json').write_text(json.dumps({'wheels': [{'filename': '../outside.whl', 'sha256': '0'*64}]}))
            with patch.object(bootstrap, 'ROOT', root), self.assertRaises(ValueError):
                bootstrap.offline_requirements()

    def test_source_package_excludes_private_and_dependency_folders(self):
        files = [path.relative_to(package_release.ROOT).as_posix() for path in package_release.source_files()]
        self.assertIn('Setup.cmd', files)
        self.assertIn('Start.cmd', files)
        self.assertIn('docs/OSINT-Assistant-Analyst-Guide.docx', files)
        self.assertIn('tools/build_offline_bundle.py', files)
        for name in files:
            self.assertFalse(name.startswith(('investigations/', 'local-data/', 'wheelhouse/', '.venv/', 'dist/')))
            self.assertFalse(name == '.env')
