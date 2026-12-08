import json
from pathlib import Path
import tempfile
import unittest
import zipfile
from unittest.mock import patch

import requests
from osint.engine import collect
from package_release import build
from tools.export_test_iocs import extract


class ReleaseToolsTests(unittest.TestCase):
    def test_inventory_deduplicates_lookup_inputs_without_related_findings(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'records'; root.mkdir()
            for index, value in enumerate(('IANA.ORG', 'iana.org', '8.8.8.8')):
                (root / f'{index}.json').write_text(json.dumps(dict(indicator=dict(value=value),
                    event_ref=f'CASE-{index}', sources={'related_ip':'1.1.1.1'})), encoding='utf-8')
            records = extract([root], Path(tmp) / 'inventory')
            self.assertEqual({r['indicator'] for r in records}, {'iana.org', '8.8.8.8'})
            self.assertEqual(len(list(root.glob('*.json'))), 3)

    def test_release_excludes_local_data_and_includes_extension_docs(self):
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(build(Path(tmp) / 'release.zip')) as archive:
                names = set(archive.namelist())
            self.assertIn('osint-assistant/docs/adding_sources.md', names)
            self.assertIn('osint-assistant/web/source_directory.js', names)
            self.assertIn('osint-assistant/.github/workflows/checks.yml', names)
            for name in names:
                self.assertFalse(set(Path(name).parts) & {'investigations','local-data','archive','.venv'})
                self.assertNotEqual(Path(name).name, '.env')

    def test_connection_error_is_actionable_and_has_no_request_details(self):
        with patch('requests.request', side_effect=requests.ConnectionError('private request details')):
            row = collect('rdap', 'domain', 'iana.org', 'live', ['rdap'], True)
        self.assertEqual(row['status'], 'request_failed')
        self.assertIn('Check your connection', row['error'])
        self.assertNotIn('private request details', row['error'])
