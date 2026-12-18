import base64
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import unquote

import bootstrap
from osint.engine import run
from osint_assistant import main
from tests.test_osint import response


class IntegrationTests(unittest.TestCase):
    @patch.dict(os.environ, {'VT_API_KEY': 'test-key'}, clear=True)
    def test_vt_routes_and_details(self):
        for indicator, route, kind in [('8.8.8.8', 'ip_addresses', 'ip_address'),
                                       ('2001:4860:4860::8888', 'ip_addresses', 'ip_address'),
                                       ('iana.org', 'domains', 'domain'),
                                       ('https://iana.org/', 'urls', 'url'),
                                       ('a'*32, 'files', 'file'), ('b'*40, 'files', 'file'),
                                       ('c'*64, 'files', 'file')]:
            canonical = 'c'*64 if kind in ('file', 'url') else indicator
            attr = {'last_analysis_stats': {'malicious': 0, 'suspicious': 1},
                    'last_analysis_date': 1700000000,
                    'last_analysis_results': {'Example': {'category': 'suspicious', 'result': 'test'}},
                    'md5': 'a'*32, 'sha1': 'b'*40, 'sha256': 'c'*64}
            body = {'data': {'id': canonical, 'type': kind, 'attributes': attr}}
            with self.subTest(indicator=indicator), patch('requests.request', return_value=response(body)) as http:
                row = run(indicator, 'live', ['virustotal'])['sources']['virustotal']
                self.assertEqual(row['status'], 'success')
                self.assertEqual(http.call_count, 1)
                self.assertEqual(http.call_args.args[0], 'GET')
                self.assertIn('/' + route + '/', http.call_args.args[1])
                if kind == 'url':
                    self.assertTrue(http.call_args.args[1].endswith(base64.urlsafe_b64encode(indicator.encode()).decode().rstrip('=')))
                self.assertTrue(unquote(row['report_url']).endswith(canonical))
                self.assertEqual(row['findings']['malicious'], 0)
                self.assertIsNone(row['findings']['harmless'])
                self.assertEqual(row['findings']['flagged_engines'][0]['engine'], 'Example')
                self.assertEqual(row['findings']['last_analysis_at'], '2023-11-14T22:13:20+00:00')

    @patch.dict(os.environ, {'VT_API_KEY': 'test-key'}, clear=True)
    def test_vt_rejects_mismatches(self):
        for body in [
            {'id': 'other.org', 'attributes': {'reputation': 0}},
            {'id': 'iana.org', 'type': 'file', 'attributes': {'reputation': 0}},
            {'id': 'iana.org', 'attributes': {'last_analysis_stats': {'malicious': -1}}},
            {'id': 'iana.org', 'attributes': {'last_analysis_stats': {'malicious': True}}},
        ]:
            with patch('requests.request', return_value=response({'data': body})):
                self.assertEqual(run('iana.org', 'live', ['virustotal'])['sources']['virustotal']['status'], 'invalid_response')

    def test_machine_output_and_partial_exit(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True):
            for live, expected in [(False, 0), (True, 3)]:
                args = ['osint_assistant.py', 'iana.org', '--sources', 'virustotal', '--output', tmp,
                        '--case', 'CLI-QA', '--result-json', '--fail-on-incomplete'] + (['--live'] if live else [])
                output = io.StringIO()
                with patch.object(sys, 'argv', args), contextlib.redirect_stdout(output), patch('osint.engine.resolve', return_value=None), patch('requests.request') as http:
                    if not live: args[args.index('--sources')] = '--manual-sources'; args.remove('--fail-on-incomplete')
                    self.assertEqual(main(), expected)
                    http.assert_not_called()
                result = json.loads(output.getvalue())
                self.assertEqual(result['mode'], 'live')
                self.assertTrue(all(Path(p).is_absolute() and Path(p).exists() for p in result['artifacts'].values()))

    def test_launcher_from_unrelated_directory(self):
        with tempfile.TemporaryDirectory(prefix='SOC integration ') as tmp:
            process = subprocess.run([sys.executable, str(Path(bootstrap.__file__).resolve()), 'collect',
                                      'iana.org', '--manual-sources', 'virustotal', '--case', 'CLI-QA', '--result-json', '--output', tmp],
                                     cwd=tmp, capture_output=True, text=True)
            self.assertEqual(process.returncode, 0, process.stderr)
            result = json.loads(process.stdout)
            self.assertEqual(result['overall_status'], 'manual_pending')
            # Windows TEMP may use an 8.3 alias while exported paths use the full name.
            self.assertTrue(Path(result['artifacts']['evidence.json']).parent.parent.samefile(Path(tmp) / 'CLI-QA'))

    def test_launcher_forwards_help(self):
        with patch.object(sys, 'argv', ['bootstrap.py', 'collect', '--help']), patch('bootstrap.bundled_libraries', return_value=True), patch('bootstrap.launch', return_value=0) as command:
            self.assertEqual(bootstrap.main(), 0)
            self.assertIn('--help', command.call_args.args[1])
