import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from osint.engine import SOURCES, run
from osint.indicators import eligible, identify
from osint.evidence import export, load_manual, note
from osint.indicators import subtype
from osint.providers import REGISTRY

FIXTURES = Path(__file__).resolve().parents[1] / 'osint' / 'fixtures'


def response(body, code=200):
    obj = MagicMock()
    obj.__enter__.return_value = obj
    obj.status_code = code
    obj.headers = {}
    obj.json.return_value = body
    return obj


class EvidenceTests(unittest.TestCase):
    def test_indicator_types(self):
        for value, expected in [('8.8.8.8', 'ipv4'), ('2001:4860::1', 'ipv6'), ('Example.org.', 'domain'),
                                ('https://example.org/a', 'url'), ('f'*32, 'md5'), ('a'*40, 'sha1'), ('0'*64, 'sha256')]:
            self.assertEqual(subtype(*identify(value)), expected)

    def test_invalid(self):
        for value in ['https://@a.com', 'https://127.1', 'https://a.com:99999', 'https://a.com\\@b.com',
                      'a..com', 'http://[::1]junk', 'https://x%2elocal', 'fe80::1%2', '../escape']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                identify(value)

    def test_external_block(self):
        for value in ['10.0.0.1', '224.1.1.1', 'ff02::1', 'https://localhost/x', 'https://foo.example.org./',
                      'foo.example.net', 'host.internal', '192.0.2.1']:
            self.assertFalse(eligible(*identify(value)))
        with patch('requests.request') as http:
            self.assertEqual(run('example.org', 'live')['sources']['urlscan']['status'], 'not_applicable')
            http.assert_not_called()

    def test_mock_and_selection(self):
        with patch('requests.request') as http:
            report = run('8.8.8.8')
            self.assertEqual(set(report['sources']), set(SOURCES))
            self.assertEqual(report['sources']['virustotal']['status'], 'mock')
            self.assertEqual(report['sources']['apivoid']['status'], 'not_applicable')
            self.assertIn('MOCK', note(report))
            self.assertTrue(all(x['status']=='disabled' for x in run('8.8.8.8', enable=[])['sources'].values()))
            http.assert_not_called()

    def test_http_contracts(self):
        cases = [('virustotal','8.8.8.8','virustotal'), ('abuseipdb','8.8.8.8','abuseipdb'),
                 ('apivoid','iana.org','apivoid'), ('apivoid','https://iana.org/','apivoid_url'),
                 ('hybridanalysis','a'*64,'hybridanalysis'),
                 ('anyrun','iana.org','anyrun')]
        for name, value, fixture in cases:
            body = json.loads((FIXTURES / (fixture+'.json')).read_text())
            if name == 'abuseipdb':
                body['data']['ipAddress'] = value
            with self.subTest(name=name), patch.dict(os.environ, {REGISTRY[name].keys[0]:'secret-test'}), patch('requests.request', return_value=response(body)) as http:
                row = run(value,'live',[name])['sources'][name]
                self.assertEqual(row['status'],'partial' if name == 'urlscan' else 'success')
                self.assertEqual(row['requests'],2 if name == 'urlscan' else 1)
                self.assertNotIn('secret-test',json.dumps(row))
                self.assertFalse(http.call_args.kwargs['allow_redirects'])
                if name == 'virustotal':
                    self.assertEqual(row['findings']['malicious'],2)
                if name == 'abuseipdb':
                    self.assertIsNone(row['findings']['isp'])
                    self.assertEqual(row['findings']['totalReports'],0)
                if name == 'apivoid':
                    self.assertEqual(row['credits'], 5 if fixture.endswith('_url') else 1)

    @patch.dict(os.environ, {'VT_API_KEY':'secret'}, clear=True)
    def test_failures(self):
        for code, expected in [(401,'authentication_failed'),(403,'access_denied'),(429,'rate_limited'),(404,'no_results'),
                               (302,'request_failed'),(200,'invalid_response')]:
            with patch('requests.request',return_value=response({},code)):
                self.assertEqual(run('8.8.8.8','live',['virustotal'])['sources']['virustotal']['status'],expected)
        with patch('requests.request', side_effect=requests.Timeout):
            self.assertEqual(run('8.8.8.8','live',['virustotal'])['sources']['virustotal']['status'],'timeout')

    @patch.dict(os.environ, {'URLSCAN_API_KEY':'secret'}, clear=True)
    def test_scan_submission_does_not_retry(self):
        with patch('time.sleep'), patch('requests.request',return_value=response({},503)) as http:
            r = run('iana.org','live',['urlscan'],urlscan_options={'visibility':'private'})
            self.assertEqual(r['sources']['urlscan']['status'],'request_failed')
            self.assertEqual(http.call_count,1)

    def test_manual_export(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'input.json'
            p.write_text(json.dumps(dict(source='bluecoat', indicator='example.org', observed_at='2026-01-01T00:00:00Z',
                                         report_url='https://sitereview.symantec.com/', observation='Synthetic observation')))
            with self.assertRaises(ValueError):
                load_manual(p,'example.com',SOURCES)
            r = run('example.org')
            r['manual_evidence'] = [load_manual(p,'example.org',SOURCES)]
            folder = export(r,tmp)
            self.assertEqual(folder.parent, Path(tmp))
            self.assertIn('Synthetic observation',(folder/'osint_report.txt').read_text())
            self.assertEqual(json.loads((folder/'evidence.json').read_text()),r)
            for item in json.loads((folder/'manifest.json').read_text())['files']:
                self.assertEqual(hashlib.sha256((folder/item['file']).read_bytes()).hexdigest(),item['sha256'])
            self.assertNotEqual(export(run('example.org'),tmp),folder)
