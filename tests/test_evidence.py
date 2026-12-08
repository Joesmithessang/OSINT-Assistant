import base64
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from osint.cases import open_case, screenshot_name
from osint.engine import run
from osint.evidence import export, load_cache, load_manual, note, read_screenshot
from tests.test_osint import FIXTURES, response


class PackageTests(unittest.TestCase):
    def test_scan_report_keeps_dates_and_gaps_visible(self):
        report = run('iana.org', enable=['urlscan'])
        scan = report['sources']['urlscan']['findings']['recent_scans'][0]
        scan.update(page={'url': 'http://iana.org/'}, stats={'dataLength': 0},
                    verdicts={'overall': {'malicious': False, 'score': 0}, 'engines': {'tags': ['x' * 700]}},
                    redirects=[], detail_error='rate_limited')
        scan['task']['time'] = '2026-03-14T15:47:51.627Z'
        second = {'task': {}, 'page': {}, 'verdicts': None, 'stats': None}
        report['sources']['urlscan']['findings']['recent_scans'].append(second)
        with tempfile.TemporaryDirectory() as tmp:
            folder = export(report, tmp)
            text = (folder / 'osint_report.txt').read_text()
        self.assertIn('2026-03-14T15:47:51.627Z', text)
        self.assertIn('Page title: unavailable', text)
        self.assertIn('IP: unavailable', text)
        self.assertIn('Provider overall malicious flag: false', text)
        self.assertIn('Provider overall malicious flag: unavailable', text)
        self.assertIn('Content bytes recorded: 0', text)
        self.assertIn('Content bytes recorded: unavailable', text)
        self.assertIn('Redirect chain: []', text)
        self.assertIn('rate_limited', text)
        self.assertEqual(text.count('  Existing scan'), 2)

    def test_urlscan_new_scan_ignores_cache(self):
        detail = json.loads((FIXTURES / 'urlscan_detail.json').read_text())
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'URLSCAN_API_KEY':'fixture-api-key'}), patch('time.sleep'):
            bodies = [{'uuid':detail['task']['uuid']}, detail]
            with patch('requests.request', side_effect=[response(body) for body in bodies]) as http:
                report = run('iana.org','live',['urlscan'],urlscan_options={'visibility':'private'})
                self.assertEqual([c.args[0] for c in http.call_args_list], ['POST','GET'])
            path = export(report,tmp) / 'evidence.json'
            cache = load_cache(path,'iana.org')
            with patch('requests.request', side_effect=[response(body) for body in bodies]) as http:
                report = run('iana.org','live',['urlscan'],cache,urlscan_options={'visibility':'private'})
                self.assertEqual(report['summary']['cache_hits'],0)
                self.assertEqual(http.call_count,2)
            with self.assertRaises(ValueError): load_cache(path,'other.org')
            path.write_bytes(path.read_bytes() + b' ')
            with self.assertRaises(ValueError): load_cache(path,'iana.org')

    @patch.dict(os.environ, {'APIVOID_API_KEY':'fixture-api-key'}, clear=True)
    def test_paid_check_requires_selection_and_no_replay(self):
        with patch('requests.request',return_value=response({},503)) as http:
            self.assertEqual(run('iana.org','live')['sources']['apivoid']['requests'],0)
            row = run('iana.org','live',['apivoid'])['sources']['apivoid']
            self.assertEqual(row['requests'],1)
            self.assertEqual(sum('api.apivoid.com' in call.args[1] for call in http.call_args_list),1)

    def test_manual_png(self):
        png = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0xkAAAAASUVORK5CYII=')
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'shot.png'
            path.write_bytes(png)
            self.assertEqual(read_screenshot(path),png)
            item = dict(source='bluecoat', indicator='fixture.example', observed_at='2026-01-01T00:00:00Z',
                        report_url='https://sitereview.symantec.com/', observation='synthetic')
            metadata = Path(tmp)/'manual.json'
            metadata.write_text(json.dumps(item))
            record = load_manual(metadata,item['indicator'],['bluecoat'])
            report = run(item['indicator'],enable=['bluecoat'])
            report['manual_evidence'].append(record)
            folder = export(report,tmp,[(record,png)])
            entry = json.loads((folder/'manifest.json').read_text())['files'][0]
            self.assertEqual(entry['sha256'],hashlib.sha256(png).hexdigest())
            self.assertEqual(entry['source'],'bluecoat')
            self.assertEqual((folder/entry['file']).read_bytes(),png)
            path.write_bytes(b'garbage')
            with self.assertRaises(ValueError):
                read_screenshot(path)

    @patch.dict(os.environ, {'VT_API_KEY':'fixture-api-key'}, clear=True)
    def test_reject_secret_in_manual_or_provider_result(self):
        report = run('fixture.example')
        report['manual_evidence'] = [{'observation':'fixture-api-key'}]
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            export(report,tmp)
        body = {'data':{'attributes':{'reputation':'fixture-api-key'}}}
        with patch('requests.request',return_value=response(body)):
            row = run('8.8.8.8','live',['virustotal'])['sources']['virustotal']
        self.assertEqual(row['status'],'invalid_response')
        self.assertNotIn('fixture-api-key',json.dumps(row))


class ScreenshotNamingTests(unittest.TestCase):
    png = base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0xkAAAAASUVORK5CYII=')

    def record(self, source='virustotal', name=None):
        record = dict(source=source, indicator='iana.org', observed_at='2026-01-01T00:00:00Z',
                      report_url='https://example.org/', observation='Synthetic screenshot')
        if name:
            record['screenshot'] = name
        return record

    def test_source_numbering_and_revision_preservation(self):
        records = [self.record(), self.record(), self.record('urlscan')]
        report = run('iana.org', enable=[])
        report['manual_evidence'] = records
        with tempfile.TemporaryDirectory() as tmp:
            export(report, tmp, [(r, self.png) for r in records])
            original_id = report['case_id']
            _, saved, names = open_case(tmp, original_id)
            expected = ['virustotal-001.png',
                        'virustotal-002.png', 'urlscan-001.png']
            self.assertEqual([r['screenshot'] for r in saved['manual_evidence']], expected)
            self.assertTrue(set(expected) <= names)
            self.assertFalse((Path(tmp) / original_id / 'screenshots').exists())
            revision = run('iana.org', enable=[])
            revision['derived_from'] = original_id
            revision['manual_evidence'] = saved['manual_evidence'] + [self.record()]
            export(revision, tmp, [(r, self.png) for r in revision['manual_evidence']])
            _, reopened, _ = open_case(tmp, revision['case_id'])
            self.assertEqual([r['screenshot'] for r in reopened['manual_evidence']],
                             expected + ['virustotal-003.png'])
            self.assertEqual(len(open_case(tmp, original_id)[1]['manual_evidence']), 3)

    def test_legacy_names_stay_readable(self):
        name = 'screenshots/virustotal-' + hashlib.sha256(self.png).hexdigest() + '.png'
        record = self.record(name=name)
        report = run('iana.org', enable=[])
        report['manual_evidence'] = [record]
        with tempfile.TemporaryDirectory() as tmp:
            export(report, tmp, [(record, self.png)])
            self.assertIn(name, open_case(tmp, report['case_id'])[2])
            self.assertEqual(record['screenshot'], name)

    def test_reject_unsafe_or_mismatched_paths_and_collisions(self):
        for name in ('../escape.png', 'screenshots/virustotal/../escape.png',
                     'screenshots/urlscan/virustotal-001.png'):
            self.assertFalse(screenshot_name(name))
        for name in ('../escape.png', 'urlscan-001.png'):
            with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
                export(run('iana.org', enable=[]), tmp, [(self.record(name=name), self.png)])
        name = 'virustotal-001.png'
        with tempfile.TemporaryDirectory() as tmp, self.assertRaisesRegex(ValueError, 'cannot share'):
            export(run('iana.org', enable=[]), tmp,
                   [(self.record(name=name), self.png), (self.record(name=name), self.png + b'different')])
