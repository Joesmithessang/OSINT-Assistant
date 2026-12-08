import json
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from osint.errors import Outcome
from osint.engine import run
from osint.urlscan_scan import options, scan, scan_target
from osint.manual import template, validate_fields
from osint.outputs import triage_notes, evidence_csv
from tests.test_web import WebTests

ID = '00000000-0000-4000-a000-000000000001'
DETAIL = json.loads((Path(__file__).parents[1] / 'osint/fixtures/urlscan_detail.json').read_text())


class ScanTests(unittest.TestCase):
    def client(self, responses):
        client = Mock(side_effect=responses)
        client.key, client.mock = 'synthetic', False
        return client

    @patch('osint.urlscan_scan.time.sleep')
    def test_submit_pending_then_complete(self, sleep):
        client = self.client([dict(uuid=ID, visibility='private'), Outcome('no_results','pending'), DETAIL])
        result, url = scan(client, 'domain', 'example.org', 'private')
        self.assertEqual(result['result_status'], 'complete')
        self.assertEqual(client.call_args_list[0].kwargs['json'], {'url':'https://example.org/', 'visibility':'private'})
        self.assertEqual([call.args[0] for call in client.call_args_list], ['POST','GET','GET'])
        self.assertTrue(url.endswith(ID + '/'))
        sleep.assert_any_call(10)

    @patch('osint.urlscan_scan.time.sleep')
    def test_pending_can_resume_without_post(self, sleep):
        client = self.client([dict(uuid=ID)] + [Outcome('no_results','pending') for _ in range(6)])
        result, _ = scan(client,'url','https://example.org/','unlisted')
        self.assertEqual(result['result_status'],'pending')
        resumed = self.client([DETAIL])
        result, _ = scan(resumed,'url','https://example.org/',None,result['submission'])
        self.assertEqual(result['result_status'],'complete')
        self.assertEqual([c.args[0] for c in resumed.call_args_list],['GET'])

    @patch('osint.urlscan_scan.time.sleep')
    def test_retrieval_failure_keeps_submission(self, sleep):
        client = self.client([dict(uuid=ID), Outcome('rate_limited','HTTP 429')])
        result, _ = scan(client,'domain','example.org','public')
        self.assertEqual(result['submission']['uuid'],ID)
        self.assertEqual(result['retrieval_error'],'rate_limited')

    def test_invalid_options_and_no_automatic_post_retry(self):
        for kind, value in [('ip',dict(action='search',visibility='private')), ('url',dict(action='scan'))]:
            with self.assertRaises(ValueError): options(value,kind,True)
        client = self.client([TimeoutError('network')])
        with self.assertRaises(TimeoutError): scan(client,'url','https://example.org/','private')
        self.assertEqual(client.call_count,1)

    def test_demo_exports_and_provider_labels(self):
        with patch('requests.request') as network:
            report = run('https://example.org/','mock',['urlscan'],urlscan_options={'action':'scan','visibility':'private'})
            network.assert_not_called()
        self.assertEqual(report['sources']['urlscan']['findings']['result_status'],'complete')
        self.assertNotIn('Existing search:',triage_notes(report))
        self.assertIn('submission',evidence_csv([report]))
        fields = {f['key']:f for f in template('urlscan','url')}
        self.assertEqual(list(fields), ['summary'])
        self.assertFalse(fields['summary'].get('required'))
        values = validate_fields('urlscan','url',{'summary':'Summary\nNo classification\nCurrent DNS A record: 8.8.4.4'})
        self.assertIn('Current DNS A record', values['summary'])

    def test_ip_scan_target_and_full_summary_notes(self):
        self.assertEqual(scan_target('ip','8.8.8.8'),'http://8.8.8.8/')
        self.assertEqual(scan_target('ip','2001:4860:4860::8888'),'http://[2001:4860:4860::8888]/')
        report = run('8.8.8.8',enable=['urlscan','virustotal'])
        summary = 'This website contacted 5 IPs.\nTLS certificate: WE2\n8.8.8.8 scanned 6 times\ndns.google scanned 1115 times\nurlscan.io Verdict: No classification\nLive information\nGoogle Safe Browsing: No classification\nCurrent DNS A record: 8.8.4.4\n' + 'Full summary ' * 100
        report['manual_evidence'] = [dict(source='urlscan', fields={'summary':summary}, report_url='https://urlscan.io/result/' + ID + '/', observed_at='2026-11-22T00:00:00Z', review_status='recorded',additional_data='Analyst comment',include_additional_in_notes=True)]
        note = triage_notes(report)
        for line in summary.strip().splitlines(): self.assertIn(line.replace('urlscan.io Verdict:', 'URLScan.io Verdict:'), note)
        self.assertLess(note.index('Virus Total:'),note.index('URLScan.io Verdict:'))
        self.assertEqual(sum(line.startswith('URLScan.io Verdict:') for line in note.splitlines()),1)
        self.assertIn('Analyst comment',note)
        self.assertIn('1115',evidence_csv([report]))



class ScanWebTests(WebTests):
    def test_scan_refresh_in_place_and_manual_only(self):
        body = dict(indicator='example.org',mode='mock',sources=['urlscan'],event_ref='SCAN-QA',urlscan_options={'action':'scan','visibility':'private'})
        status, data = self.request('/api/collect',body)
        self.assertEqual(status,200,data)
        report = json.loads(data)['report']
        status, data = self.request('/api/urlscan-result',{'case_id':report['case_id']})
        self.assertEqual(status,200,data)
        updated = json.loads(data)['report']
        self.assertEqual(updated['case_id'],report['case_id'])
        self.assertNotIn('derived_from', updated)
        self.assertEqual(updated['sources']['urlscan']['findings']['submission'],report['sources']['urlscan']['findings']['submission'])
        body.update(sources=[], manual_sources=['urlscan'],urlscan_options={'action':'scan'})
        with patch('requests.request') as network:
            status, data = self.request('/api/collect',body)
            self.assertEqual(status,200,data)
            network.assert_not_called()
        self.assertEqual(json.loads(data)['report']['sources']['urlscan']['status'],'disabled')
