import copy
import json
from unittest.mock import patch
from tests.test_web import WebTests
from osint.engine import run


class SavedSourceTests(WebTests):
    def start(self, indicator='iana.org'):
        status, raw = self.request('/api/collect', dict(indicator=indicator, event_ref='ADD-QA', sources=[], manual_sources=['virustotal']))
        self.assertEqual(status, 200, raw)
        return json.loads(raw)['report']

    def body(self, report, source='rdap', **extra):
        return dict(case_id=report['case_id'], source=source,
                    expected_updated_at=report.get('reviewed_at', report['collection']['completed_at']), **extra)

    def test_add_replace_failure_and_stale_request(self):
        report = self.start()
        record = dict(source='centralops', indicator='iana.org', observed_at='2026-12-07T12:00:00Z',
                      report_url='https://centralops.net/', observation='Retain this observation')
        status, raw = self.request('/api/manual', dict(case_id=report['case_id'],record=record))
        self.assertEqual(status,200,raw)
        report = json.loads(raw)['report']
        row = run('iana.org', enable=['rdap'])['sources']['rdap']
        row.update(status='success', requests=1)
        with patch('osint.workspace.collect', return_value=row) as collect:
            status, raw = self.request('/api/collect-source', self.body(report))
            self.assertEqual(status,200,raw)
            saved = json.loads(raw)['report']
            self.assertEqual(saved['case_id'],report['case_id'])
            self.assertEqual(saved['manual_evidence'],report['manual_evidence'])
            self.assertEqual(saved['summary']['sources_successful'],1)
            self.assertEqual(collect.call_args.args[:5],('rdap','domain','iana.org','live',['rdap']))
            self.assertEqual(self.request('/api/collect-source', self.body(report))[0],400)
            self.assertEqual(self.request('/api/collect-source', self.body(saved))[0],400)
            failure = copy.deepcopy(row); failure.update(findings=None,error='Rate limited',status='rate_limited')
            collect.return_value = failure
            self.assertEqual(self.request('/api/collect-source', self.body(saved,replace=True))[0],400)
            reopened = json.loads(self.request('/api/open', {'case_id':saved['case_id']})[1])['report']
            self.assertEqual(reopened,saved)

    def test_applicability_reserved_and_scan_visibility_before_network(self):
        report = self.start()
        with patch('osint.workspace.collect') as collect:
            for source in ('abuseipdb','bluecoat','bogus','urlscan'):
                self.assertEqual(self.request('/api/collect-source', self.body(report,source))[0],400)
            collect.assert_not_called()
        reserved = self.start('198.51.100.1')
        with patch('osint.workspace.collect') as collect:
            self.assertEqual(self.request('/api/collect-source',self.body(reserved))[0],400)
            collect.assert_not_called()

    def test_sources_directory_and_no_production_demo(self):
        self.server.allow_test_fixtures = False
        with patch('requests.request') as network:
            self.assertEqual(self.request('/api/collect',dict(indicator='iana.org',event_ref='CASE-1',mode='mock',sources=['rdap']))[0],400)
            self.start()
            status, raw = self.request('/api/sources',{})
            self.assertEqual(status,200)
            rows = json.loads(raw)['sources']
            self.assertEqual(len(rows),12)
            self.assertTrue(all('group' in row and 'description' in row for row in rows))
            network.assert_not_called()
