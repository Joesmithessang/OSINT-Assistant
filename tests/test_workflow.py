import base64
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from osint.brief import summarize
from osint.cases import archive, history, open_case
from osint.engine import run
from osint.evidence import export
from osint.indicators import identify
from osint.providers import urlscan
from package_release import build
from tests import test_web


class WorkflowTests(unittest.TestCase):
    def test_defanged_indicators(self):
        self.assertEqual(identify('hxxps://www.iana[.]org/a'), ('url','https://www.iana.org/a'))
        self.assertEqual(identify('8[.]8[.]8[.]8'), ('ip','8.8.8.8'))

    def test_scan_summary_contains_available_report_facts(self):
        from osint.urlscan_scan import normalize
        ident = '00000000-0000-4000-a000-000000000001'
        result = normalize({'task':{'uuid':ident},'page':{'ip':'8.8.4.4','domain':'dns.google','city':'Westfield','country':'US','umbrellaRank':824,'domainAgeDays':3106},'meta':{'processors':{'geoip':{'data':[{'ip':'8.8.4.4','geoip':{'country_name':'United States'}}]}}}},ident)
        for text in ('Westfield','United States','824','Domain age: 3,106 days (at scan time)'):
            self.assertIn(text,result['summary_text'])
        self.assertNotIn('Google Safe Browsing',result['summary_text'])

    def test_vt_domain_fields(self):
        report = run('iana.org',enable=['virustotal'])
        fields = report['sources']['virustotal']['findings']
        self.assertEqual(fields['last_dns_records'][0]['type'],'A')
        self.assertEqual(fields['last_https_certificate']['issuer']['O'],'Synthetic Example CA')

    def test_scan_retains_cross_domain_redirect(self):
        from osint.urlscan_scan import normalize
        ident = '00000000-0000-4000-a000-000000000001'
        result = normalize({'task':{'uuid':ident,'url':'https://contoso.com/'},'page':{'url':'https://www.microsoft.com/','domain':'www.microsoft.com'}},ident)
        self.assertEqual(result['task']['url'],'https://contoso.com/')
        self.assertEqual(result['page']['domain'],'www.microsoft.com')

    def test_all_vt_vendor_results_are_retained(self):
        from osint.providers import vt
        def client(*args, **kwargs):
            return {'data':{'attributes':{'last_analysis_stats':{'harmless':1,'undetected':1},
                'last_analysis_results':{'Vendor A':{'category':'harmless','result':'clean'},
                                         'Vendor B':{'category':'undetected','result':None}}}}}
        client.key = 'test'
        f, _ = vt(client,'domain','contoso.com')
        self.assertEqual(len(f['engine_results']),2)
        self.assertEqual(f['flagged_engines'],[])
        self.assertIsNone(f['engine_results'][1]['result'])

    def test_summary_preserves_gaps_and_false(self):
        report = run('iana.org',enable=['urlscan','virustotal'])
        report['sources']['urlscan']['findings']['recent_scans'][0]['page']['ip'] = None
        packet = summarize(report)
        messages = [x['message'] for x in packet['limitations']]
        self.assertTrue(any('older than 30 days' in x for x in messages))
        self.assertTrue(any('lacks: ip' in x for x in messages))
        self.assertIs(packet['sources'][1]['findings']['recent_scans'][0]['verdicts']['overall']['malicious'],False)

    def test_case_roundtrip_corruption_and_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run('iana.org',enable=['virustotal'])
            folder = export(report,tmp)
            _, reopened, names = open_case(tmp,report['case_id'])
            self.assertEqual(reopened,report)
            self.assertIn('evidence_summary.json',names)
            with zipfile.ZipFile(io.BytesIO(archive(folder,names))) as bundle:
                self.assertIn('manifest.json',bundle.namelist())
            self.assertEqual(len(history(tmp)['cases']),1)
            with self.assertRaises(ValueError): open_case(tmp,'../escape')
            (folder/'evidence.json').write_bytes(b'changed')
            with self.assertRaises(ValueError): open_case(tmp,report['case_id'])
            self.assertEqual(history(tmp)['skipped'],1)

    def test_release_has_runtime_not_secrets_or_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            with zipfile.ZipFile(build(Path(tmp)/'source.zip')) as package:
                names = package.namelist()
                self.assertIn('osint-assistant/bootstrap.py',names)
                self.assertIn('osint-assistant/osint/brief.py',names)
                self.assertIn('osint-assistant/tests/__init__.py',names)
                self.assertIn('osint-assistant/tests/test_evidence.py',names)
                self.assertFalse(any('/archive/' in p for p in names))
                self.assertFalse(any('/.venv/' in p or '/investigations/' in p or p.endswith('/.env') for p in names))


class CaseWebTests(test_web.WebTests):
    def test_attachment_provenance_transcript_and_duplicate_image(self):
        _, data = self.request('/api/collect',dict(indicator='iana.org',mode='mock',sources=['rdap']))
        original = json.loads(data)['report']['case_id']
        record = dict(source='centralops',indicator='iana.org',observed_at='2026-11-09T00:00:00Z',
                      report_url='https://centralops.net/',observation='Reviewed image',transcribed_text='Analyst typed this; not OCR.')
        png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0xkAAAAASUVORK5CYII='
        case = original
        for method in ('clipboard','drop'):
            status, data = self.request('/api/manual',dict(case_id=case,record=record,png=png,acquisition=method))
            self.assertEqual(status,200,data)
            report = json.loads(data)['report']; case = report['case_id']
            item = report['manual_evidence'][-1]
            self.assertEqual(item['attachment']['acquisition'],method)
            self.assertIsNone(item['attachment']['captured_at'])
            self.assertEqual(item['attachment']['attached_at'],item['imported_at'])
            self.assertEqual(item['transcribed_text'],record['transcribed_text'])
        self.assertEqual(self.request('/api/open',dict(case_id=case))[0],200)
        status, data = self.request('/api/screenshot',dict(case_id=case,name=item['screenshot']))
        self.assertEqual(status,200)
        self.assertEqual(data,base64.b64decode(png))
        self.assertEqual(self.request('/api/screenshot',dict(case_id=case,name='../web_app.py'))[0],400)
        self.assertEqual(self.request('/api/screenshot',dict(case_id=case,name=item['screenshot']),token=False)[0],403)
        self.assertEqual(self.request('/api/manual',dict(case_id=case,record=record,png=png,acquisition='automated'))[0],400)
        self.assertEqual(len(json.loads(self.request('/api/open',dict(case_id=original))[1])['report']['manual_evidence']),2)

    def test_png_dimension_limit(self):
        from osint.evidence import validate_screenshot
        import struct
        data = bytearray(base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0xkAAAAASUVORK5CYII='))
        data[16:24] = struct.pack('>II',10000,10000)
        with self.assertRaises(ValueError): validate_screenshot(data)

    def test_history_and_manual_versions(self):
        status, data = self.request('/api/collect',dict(indicator='iana.org',mode='mock',sources=['rdap']))
        first = json.loads(data)['report']['case_id']
        record = dict(source='centralops',indicator='iana.org',observed_at='2026-11-09T00:00:00Z',
                      report_url='https://centralops.net/',observation='Synthetic manual observation')
        png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0xkAAAAASUVORK5CYII='
        status, data = self.request('/api/manual',dict(case_id=first,record=record,png=png))
        self.assertEqual(status,200,data)
        second = json.loads(data)['report']
        self.assertNotIn('derived_from',second)
        self.assertEqual(second['case_id'],first)
        self.assertEqual(self.request('/api/open',dict(case_id=first))[0],200)
        self.assertEqual(len(json.loads(self.request('/api/history',{})[1])['cases']),1)
        status, data = self.request('/api/download',dict(case_id=second['case_id'],name='evidence.zip'))
        self.assertEqual(status,200)
        with zipfile.ZipFile(io.BytesIO(data)) as package:
            self.assertTrue(any(p.endswith('.png') and '/' not in p for p in package.namelist()))
        self.assertEqual(self.request('/api/manual',dict(case_id=first,record=dict(record,indicator='other.org')))[0],400)
        self.assertEqual(self.request('/api/manual',dict(case_id=first,record=record,png=base64.b64encode(b'bad').decode()))[0],400)
