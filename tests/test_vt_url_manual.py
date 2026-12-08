import csv
import io
import json
import tempfile
import unittest
from osint.manual import template, vendor_ratio
from osint.evidence import parse_manual, export
from osint.engine import run
from osint.outputs import triage_notes, evidence_csv
from osint.cases import open_case
from web_app import inspect_indicator

URL = 'https://example.com/review'
LINK = 'https://www.virustotal.com/gui/url/581c8db22119752cb68d897ed9f8c6fa46834cd373de9aa35aae85f32527953c/gti-summary'

def record(fields=None, **extra):
    value = dict(source='virustotal', indicator=URL, observed_at='2026-11-15T12:00:00Z',
                 observation='', report_url=LINK, template_version='1.2',
                 fields=fields if fields is not None else dict(last_analysis_at='1 day ago', vendors_analysis='6/93 security vendors flagged this URL as malicious'))
    value.update(extra)
    return parse_manual(json.dumps(value).encode(), URL, ['virustotal'])

class VirusTotalURLTests(unittest.TestCase):
    def test_form_labels_and_required_fields(self):
        fields = template('virustotal','url')
        self.assertEqual([f['label'] for f in fields], ['Last Analysis Date','Vendors Analysis','Final URL','Domain','Serving IP','Current Status Code','Category','Tags'])
        self.assertEqual([f['key'] for f in fields if f.get('required')], ['last_analysis_at','vendors_analysis'])
        self.assertTrue(all(f.get('hint') for f in fields))
        exposed = next(s for s in inspect_indicator(URL)['sources'] if s['id']=='virustotal')
        self.assertEqual(exposed['fields'],fields)
        self.assertIn('registrar',[f['key'] for f in template('virustotal','domain','1.1')])

    def test_required_and_ratio_validation(self):
        for fields in ({}, {'last_analysis_at':'1 day ago'}, {'vendors_analysis':'6/93'}, {'last_analysis_at':'-', 'vendors_analysis':'6/93'}):
            with self.subTest(fields=fields), self.assertRaises(ValueError): record(fields)
        for value in ('94/93','0/0','-1/93','six/93','6/93 garbage'):
            with self.subTest(value=value), self.assertRaises(ValueError): vendor_ratio(value)
        self.assertEqual(vendor_ratio('0/93'),(0,93))
        self.assertEqual(record()['fields']['vendors_analysis'],'6/93 security vendors flagged this URL as malicious')

    def test_unavailable_review_can_omit_required_findings(self):
        self.assertEqual(record({}, review_status='unavailable', observation='Unable to access report')['review_status'],'unavailable')

    def test_exact_note_and_all_optional_evidence_export(self):
        fields = dict(last_analysis_at='1 day ago', vendors_analysis='6/93', final_url='-', domain='apirequestaccess.com', serving_ip='151.240.151.76 GERMANY', current_status_code=404, category='Spam, Suspicious, Newly Registered (alphaMountain.ai)\nMalware Sites\nnewly registered websites', tags='-')
        item = record(fields)
        report = run(URL, enable=[])
        report['manual_evidence']=[item]
        notes = triage_notes(report)
        expected = 'Virus Total: (6/93) (Last Analysis Date: 1 day ago) | ' + LINK
        self.assertIn(expected, notes.splitlines())
        self.assertNotIn('Serving IP:',notes)
        rows = {r['json_pointer']:json.loads(r['value_json']) for r in csv.DictReader(io.StringIO(evidence_csv([report])))}
        for key,value in fields.items(): self.assertEqual(rows['/manual_evidence/0/fields/'+key],value)
        with tempfile.TemporaryDirectory() as root:
            folder = export(report,root)
            _,opened,_ = open_case(root,report['case_id'])
            self.assertEqual(opened['manual_evidence'][0]['fields'],fields)
            self.assertIn(expected, (folder/'triage_notes.txt').read_text(encoding='utf-8'))

    def test_legacy_import_and_mixed_saved_records(self):
        old = record({'malicious':0,'total_engines':95,'registrar':'Legacy registrar'}, template_version='1.1', observation='Legacy')
        self.assertEqual(old['template_version'],'1.1')
        report = run(URL,enable=[]); report['manual_evidence']=[old,record()]
        with tempfile.TemporaryDirectory() as root:
            export(report,root)
            _,opened,_=open_case(root,report['case_id'])
            text=triage_notes(opened)
            self.assertIn('Legacy registrar',text)
            self.assertIn('Virus Total: (6/93)',text)

    def test_api_manual_disagreement_is_retained(self):
        report=run(URL,enable=['virustotal']); report['manual_evidence']=[record()]
        report['sources']['virustotal']['findings']['malicious']=1
        self.assertIn('differ on malicious',triage_notes(report))

    def test_http_save_required_validation_and_reopen(self):
        from tests import test_web
        web = test_web.WebTests()
        web.setUp()
        try:
            status, data = web.request('/api/collect', dict(indicator=URL, mode='mock', sources=[], manual_sources=['virustotal'], event_ref='CASE-VT-URL'))
            self.assertEqual(status,200)
            case=json.loads(data)['report']['case_id']
            payload=dict(source='virustotal',indicator=URL,observed_at='2026-11-15T12:00:00Z',observation='',report_url=LINK,template_version='1.2',fields={})
            self.assertEqual(web.request('/api/manual',dict(case_id=case,record=payload))[0],400)
            payload['fields']=dict(last_analysis_at='1 day ago',vendors_analysis='6/93')
            status,data=web.request('/api/manual',dict(case_id=case,record=payload))
            self.assertEqual(status,200)
            saved=json.loads(data)
            expected='Virus Total: (6/93) (Last Analysis Date: 1 day ago) | '+LINK
            self.assertIn(expected,saved['triage_notes'].splitlines())
            status,data=web.request('/api/open',dict(case_id=saved['report']['case_id']))
            self.assertEqual(status,200)
            self.assertIn(expected,json.loads(data)['triage_notes'].splitlines())
        finally:
            web.tearDown()
