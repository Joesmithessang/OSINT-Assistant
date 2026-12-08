import json
import tempfile
import unittest
from osint.manual import template, vendor_ratio
from osint.evidence import parse_manual, export
from osint.outputs import triage_notes, evidence_csv
from osint.engine import run
from osint.cases import open_case
from osint.providers import vt
from web_app import inspect_indicator

INDICATORS={'domain':'iana.org','ip':'8.8.8.8','hash':'a'*64,'url':'https://example.com/review'}

def entry(kind, fields, **extra):
    data=dict(source='virustotal',indicator=INDICATORS[kind],observed_at='2026-11-15T12:00:00Z',observation='',report_url='https://www.virustotal.com/gui/search/test',template_version='1.3',fields=fields)
    data.update(extra)
    return parse_manual(json.dumps(data).encode(),INDICATORS[kind],['virustotal'])

class LeanVirusTotalTests(unittest.TestCase):
    def test_vendor_sentences_and_related_file_detections(self):
        self.assertEqual(vendor_ratio('1/92 security vendor flagged this IP address as malicious'),(1,92))
        related = 'At least 10 detected files communicating with this domain'
        for text in (related, '1/92 security vendor flagged this domain as malicious\n' + related):
            item = entry('domain',dict(last_analysis_at='1 day ago',vendors_analysis=text))
            report = run('iana.org',enable=[]); report['manual_evidence'] = [item]
            note = triage_notes(report)
            self.assertIn(related,note)
            self.assertNotIn('(10/',note)
            self.assertNotIn('None/None',note)
            if text != related: self.assertIn('(1/92)',note)

    def test_forms_and_required_validation(self):
        for kind,value in INDICATORS.items():
            with self.subTest(kind=kind):
                fields=template('virustotal',kind)
                self.assertEqual([f['key'] for f in fields if f.get('required')],['last_analysis_at','vendors_analysis'])
                if kind!='url':
                    self.assertEqual([f['key'] for f in fields],['last_analysis_at','vendors_analysis']+(['basic_properties'] if kind in ('ip','hash') else [])+['categories'])
                self.assertEqual(next(s for s in inspect_indicator(value)['sources'] if s['id']=='virustotal')['fields'],fields)
                for missing in ('last_analysis_at','vendors_analysis'):
                    data=dict(last_analysis_at='1 day ago',vendors_analysis='0/93');del data[missing]
                    with self.assertRaises(ValueError):entry(kind,data)
                self.assertEqual(entry(kind,{},review_status='unavailable',observation='Report unavailable')['fields']['last_analysis_at'],None)

    def test_manual_api_combined_and_roundtrip(self):
        for kind,value in INDICATORS.items():
            with self.subTest(kind=kind):
                fields=dict(last_analysis_at='1 day ago',vendors_analysis='6/93')
                if kind!='url':fields['categories']='Optional category evidence'
                if kind in ('ip','hash'):fields['basic_properties']='Optional basic properties evidence'
                item=entry(kind,fields,additional_data='Selected analyst context',include_additional_in_notes=True)
                for enabled in ([],['virustotal']):
                    report=run(value,enable=enabled);report['manual_evidence']=[item]
                    notes=triage_notes(report)
                    self.assertIn('Virus Total: (6/93) (Last Analysis Date: 1 day ago) | ',notes)
                    self.assertIn('Selected analyst context',notes)
                    self.assertNotIn('Optional category evidence',notes)
                    self.assertNotIn('Optional basic properties evidence',notes)
                    if enabled:self.assertNotIn('API evidence',notes)
                    if kind!='url':self.assertIn('Optional category evidence',evidence_csv([report]))
                    with tempfile.TemporaryDirectory() as root:
                        export(report,root);_,saved,_=open_case(root,report['case_id'])
                        self.assertEqual(saved['manual_evidence'][0]['fields'],item['fields'])

    def test_api_only_compact_and_unknown(self):
        for value in INDICATORS.values():
            report=run(value,enable=['virustotal']);notes=triage_notes(report)
            self.assertIn('Virus Total:',notes)
            self.assertNotIn('Community Score -',notes)
            report['sources']['virustotal']['findings']['last_analysis_stats']=None
            self.assertIn('Vendors Analysis: unavailable',triage_notes(report))

    def test_legacy_all_kinds_and_ratio_sentences(self):
        for kind in INDICATORS:
            old=entry(kind,dict(malicious=0,total_engines=90),template_version='1.1')
            self.assertEqual(old['template_version'],'1.1')
        for noun in ('URL','domain','IP address','file'):
            self.assertEqual(vendor_ratio('6/93 security vendors flagged this '+noun+' as malicious'),(6,93))

    def test_url_api_retains_tags(self):
        class Client:
            key='fake'
            def __call__(self,*args,**kwargs):
                return {'data':{'id':'a'*64,'type':'url','attributes':{'url':'https://example.com/','tags':['test-tag'],'last_analysis_stats':{'malicious':0,'suspicious':0,'undetected':1,'harmless':2}}}}
        fields,_=vt(Client(),'url','https://example.com/')
        self.assertEqual(fields['tags'],['test-tag'])

    def test_http_manual_forms_and_save_all_types(self):
        from tests import test_web
        web=test_web.WebTests();web.setUp()
        try:
            for kind,value in INDICATORS.items():
                status,data=web.request('/api/collect',dict(indicator=value,mode='mock',sources=[],manual_sources=['virustotal']))
                self.assertEqual(status,200);case=json.loads(data)['report']['case_id']
                payload=dict(source='virustotal',indicator=value,observed_at='2026-11-15T12:00:00Z',observation='',report_url='https://www.virustotal.com/gui/search/test',template_version='1.3',fields={})
                self.assertEqual(web.request('/api/manual',dict(case_id=case,record=payload))[0],400)
                payload['fields']=dict(last_analysis_at='1 day ago',vendors_analysis='0/93')
                status,data=web.request('/api/manual',dict(case_id=case,record=payload))
                self.assertEqual(status,200)
                self.assertIn('Virus Total: (0/93)',json.loads(data)['triage_notes'])
        finally:web.tearDown()
