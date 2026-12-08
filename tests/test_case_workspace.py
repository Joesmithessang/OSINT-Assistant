import base64
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch
import zipfile

from tests import test_web
from osint.cases import event_ref, open_case
from osint.manual import report_link, validate_fields


class CaseWorkspaceTests(test_web.WebTests):
    def collect(self, indicator='iana.org', **kwargs):
        status, body = self.request('/api/collect', dict(indicator=indicator, mode='mock', sources=['rdap'],
            manual_sources=['virustotal','centralops'], event_ref='#12345', **kwargs))
        self.assertEqual(status, 200, body)
        return json.loads(body)

    def test_grouped_indicators_manual_fields_artifacts_and_case_packet(self):
        original = self.collect()
        second = self.collect('example.org')
        report = original['report']
        self.assertEqual(report['event_ref'], 'CASE-12345')
        self.assertEqual(Path(original['folder']).parent.name, 'CASE-12345')
        record = dict(source='virustotal', indicator='iana.org', observed_at='2026-11-11T10:00:00Z',
            observation='Reviewed provider detection tab.', report_url='https://www.virustotal.com/gui/domain/iana.org',
            fields={'malicious':0,'suspicious':2}, review_status='recorded')
        status, body = self.request('/api/manual', dict(case_id=report['case_id'], record=record,
            artifact=dict(name='provider-export.txt',data=base64.b64encode(b'Provider export fixture').decode())))
        self.assertEqual(status, 200, body)
        saved = json.loads(body)
        item = saved['report']['manual_evidence'][0]
        self.assertEqual(item['fields']['malicious'], 0)
        self.assertIsNone(item['fields']['harmless'])
        self.assertEqual(item['field_labels']['reputation'], 'Community Score')
        self.assertEqual(saved['summary']['pending_manual_sources'], ['centralops'])
        self.assertEqual(len(open_case(self.temp.name,report['case_id'])[1]['manual_evidence']), 1)
        artifact = item['artifacts'][0]
        status, body = self.request('/api/download',dict(case_id=saved['report']['case_id'],name=artifact['file']))
        self.assertEqual((status, body),(200,b'Provider export fixture'))
        status, body = self.request('/api/history',{})
        self.assertEqual(len(json.loads(body)['cases']),2)
        status, body = self.request('/api/event-bundle',dict(event_ref='CASE-12345'))
        self.assertEqual(status,200,body)
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            packet = json.loads(archive.read('case_evidence.json'))
            self.assertEqual(len(packet['collections']),2)
            ids = {row['case_id'] for row in packet['collections']}
            self.assertEqual(ids,{saved['report']['case_id'],second['report']['case_id']})
            self.assertIn(saved['report']['case_id']+'/'+artifact['file'], archive.namelist())
        # Further observations retain attachments and cannot silently discard them.
        status, body = self.request('/api/manual',dict(case_id=saved['report']['case_id'],record=record))
        self.assertEqual(status,200,body)
        _, _, names = open_case(self.temp.name,json.loads(body)['report']['case_id'])
        self.assertIn(artifact['file'],names)

    def test_ioc_labels_group_repeat_lookups_and_survive_revisions(self):
        original = self.collect()
        status, body = self.request('/api/event', {'event_ref':'CASE-12345'})
        self.assertEqual(status, 200)
        self.assertEqual([r['label'] for r in json.loads(body)['indicators']], ['IOC'])
        second = self.collect('example.org')
        repeated = self.collect('iana.org')
        record = dict(source='centralops', indicator='iana.org', observed_at='2026-11-11T10:00:00Z',
                      observation='Synthetic review', report_url='https://centralops.net/')
        status, body = self.request('/api/manual', dict(case_id=original['report']['case_id'], record=record))
        self.assertEqual(status, 200, body)
        revision = json.loads(body)['report']['case_id']
        status, body = self.request('/api/event', {'event_ref':'CASE-12345'})
        rows = json.loads(body)['indicators']
        self.assertEqual([r['label'] for r in rows], ['IOC-1', 'IOC-2'])
        self.assertEqual([r['indicator']['value'] for r in rows], ['iana.org', 'example.org'])
        self.assertEqual({r['case_id'] for r in rows[0]['collections']}, {revision, repeated['report']['case_id']})
        status, body = self.request('/api/event-bundle', {'event_ref':'CASE-12345'})
        self.assertEqual(status, 200)
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            packets = json.loads(archive.read('case_evidence.json'))['collections']
            self.assertEqual([p['ioc_label'] for p in packets], ['IOC-1', 'IOC-1', 'IOC-2'])
            self.assertIn(b'IOC-2\n', archive.read('case_triage_notes.txt'))
            self.assertIn(b'/ioc_label', archive.read('case_evidence.csv'))
        self.assertEqual(self.request('/api/event', {'event_ref':'../escape'})[0], 400)
        self.assertEqual(self.request('/api/event', {'event_ref':'CASE-OTHER'})[0], 200)
        self.assertEqual(json.loads(self.request('/api/event', {'event_ref':'CASE-OTHER'})[1])['indicators'], [])

    def test_active_sources_and_manual_website_findings(self):
        from web_app import inspect_indicator
        sources = {s['id']: s for s in inspect_indicator('iana.org')['sources']}
        self.assertNotIn('apivoid', sources)
        self.assertNotIn('ipvoid', sources)
        self.assertEqual(sources['urlvoid']['label'], 'URLVoid')
        for source in ('urlvoid', 'sucuri'):
            self.assertTrue(sources[source]['manual'])
            self.assertFalse(sources[source]['api'])
            self.assertTrue(sources[source]['applicable'])
        status, body = self.request('/api/collect', dict(indicator='iana.org', sources=[],
            manual_sources=['urlvoid','sucuri'], event_ref='CASE-WEB'))
        self.assertEqual(status, 200, body)
        case = json.loads(body)['report']['case_id']
        for source, fields in [('urlvoid', {'detections':1,'engines_count':36}), ('sucuri', {'malware':'No malware detected'})]:
            record = dict(source=source, indicator='iana.org', observed_at='2026-12-07T10:00:00Z', observation='Manual website review',
                report_url='https://www.urlvoid.com/' if source == 'urlvoid' else 'https://sitecheck.sucuri.net/', fields=fields)
            status, body = self.request('/api/manual', dict(case_id=case, record=record))
            self.assertEqual(status, 200, body)
        note = json.loads(body)['triage_notes']
        self.assertIn('URLVoid', note)
        self.assertIn('SUCURI', note)
        for retired in ('apivoid', 'ipvoid'):
            self.assertEqual(self.request('/api/collect', dict(indicator='iana.org', sources=[],
                manual_sources=[retired], event_ref='RETIRED'))[0], 400)

    def test_case_note_preview_download_and_bundle_match(self):
        self.collect()
        self.collect('example.org')
        status, body = self.request('/api/event', {'event_ref':'CASE-12345'})
        self.assertEqual(status,200)
        note = json.loads(body)['triage_notes']
        self.assertIn('IOC-1\nDomain Analysis: iana[.]org',note)
        self.assertIn('IOC-2\nDomain Analysis: example[.]org',note)
        self.assertEqual(note.count('Domain Analysis:'),2)
        status, body = self.request('/api/case-notes', {'event_ref':'CASE-12345'})
        self.assertEqual(status,200)
        self.assertEqual(body.decode(),note)
        status, body = self.request('/api/event-bundle', {'event_ref':'CASE-12345'})
        with zipfile.ZipFile(io.BytesIO(body)) as bundle:
            self.assertEqual(bundle.read('case_triage_notes.txt').decode(),note)

    def test_abuseipdb_pasted_details_are_parsed_and_retained(self):
        from osint.evidence import parse_manual
        from osint.outputs import triage_notes, evidence_csv
        from osint.engine import run
        block = 'ISP\nGoogle LLC\nUsage Type\nContent Delivery Network\nASN\nAS15169\nHostname(s)\ndns.google\nDomain Name\ngoogle.com\nCountry\nUnited States of America\nCity\nMountain View, California'
        record = dict(source='abuseipdb',indicator='8.8.8.8',observed_at='2026-11-21T12:00:00Z',
            report_url='https://www.abuseipdb.com/check/8.8.8.8',observation='',
            fields=dict(report_text='Abuse Confidence Score\n0%\n0 reports\n' + block))
        item = parse_manual(json.dumps(record).encode(),'8.8.8.8',['abuseipdb'])
        self.assertTrue(item['fields']['report_text'].endswith(block))
        for key, expected in [('isp','Google LLC'),('usageType','Content Delivery Network'),('asn','AS15169'),
                              ('hostnames','dns.google'),('domain','google.com'),('city','Mountain View, California')]:
            self.assertEqual(item['fields'][key],expected)
        report=run('8.8.8.8',enable=[]); report['manual_evidence']=[item]
        self.assertIn('AS15169',triage_notes(report))
        self.assertIn('report_text',evidence_csv([report]))
        from osint.manual import parse_ip_details
        self.assertEqual(parse_ip_details('ISP: Google LLC\nHostname(s): dns.google\nsecond.example\nCountry: ðŸ‡ºðŸ‡¸ United States')['hostnames'],'dns.google\nsecond.example')

    def test_single_ioc_case_note_has_no_label_and_blank_line_before_provider(self):
        status, body = self.request('/api/collect',dict(indicator='8.8.8.8',mode='mock',sources=['virustotal'],event_ref='TEST07'))
        self.assertEqual(status,200,body)
        status, body = self.request('/api/event',dict(event_ref='TEST07'))
        note = json.loads(body)['triage_notes']
        self.assertTrue(note.startswith('#TEST07\n\nIP Analysis: 8[.]8[.]8[.]8\n'))
        self.assertNotIn('IOC\n',note)
        self.assertIn('\n\nVirus Total:',note)
        self.assertIn('14 Nov 2023, 22:13 UTC',note)

    def test_manual_only_never_calls_provider_even_for_private_indicator(self):
        with patch('requests.request') as http:
            status, body = self.request('/api/collect',dict(indicator='10.0.0.1',mode='live',sources=[],
                manual_sources=['virustotal'],event_ref='SOC-PRIVATE'))
            self.assertEqual(status,200,body)
            self.assertEqual(json.loads(body)['report']['summary']['sources_queried'],0)
            http.assert_not_called()

    def test_reject_bad_case_before_collection_and_bad_fields(self):
        for value in ('../escape','C:\\escape','CON','COM1','bad/ref',''):
            with self.subTest(value=value), patch('web_app.run') as run:
                status, _ = self.request('/api/collect',dict(indicator='iana.org',mode='mock',sources=['rdap'],event_ref=value))
                self.assertEqual(status,400)
                run.assert_not_called()
        for fields in ({'malicious':-1},{'malicious':True},{'malicious':'2'},{'bogus':1}):
            with self.assertRaises(ValueError): validate_fields('virustotal','domain',fields)
        self.assertEqual(event_ref(' #0012345 '),'CASE-0012345')

    def test_manual_sources_are_separate_from_api_selection(self):
        with patch('requests.request') as http:
            result = self.collect()
            self.assertEqual(result['report']['sources']['virustotal']['status'],'disabled')
            self.assertEqual(result['summary']['pending_manual_sources'],['virustotal','centralops'])
            http.assert_not_called()
        status, data = self.request('/api/identify',{'indicator':'iana.org'})
        for source in json.loads(data)['sources']:
            self.assertTrue(source['fields'])
            if source['applicable']: self.assertTrue(source['link']['url'].startswith('https://'))
        link = report_link('urlscan','url','https://example.org/?q="a"&next=b#frag')
        from urllib.parse import unquote
        self.assertTrue(link['url'].startswith('https://urlscan.io/#'))
        self.assertEqual(unquote(link['url'].split('#', 1)[1]), 'https://example.org/?q="a"&next=b#frag')
        for kind, value in [('domain', 'example.org'), ('ip', '1.1.1.1')]:
            self.assertEqual(unquote(report_link('urlscan', kind, value)['url'].split('#',1)[1]), ('https://' if kind == 'domain' else 'http://') + value + '/')
        self.assertNotIn('"',link['url'])
        self.assertTrue(link['direct'])
        self.assertFalse(report_link('paloalto','domain','iana.org')['direct'])


if __name__ == '__main__':
    unittest.main()
