import csv
import io
import json
import tempfile
import unittest
from pathlib import Path

from osint.engine import run
from osint.evidence import export, parse_manual
from osint.providers import REGISTRY
from osint.cases import open_case
from osint.outputs import evidence_csv, leaves, triage_notes, source_lines, defang
from osint.manual import validate_fields
from tests import test_web


class OutputTests(unittest.TestCase):
    def test_additional_data_is_opt_in_for_every_source(self):
        for source, provider in REGISTRY.items():
            indicator = {'ip':'8.8.8.8','domain':'iana.org','url':'https://iana.org/','hash':'a'*64}[provider.kinds[0]]
            report = run(indicator, enable=[])
            data = dict(source=source,indicator=indicator,observed_at=report['collection']['completed_at'],
                        observation='',report_url='https://example.org/report',additional_data='Unique additional analyst context')
            record = parse_manual(json.dumps(data).encode(),indicator,REGISTRY)
            report['manual_evidence'] = [record]
            self.assertIs(record['include_additional_in_notes'],False)
            self.assertNotIn(data['additional_data'],triage_notes(report))
            self.assertIn(data['additional_data'],evidence_csv([report]))
            record['include_additional_in_notes'] = True
            self.assertIn(data['additional_data'],triage_notes(report))
        for flag in ('false','true',0,1,None):
            with self.assertRaises(ValueError):
                parse_manual(json.dumps(dict(data,include_additional_in_notes=flag)).encode(),indicator,REGISTRY)

    def test_sample_format_ratio_categories_and_defanging(self):
        url = 'https://www.curtisint.com/product-support/'
        self.assertEqual(defang(url,'url'),'hxxps[:]//www[.]curtisint[.]com/product-support/')
        fields = validate_fields('virustotal','url',{'malicious':0,'total_engines':95,'last_analysis_at':'7 months ago'})
        note = source_lines('virustotal',fields,'2026-11-11T00:00:00Z',manual=True)[0]
        self.assertIn('(0/95)',note)
        self.assertIn('Last Analysis Date - 7 months ago (as displayed)',note)
        self.assertIn('Suspicious - unavailable',note)
        with self.assertRaises(ValueError): validate_fields('urlvoid','url',{'detections':5,'engines_count':4})
        self.assertIn('Risk Level; Low-Risk',source_lines('paloalto',{'categories':'Shopping','risk_level':'Low-Risk'},'',manual=True)[0])

    def test_urlscan_no_classification_and_live_information_are_distinct(self):
        fields = dict(verdict='No classification',contacted_ips=11,contacted_countries=1,
            contacted_domains=10,http_transactions=64,ip='67.208.44.116',tls_issuer='YR2',
            tls_valid_from='2026-10-02',tls_validity='3mo',scan_count=2,
            google_safe_browsing='No classification',current_dns_a='67.208.44.116')
        text = '\n'.join(source_lines('urlscan',fields,'2026-11-11T00:00:00Z',manual=True))
        for phrase in ('urlscan.io Verdict: No classification','11 IPs in 1 countries across 10 domains to perform 64 HTTP transactions',
                       'Issued by YR2','Times scanned on URLScan (as displayed): 2','Live information (manually observed)'):
            self.assertIn(phrase,text)
        report = run('iana.org',enable=['urlscan'])
        f = report['sources']['urlscan']['findings']
        f['recent_scans'][0]['verdicts'] = {'overall':{'malicious':False}}
        text = '\n'.join(source_lines('urlscan',f,'2026-11-11T00:00:00Z'))
        self.assertIn('urlscan.io Verdict: Unavailable',text)
        self.assertNotIn('No classification',text)
        self.assertNotIn('Live information',text)
        self.assertNotIn('Existing search:',text)

    def test_concise_note_header_and_removed_metadata(self):
        report = run('iana.org',enable=['rdap'])
        report['event_ref'] = 'TEST06'
        note = triage_notes(report)
        self.assertTrue(note.startswith('Domain Analysis: iana[.]org\n'))
        for removed in ('Domain Information:', 'Case / event:', 'Collected:', 'Observed:',
                        'do not establish a benign disposition', 'Evidence: evidence.json', '| Template', '[API;', 'API evidence |', 'Retrieved:', 'Ratio denominator:'):
            self.assertNotIn(removed, note)

    def test_api_annotations_are_removed_for_all_sources(self):
        for indicator in ('iana.org','1.1.1.1','a'*64):
            report = run(indicator)
            notes = triage_notes(report)
            for annotation in ('[API;', 'API evidence |', 'Retrieved:', 'Ratio denominator:'):
                self.assertNotIn(annotation,notes)
            self.assertIn('queried_at',evidence_csv([report]))

    def test_readable_api_dates_and_unchanged_evidence(self):
        from osint.outputs import readable_api_date
        self.assertEqual(readable_api_date('2026-11-21T23:59:59.123-05:00'),'22 Nov 2026, 04:59 UTC')
        self.assertEqual(readable_api_date('1 day ago'),'1 day ago')
        self.assertEqual(readable_api_date('2026-11-22T12:00:00'),'2026-11-22T12:00:00')
        report = run('iana.org',enable=['virustotal','rdap','urlscan'])
        original = json.dumps(report,sort_keys=True)
        note = triage_notes(report)
        self.assertIn('14 Nov 2023, 22:13 UTC',note)
        self.assertIn('1 Jan 2020, 00:00 UTC',note)
        self.assertNotIn('Scan date:',note)
        self.assertEqual(json.dumps(report,sort_keys=True),original)

    def test_csv_preserves_every_leaf_and_type(self):
        report = run('iana.org',enable=['virustotal','urlscan'])
        report['extra'] = {'a/b~c':[None,False,0,-7,'=HYPERLINK("bad")','a,b\n"text"',[],{},'cafÃƒÆ’Ã†â€™Ãƒâ€ Ã¢â‚¬â„¢ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â©']}
        rows = list(csv.DictReader(io.StringIO(evidence_csv([report]))))
        recovered = {row['json_pointer']: json.loads(row['value_json']) for row in rows}
        self.assertEqual(recovered, dict(leaves(report)))
        self.assertEqual(len(rows),len(recovered))
        self.assertEqual(recovered['/extra/a~1b~0c/3'],-7)
        self.assertIs(recovered['/extra/a~1b~0c/1'],False)
        formula = next(row for row in rows if row['json_pointer']=='/extra/a~1b~0c/4')
        self.assertTrue(formula['value_json'].startswith('"'))
        self.assertFalse(formula['value_json'].startswith('='))

    def test_notes_keep_zero_unknown_manual_differences_and_sources(self):
        report = run('iana.org',enable=['virustotal'])
        f = report['sources']['virustotal']['findings']
        f.update(malicious=0,suspicious=None,reputation=-20)
        report['collection_plan'] = {'manual_sources':['virustotal','centralops']}
        report['manual_evidence'] = [dict(source='virustotal',indicator='iana.org',
            observed_at='2026-11-11T01:00:00Z',report_url='https://www.virustotal.com/gui/domain/iana.org',
            observation='Reviewed different report date.',fields={'malicious':2,'harmless':None},
            field_labels={'malicious':'Malicious','harmless':'Harmless'},review_status='recorded')]
        notes = triage_notes(report)
        self.assertEqual(notes,triage_notes(report))
        for text in ('malicious detections','Suspicious - unavailable','Virus Total: (0/22)','malicious detections: 2',
                     'API and manual #1 differ on malicious','CentralOps: Selected manual review',
                     'DEMO - SYNTHETIC EVIDENCE','https://www.virustotal.com/gui/domain/iana.org'):
            self.assertIn(text,notes)
        self.assertNotIn('Community Score - -20',notes)
        self.assertIn('-20',evidence_csv([report]))
        self.assertNotIn('Harmless: 0',notes)
        self.assertNotIn('Indicator is safe',notes)

    def test_manual_only_notes_and_failure_are_not_clean_verdicts(self):
        report = run('iana.org',enable=[])
        report['collection_plan'] = {'manual_sources':['centralops']}
        self.assertIn('No API sources queried',triage_notes(report))
        self.assertIn('Selected manual review has not been recorded',triage_notes(report))
        report = run('iana.org',enable=['urlscan'])
        report['sources']['urlscan']['findings']['recent_scans'] = []
        self.assertIn('Scan submitted; result not yet retrieved',triage_notes(report))
        report['sources']['urlscan'].update(status='authentication_failed',findings=None,error='HTTP 401')
        self.assertIn('HTTP 401',triage_notes(report))
        self.assertNotIn('[API;',triage_notes(report))
        self.assertIn('HTTP 401',triage_notes(report))

    def test_new_exports_are_hashed_and_use_current_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = run('iana.org',enable=['rdap'])
            folder = export(report,tmp)
            _,_,names = open_case(tmp,report['case_id'])
            self.assertTrue({'evidence.json','evidence.csv','triage_notes.txt','evidence_summary.json'} <= names)
            self.assertNotIn('evidence_handoff.json',names)
            (folder/'triage_notes.txt').write_text('changed',encoding='utf-8')
            with self.assertRaises(ValueError): open_case(tmp,report['case_id'])


class OutputWebTests(test_web.WebTests):
    def test_additional_data_survives_save_without_entering_notes(self):
        _, body = self.request('/api/collect',dict(indicator='iana.org',mode='mock',sources=[],manual_sources=['virustotal']))
        result = json.loads(body)
        record = dict(source='virustotal',indicator='iana.org',observed_at=result['report']['collection']['completed_at'],
                      observation='',report_url='https://www.virustotal.com/gui/domain/iana.org',
                      additional_data='Evidence-only detail',include_additional_in_notes=False)
        status, body = self.request('/api/manual',dict(case_id=result['report']['case_id'],record=record))
        self.assertEqual(status,200,body)
        saved = json.loads(body)
        self.assertNotIn('Evidence-only detail',saved['triage_notes'])
        self.assertEqual(saved['report']['manual_evidence'][0]['additional_data'],'Evidence-only detail')
        _, data = self.request('/api/download',dict(case_id=saved['report']['case_id'],name='evidence.csv'))
        self.assertIn(b'Evidence-only detail',data)
        record.update(additional_data='Include this context',include_additional_in_notes=True)
        status, body = self.request('/api/manual',dict(case_id=saved['report']['case_id'],record=record))
        self.assertEqual(status,200,body)
        saved = json.loads(body)
        self.assertIn('Include this context',saved['triage_notes'])
        self.assertNotIn('Evidence-only detail',saved['triage_notes'])

    def test_notes_preview_download_and_legacy_generation(self):
        status, data = self.request('/api/collect',dict(indicator='iana.org',mode='mock',sources=['virustotal']))
        self.assertEqual(status,200)
        result = json.loads(data)
        self.assertIn('Domain Analysis:',result['triage_notes'])
        case = result['report']['case_id']
        status, data = self.request('/api/download',dict(case_id=case,name='triage_notes.txt'))
        self.assertEqual(data.decode(),result['triage_notes'])
        # Simulate an earlier package without the newly generated artifacts.
        folder = Path(result['folder'])
        manifest = json.loads((folder/'manifest.json').read_text(encoding='utf-8'))
        removed = {'evidence.csv','triage_notes.txt','evidence_summary.json'}
        manifest['files'] = [entry for entry in manifest['files'] if entry['file'] not in removed]
        for name in removed: (folder/name).unlink()
        (folder/'manifest.json').write_text(json.dumps(manifest),encoding='utf-8')
        for name in removed:
            status, data = self.request('/api/download',dict(case_id=case,name=name))
            self.assertEqual(status,200,data)
            self.assertFalse((folder/name).exists())
        self.assertEqual(self.request('/api/download',dict(case_id=case,name='evidence.csv'),token=False)[0],403)


if __name__ == '__main__': unittest.main()

class RegistrationNoteTests(unittest.TestCase):
    def test_network_and_domain_registration_labels(self):
        for indicator,label,absent in [('8.8.8.8','Network registered','Domain created'),('iana.org','Domain created','Network registered')]:
            report=run(indicator,enable=['rdap'])
            report['sources']['rdap']['findings']['created_at']='2026-07-22T17:44:17Z'
            text=triage_notes(report)
            self.assertIn(label+': 22 Jul 2026, 17:44 UTC',text)
            self.assertNotIn(absent+':',text)

    def test_saved_note_preview_matches_download_across_template_changes(self):
        from unittest.mock import patch
        web=test_web.WebTests(); web.setUp()
        try:
            status,data=web.request('/api/collect',dict(indicator='iana.org',mode='mock',sources=['rdap']))
            self.assertEqual(status,200);result=json.loads(data);case=result['report']['case_id']
            with patch('web_app.triage_notes',return_value='A future template would change this note'):
                status,data=web.request('/api/open',dict(case_id=case))
                self.assertEqual(status,200)
                self.assertEqual(json.loads(data)['triage_notes'],result['triage_notes'])
            status,data=web.request('/api/download',dict(case_id=case,name='triage_notes.txt'))
            self.assertEqual(status,200)
            self.assertEqual(data.decode(),result['triage_notes'])
        finally:web.tearDown()


class SummaryRefinementTests(unittest.TestCase):
    def test_urlscan_summary_matches_provider_order_and_zero_counts(self):
        fields = {'recent_scans': [{'page': {'ip':'151.240.151.76', 'city':'Frankfurt am Main', 'country_name':'Germany', 'asnname':'DEDIK-IO DEDIK SERVICES LIMITED, GB', 'domain':'151.240.151.76'}, 'stats': {'uniqIPs':1, 'uniqCountries':1, 'uniqDomains':0}, 'http_transactions':2, 'verdicts':{'urlscan':{'malicious':False,'categories':[]}}}]}
        text = '\n'.join(source_lines('urlscan', fields, ''))
        self.assertIn('This website contacted 1 IPs in 1 countries across 0 domains to perform 2 HTTP transactions.', text)
        self.assertIn('The main IP is 151.240.151.76, located in Frankfurt am Main, Germany and belongs to DEDIK-IO DEDIK SERVICES LIMITED, GB. The main domain is 151.240.151.76.', text)
        self.assertTrue(text.endswith('urlscan.io Verdict: No classification'))
        self.assertNotIn('Google Safe Browsing', text)
        self.assertNotIn('times', text)

    def test_registration_notes_contacts_order_and_defanged_ranges(self):
        report = run('8.8.8.8',enable=['rdap','virustotal'])
        report['sources']['rdap']['findings'].update(start_address='8.8.8.0',end_address='8.8.8.255',registration_country='US',registered_entities=[{'organization':'Example Org'}],abuse_contacts=[{'abuse_email':['abuse@example.org']}])
        text = triage_notes(report)
        for value in ('Start IP: 8[.]8[.]8[.]0','End IP: 8[.]8[.]8[.]255','Registered organization: Example Org','Registration country: US','Published abuse contact: Email: abuse@example.org'):
            self.assertIn(value,text)
        self.assertLess(text.index('Registration (RDAP):'),text.index('Virus Total:'))
        text = '\n'.join(source_lines('rdap',{'start_address':'2001:4860::','end_address':'2001:4860::ffff'},''))
        self.assertIn('2001[:]4860[:][:]',text)

    def test_abuse_activity_trend(self):
        from osint.abuseipdb_manual import parse_report
        parsed = parse_report('Activity Trending Down\nAbuse Confidence Score\n3%\nCaution\n1 report\n1 reporter · latest 1 week ago')
        self.assertEqual(parsed['fields']['activity'],'Activity Trending Down')
        self.assertNotIn('isWhitelisted',parsed['fields'])


class NoteClarityTests(unittest.TestCase):
    def test_repeated_manual_sources_have_blank_line(self):
        from copy import deepcopy
        from tests.test_manual_edits import ManualEditTests
        helper = ManualEditTests()
        item = helper.parse(helper.record())
        report = run('8.8.8.8', enable=['abuseipdb'])
        report['manual_evidence'] = [item,deepcopy(item)]
        lines = triage_notes(report).splitlines()
        positions = [i for i,line in enumerate(lines) if line.startswith('AbuseIPDB:')]
        self.assertEqual(len(positions),3)
        for position in positions: self.assertEqual(lines[position-1],'')

    def test_urlscan_age_is_not_ip_or_scan_age_and_verdict_has_no_gap(self):
        for domain,age,expected in [('151.240.151.76',0,False),('151.240.151.76',100,False),('dns.google',0,False),('dns.google',25,True),('dns.google','25',False),(None,25,False),('dns.google',-1,False)]:
            with self.subTest(domain=domain,age=age):
                fields = {'recent_scans':[{'page':{'domain':domain,'ip':'8.8.8.8','domainAgeDays':age},'verdicts':{'urlscan':{'hasVerdicts':False}}}]}
                text = '\n'.join(source_lines('urlscan',fields,''))
                self.assertEqual('Domain age:' in text,expected)
                self.assertNotIn('\n\nurlscan.io Verdict:',text)
                self.assertNotIn('0 days old',text)

    def test_parser_layout_variants_and_unknown_section(self):
        from osint.abuseipdb_manual import parse_report
        for separator in ('\n','\r\n','\r'):
            for prefix in ('','- ','• '):
                text = separator.join(prefix+line for line in ['Abuse Confidence Score','3%','Caution','1 report','1 reporter · latest 1 week ago','City: Frankfurt','Unknown Property: keep this','Domain Name: example.org'])
                parsed = parse_report(text)
                self.assertEqual(parsed['fields']['city'],'Frankfurt')
                self.assertEqual(parsed['fields']['domain'],'example.org')
                self.assertEqual(parsed['fields']['totalReports'],1)
                self.assertTrue(any('Unmapped field: Unknown Property' in warning for warning in parsed['warnings']))
