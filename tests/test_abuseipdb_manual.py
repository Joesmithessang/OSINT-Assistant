import json
import unittest
from osint.abuseipdb_manual import parse_report
from osint.evidence import parse_manual
from osint.engine import run
from osint.outputs import triage_notes, evidence_csv, source_lines

SAMPLE = '''**Neutral ActivityWhitelisted IP**
[Abuse Confidence Score](https://www.abuseipdb.com/faq.html#confidence "Confidence")
**0%Low Risk**
**506 reports**
172 reporters · latest 1 hour ago
8.8.8.8 is on our whitelist as **Google Public DNS**.
**ISP**
Google LLC
**Usage Type**
Content Delivery Network
**ASN**
[AS15169](https://www.abuseipdb.com/check/AS15169)
**Hostname(s)**
dns.google
**Domain Name**
google.com
**Country**
🇺🇸 United States of America
**City**
Mountain View, California
ISP, Usage Type, and Location provided by [IPInfo](https://www.abuseipdb.com/about#sponsors). Updated weekly.'''


class PasteTests(unittest.TestCase):
    def test_complete_card_and_exports(self):
        record = dict(source='abuseipdb', indicator='8.8.8.8', observed_at='2026-11-22T00:00:00Z',
                      observation='', report_url='https://www.abuseipdb.com/check/8.8.8.8', fields={'report_text':SAMPLE})
        saved = parse_manual(json.dumps(record).encode(),'8.8.8.8',['abuseipdb'])
        fields = saved['fields']
        for key, value in dict(abuseConfidenceScore=0,totalReports=506,numDistinctUsers=172,
                               lastReportedAt='1 hour ago',risk='Low Risk',activity='Neutral Activity',
                               isWhitelisted=True,whitelistName='Google Public DNS',asn='AS15169',
                               city='Mountain View, California',isp='Google LLC').items():
            self.assertEqual(fields[key],value,key)
        self.assertEqual(fields['parse_warnings'],[])
        self.assertEqual(fields['report_text'],SAMPLE)
        report = run('8.8.8.8',enable=[]); report['manual_evidence'] = [saved]
        note = triage_notes(report)
        for value in ('506','172','1 hour ago','Google Public DNS','Low Risk','AS15169'):
            self.assertIn(value,note)
        self.assertIn('report_text',evidence_csv([report]))
        self.assertNotIn('[manual #',note)
        manual_lines = source_lines('abuseipdb',fields,'2026-11-22T00:00:00Z',manual=True)
        self.assertTrue(manual_lines[-1].startswith('IP Details:'))
        self.assertNotIn('\n',manual_lines[-1])
        api_lines = source_lines('abuseipdb',fields,'2026-11-22T00:00:00Z')
        self.assertNotIn('manually inputted',' '.join(api_lines))
        self.assertEqual(saved['field_labels']['numDistinctUsers'],'Reporters')

    def test_plain_text_partial_and_conflicts(self):
        result = parse_report('Abuse Confidence Score\n0% Low Risk\n1,506 reports\n1 reporter · latest yesterday\nISP: Google LLC\nCity\nMountain View\nISP, Usage Type, and Location provided by IPInfo. Updated weekly.')
        self.assertEqual(result['fields']['totalReports'],1506)
        self.assertEqual(result['fields']['numDistinctUsers'],1)
        self.assertEqual(result['fields']['city'],'Mountain View')
        self.assertNotIn('isWhitelisted',result['fields'])
        result = parse_report('506 reports\n507 reports\nUnfamiliar text')
        self.assertNotIn('totalReports',result['fields'])
        self.assertTrue(result['warnings'])
        self.assertNotIn('abuseConfidenceScore',result['fields'])

    def test_critical_report_labels(self):
        result = parse_report('Recent Activity\nAbuse Confidence Score\n100%Critical\n5973 reports\n866 reporters · latest 2 hours ago')
        self.assertEqual(result['fields']['risk'],'Critical')
        self.assertEqual(result['fields']['activity'],'Recent Activity')
        self.assertEqual(result['fields']['abuseConfidenceScore'],100)

    def test_wrong_ip_and_invalid_score(self):
        with self.assertRaises(ValueError): parse_report(SAMPLE,'1.1.1.1')
        self.assertNotIn('abuseConfidenceScore',parse_report('Abuse Confidence Score\n101%')['fields'])
