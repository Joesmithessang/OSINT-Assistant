import json
from tests.test_web import WebTests


class FindingsRevisionTests(WebTests):
    def test_edit_remove_and_attachment_preservation(self):
        status,body = self.request('/api/collect',dict(indicator='8.8.8.8',mode='mock',sources=['rdap'],manual_sources=['abuseipdb'],event_ref='EDIT-TEST'))
        self.assertEqual(status,200,body)
        case = json.loads(body)['report']['case_id']
        record = dict(observation='',source='abuseipdb',indicator='8.8.8.8',observed_at='2026-12-05T12:00:00Z',report_url='https://www.abuseipdb.com/check/8.8.8.8',fields={'report_text':'Abuse Confidence Score\n3%\n1 report\n1 reporter · latest 1 week ago'})
        png = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a0xkAAAAASUVORK5CYII='
        status,body = self.request('/api/manual',dict(case_id=case,record=record,png=png))
        self.assertEqual(status,200,body)
        saved = json.loads(body)['report']; first = saved['case_id']; screenshot = saved['manual_evidence'][0]['screenshot']
        record['field_overrides'] = {'totalReports':99}
        status,body = self.request('/api/manual',dict(case_id=first,record=record,edit_index=0))
        self.assertEqual(status,200,body)
        edited = json.loads(body); report = edited['report']; case = report['case_id']
        self.assertEqual(len(report['manual_evidence']),1)
        self.assertEqual(report['manual_evidence'][0]['fields']['totalReports'],99)
        self.assertEqual(report['manual_evidence'][0]['screenshot'],screenshot)
        self.assertEqual(self.request('/api/screenshot',dict(case_id=case,name=screenshot))[0],200)
        self.assertIn('Total Reports: 99',edited['triage_notes'])
        self.assertEqual(json.loads(self.request('/api/open',dict(case_id=first))[1])['report']['manual_evidence'][0]['fields']['totalReports'],99)
        self.assertEqual(case,first)
        self.assertEqual(self.request('/api/manual',dict(case_id=case,record=record,edit_index=-1))[0],400)
        self.assertEqual(self.request('/api/remove-finding',dict(case_id=case,source='rdap',manual_index=0))[0],400)
        status,body = self.request('/api/remove-finding',dict(case_id=case,source='abuseipdb',manual_index=0))
        self.assertEqual(status,200,body)
        removed = json.loads(body); self.assertEqual(removed['report']['manual_evidence'],[])
        self.assertNotIn('AbuseIPDB:',removed['triage_notes'])
        self.assertEqual(removed['report']['collection_plan']['manual_sources'],[])
        status,body = self.request('/api/remove-finding',dict(case_id=removed['report']['case_id'],source='rdap'))
        self.assertEqual(status,200,body)
        self.assertEqual(json.loads(body)['report']['sources']['rdap']['status'],'disabled')
        self.assertNotIn('Registration (RDAP):',json.loads(body)['triage_notes'])
        status,body = self.request('/api/event',dict(event_ref='EDIT-TEST'))
        self.assertEqual(status,200,body)
        self.assertNotIn('AbuseIPDB:',json.loads(body)['triage_notes'])

    def test_abuse_api_keeps_available_provider_fields(self):
        from osint.providers import abuse
        class Client:
            key = 'test-only'
            def __call__(self,*args,**kwargs):
                return {'data':dict(ipAddress='8.8.8.8',abuseConfidenceScore=0,totalReports=0,numDistinctUsers=0,domain='google.com',hostnames=['dns.google'],isWhitelisted=False)}
        findings,url = abuse(Client(),'ip','8.8.8.8')
        self.assertEqual(findings['hostnames'],['dns.google'])
        self.assertEqual(findings['domain'],'google.com')
        self.assertIs(findings['isWhitelisted'],False)
        self.assertEqual(findings['totalReports'],0)

    def test_note_reference_placement(self):
        from osint.outputs import provider_note_lines
        self.assertEqual(provider_note_lines('rdap',['Network: example','Registered organization: Example'],'https://rdap.example'),['Registration (RDAP): Network: example | Registered organization: Example | https://rdap.example'])
        self.assertEqual(provider_note_lines('abuseipdb',['Total Reports: 1','IP Details: ISP: Example'],'https://abuse.example'),['AbuseIPDB: Total Reports: 1','IP Details: ISP: Example | https://abuse.example'])
        self.assertEqual(provider_note_lines('urlscan',['Summary text','urlscan.io Verdict: No classification','Live information','Google Safe Browsing: No classification'],'https://scan.example'),['URLScan.io Verdict: No classification | https://scan.example','Summary text','Live information','Google Safe Browsing: No classification'])
