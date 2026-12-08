import io
import json
import zipfile
from tests.test_web import WebTests
from osint.preferences import load, save, defaults


class PreferenceTests(WebTests):
    def case(self):
        status, raw = self.request('/api/collect', dict(indicator='iana.org', sources=[],
            manual_sources=['sucuri','urlvoid'], event_ref='PREF-QA'))
        self.assertEqual(status,200,raw)
        return json.loads(raw)['report']['case_id']

    def record(self, case, source, fields=None, outcome='recorded'):
        return self.request('/api/manual',dict(case_id=case,record=dict(source=source,
            indicator='iana.org',observed_at='2026-12-08T12:00:00Z',report_url='https://example.org/report',
            observation='',fields=fields or {},review_status=outcome)))

    def test_preferences_persist_and_apply_to_case_preview_and_export(self):
        case = self.case()
        self.assertEqual(self.record(case,'urlvoid',{'detections_counts':'0/36'})[0],200)
        self.assertEqual(self.record(case,'sucuri',{'malware':'A long observed explanation ' * 10})[0],200)
        auto = json.loads(self.request('/api/event',{'event_ref':'PREF-QA'})[1])['triage_notes']
        self.assertLess(auto.index('URLVoid:'),auto.index('SUCURI:'))
        settings = defaults(); settings['note_order']='custom'
        settings['source_order'].remove('sucuri'); settings['source_order'].insert(0,'sucuri')
        status, raw = self.request('/api/preferences/save',settings)
        self.assertEqual(status,200,raw)
        self.assertEqual(load(self.server.output),settings)
        custom = json.loads(self.request('/api/event',{'event_ref':'PREF-QA'})[1])['triage_notes']
        self.assertLess(custom.index('SUCURI:'),custom.index('URLVoid:'))
        with zipfile.ZipFile(io.BytesIO(self.request('/api/event-bundle',{'event_ref':'PREF-QA'})[1])) as bundle:
            self.assertEqual(bundle.read('case_triage_notes.txt').decode(),custom)
        invalid = dict(settings,source_order=['sucuri','sucuri'])
        self.assertEqual(self.request('/api/preferences/save',invalid)[0],400)
        self.assertEqual(load(self.server.output),settings)
        self.assertEqual(self.request('/api/preferences/save',settings,token=False)[0],403)

    def test_empty_review_outcomes_are_recorded_without_invented_verdict(self):
        case = self.case()
        for outcome, text in [('unavailable','Unable to review'),('no_results','No matching results')]:
            status, raw = self.record(case,'virustotal',outcome=outcome)
            self.assertEqual(status,200,raw)
            self.assertIn(text,json.loads(raw)['triage_notes'])
        self.assertEqual(self.record(case,'sucuri')[0],400)

    def test_rdap_stays_first_in_custom_order(self):
        from osint.engine import run
        from osint.outputs import triage_notes
        report = run('iana.org',enable=['rdap','virustotal'])
        settings=defaults(); settings.update(note_order='custom')
        settings['source_order'].remove('rdap');settings['source_order'].append('rdap')
        note=triage_notes(report,settings)
        self.assertLess(note.index('Registration (RDAP):'),note.index('Virus Total:'))
