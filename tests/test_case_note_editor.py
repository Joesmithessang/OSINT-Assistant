import io
import json
import zipfile
from tests.test_web import WebTests
from osint.providers import hybrid


class CaseNoteEditorTests(WebTests):
    def test_long_case_note_round_trip(self):
        self.request('/api/collect', dict(indicator='iana.org', mode='mock', sources=['rdap'], event_ref='LONG-NOTE'))
        state = json.loads(self.request('/api/event', {'event_ref':'LONG-NOTE'})[1])
        text = '#LONG-NOTE\n' + ('Analyst findings; reviewed.\n' * 1000)
        status, data = self.request('/api/case-notes/save', dict(event_ref='LONG-NOTE', text=text,
            note_token=state['note_token'], generated_digest=state['generated_digest']))
        self.assertEqual(status, 200, data)
        self.assertEqual(self.request('/api/case-notes', {'event_ref':'LONG-NOTE'})[1].decode(), text)

    def test_saved_note_exports_staleness_reset_and_conflicts(self):
        status, data = self.request('/api/collect', dict(indicator='iana.org', mode='mock', sources=['rdap'], event_ref='NOTE-QA'))
        self.assertEqual(status, 200)
        state = json.loads(self.request('/api/event', {'event_ref':'NOTE-QA'})[1])
        body = dict(event_ref='NOTE-QA', text='#NOTE-QA\nAnalyst note', note_token=state['note_token'], generated_digest=state['generated_digest'])
        status, data = self.request('/api/case-notes/save', body)
        self.assertEqual(status, 200, data)
        saved = json.loads(data)
        self.assertTrue(saved['note_edited'])
        self.assertFalse(saved['note_stale'])
        self.assertEqual(self.request('/api/case-notes/save', body)[0], 400)
        self.assertEqual(self.request('/api/case-notes', {'event_ref':'NOTE-QA'})[1].decode(), body['text'])
        bundle = self.request('/api/event-bundle', {'event_ref':'NOTE-QA'})[1]
        with zipfile.ZipFile(io.BytesIO(bundle)) as archive:
            self.assertEqual(archive.read('case_triage_notes.txt').decode(), body['text'])
        self.request('/api/collect', dict(indicator='example.org', mode='mock', sources=['rdap'], event_ref='NOTE-QA'))
        newer = json.loads(self.request('/api/event', {'event_ref':'NOTE-QA'})[1])
        self.assertTrue(newer['note_stale'])
        self.assertEqual(newer['triage_notes'], body['text'])
        status, data = self.request('/api/case-notes/reset', dict(event_ref='NOTE-QA', note_token=newer['note_token'], generated_digest=newer['generated_digest']))
        self.assertEqual(status, 200, data)
        self.assertFalse(json.loads(data)['note_edited'])
        self.assertIn('example[.]org', json.loads(data)['triage_notes'])
        self.assertEqual(self.request('/api/case-notes/save', body, token=False)[0], 403)

    def test_hybrid_uses_canonical_host(self):
        calls = []
        def client(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return {'sha256s':['a'*64], 'reports':[{'id':'example', 'verdict':'malicious', 'state':'SUCCESS'}]}
        client.key = 'test-key'
        findings, link = hybrid(client, 'hash', 'a'*64)
        self.assertEqual(calls[0][1], 'https://hybrid-analysis.com/api/v2/search/hash')
        self.assertEqual(calls[0][0], 'GET')
        self.assertEqual(calls[0][2]['params'], {'hash':'a'*64})
        self.assertTrue(link.startswith('https://hybrid-analysis.com/sample/'))
