import copy
import json
import unittest

from osint.evidence import parse_manual
from osint.engine import run
from osint.outputs import triage_notes, evidence_csv
from tests.test_abuseipdb_manual import SAMPLE


class ManualEditTests(unittest.TestCase):
    def record(self):
        return dict(source='abuseipdb',indicator='8.8.8.8',observed_at='2026-12-05T12:00:00Z',
                    observation='',report_url='https://www.abuseipdb.com/check/8.8.8.8',
                    fields={'report_text':SAMPLE})

    def parse(self, record):
        return parse_manual(json.dumps(record).encode(),'8.8.8.8',[record['source']])

    def test_corrections_keep_original_and_drive_notes(self):
        record = self.record()
        record['field_overrides'] = {'totalReports':600,'isWhitelisted':False,'city':None,'risk':'Reviewed label'}
        record['custom_fields'] = [dict(key='Analyst category',value='Requires review',include_in_notes=True),
                                   dict(key='Internal reference',value='Evidence-only text',include_in_notes=False)]
        saved = self.parse(record)
        self.assertEqual(saved['parsed_fields']['totalReports'],506)
        self.assertEqual(saved['fields']['totalReports'],600)
        self.assertIsNone(saved['fields']['city'])
        self.assertIs(saved['fields']['isWhitelisted'],False)
        self.assertEqual(saved['fields']['report_text'],SAMPLE)
        report = run('8.8.8.8',enable=[]); report['manual_evidence'] = [saved]
        note = triage_notes(report)
        self.assertIn('Total Reports: 600',note)
        self.assertIn('Analyst category: Requires review',note)
        self.assertNotIn('Evidence-only text',note)
        csv = evidence_csv([report])
        self.assertIn('parsed_fields',csv)
        self.assertIn('Evidence-only text',csv)

    def test_reject_invalid_corrections_and_duplicate_keys(self):
        for patch in [dict(field_overrides={'abuseConfidenceScore':101}),
                      dict(field_overrides={'totalReports':True}),
                      dict(field_overrides={'isWhitelisted':'false'}),
                      dict(field_overrides={'report_text':'altered'}),
                      dict(custom_fields=[dict(key='Reporters',value='2',include_in_notes=True)]),
                      dict(custom_fields=[dict(key='New',value='1',include_in_notes=False),dict(key='new',value='2',include_in_notes=False)]),
                      dict(custom_fields=[dict(key='Invalid',value='1',include_in_notes='yes')])]:
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                self.parse(dict(self.record(),**patch))

    def test_custom_fields_work_for_other_provider_without_mutating_api(self):
        record = self.record()
        record.update(source='paloalto',indicator='iana.org',report_url='https://urlfiltering.paloaltonetworks.com/',
                      fields={'categories':'Business'}, custom_fields=[dict(key='Analyst context',value='Sample',include_in_notes=True)])
        saved = parse_manual(json.dumps(record).encode(),'iana.org',['paloalto'])
        self.assertEqual(saved['custom_fields'][0]['value'],'Sample')
