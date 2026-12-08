import json
import tempfile
import unittest

from osint.cases import open_case
from osint.engine import run
from osint.evidence import export, parse_manual
from osint.manual import template
from osint.outputs import evidence_csv, source_lines, triage_notes


class URLFilteringTests(unittest.TestCase):
    def test_approved_fields_and_exact_notes_survive_export(self):
        samples = [
            ('bluecoat', {'categories': 'Finance', 'last_reviewed': '> 7 days'},
             ['Current Categorization', 'Last Time Rated/Reviewed'],
             'Symantec Bluecoat: Categorization; Finance | Last Time Rated/Reviewed; > 7 days'),
            ('paloalto', {'categories': 'Financial-Services', 'risk_level': 'Low-Risk'},
             ['Categories', 'Risk Level'],
             'Palo Alto URL Filtering: Categories; Financial-Services | Risk Level; Low-Risk'),
        ]
        for source, fields, labels, expected in samples:
            for indicator in ('example.org', 'https://example.org/'):
                with self.subTest(source=source, indicator=indicator), tempfile.TemporaryDirectory() as root:
                    report = run(indicator, enable=[])
                    report['event_ref'] = 'FILTER-QA'
                    self.assertEqual([f['label'] for f in template(source, report['indicator']['type'])], labels)
                    record = parse_manual(json.dumps(dict(source=source, indicator=indicator,
                        observed_at='2026-12-06T12:00:00Z', report_url='https://example.org/report',
                        observation='', fields=fields, additional_data='Optional analyst context')).encode(), indicator, [source])
                    report['manual_evidence'] = [record]
                    self.assertIn(expected, triage_notes(report).splitlines())
                    self.assertNotIn('https://example.org/report', triage_notes(report))
                    self.assertNotIn('Optional analyst context', triage_notes(report))
                    record['include_additional_in_notes'] = True
                    self.assertIn('Optional analyst context', triage_notes(report))
                    folder = export(report, root)
                    saved = open_case(root, report['case_id'])[1]
                    self.assertEqual(saved['manual_evidence'][0]['fields'], fields)
                    for label in labels:
                        self.assertIn(label, evidence_csv([saved]))
                    self.assertIn(expected, (folder / 'triage_notes.txt').read_text(encoding='utf-8'))

    def test_partial_findings_do_not_leave_empty_separators(self):
        self.assertEqual(source_lines('bluecoat', {'last_reviewed': '> 7 days'}, '', manual=True),
                         ['Last Time Rated/Reviewed; > 7 days'])
        self.assertEqual(source_lines('paloalto', {'categories': 'Unknown'}, '', manual=True),
                         ['Categories; Unknown'])
