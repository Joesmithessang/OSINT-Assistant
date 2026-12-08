import json
import unittest
from osint.engine import run
from osint.evidence import parse_manual
from osint.manual import template, validate_fields
from osint.outputs import triage_notes, source_lines, provider_note_lines


class WebsiteManualTests(unittest.TestCase):
    def record(self, source, fields, url='https://example.org/report'):
        return parse_manual(json.dumps(dict(source=source, indicator='iana.org',
            observed_at='2026-12-08T00:00:00Z', report_url=url, observation='', fields=fields)).encode(), 'iana.org', [source])

    def test_sucuri_and_urlvoid_note_patterns(self):
        report = run('iana.org', enable=[])
        report['manual_evidence'] = [self.record('sucuri', dict(malware="No Malware Found\nOur scanner didn't detect any malware",
            blacklist='Site is not Blacklisted\n9 Blacklists checked')), self.record('urlvoid', dict(detections_counts='0/36'))]
        note = triage_notes(report)
        self.assertIn("SUCURI: (No Malware Found, Our scanner didn't detect any malware; Site is not Blacklisted, 9 Blacklists checked) | https://example.org/report", note)
        self.assertIn('URLVoid: (0/36) | https://example.org/report', note)
        for invalid in ('7/3','0/0','not a ratio'):
            with self.assertRaises(ValueError): self.record('urlvoid', dict(detections_counts=invalid))

    def test_anyrun_has_one_reference_and_migrates_legacy_task_url(self):
        task = 'https://app.any.run/tasks/example/'
        record = self.record('anyrun', dict(task_url=task, verdict='No Threats Detected'))
        self.assertEqual(record['report_url'], task)
        self.assertNotIn('task_url', record['fields'])
        self.assertNotIn('task_url', [f['key'] for f in template('anyrun','domain')])
        report = run('iana.org', enable=[]); report['manual_evidence'] = [record]
        self.assertIn('ANYRUN: Tags unavailable | Verdict: No Threats Detected | ' + task, triage_notes(report))

    def test_long_unicode_multiline_values_preserved_and_oversize_rejected(self):
        value = ('漢字\n' * 3000).strip()
        record = self.record('sucuri', dict(malware=value, blacklist=value, redirects_to=value))
        self.assertEqual(record['fields']['malware'], value)
        with self.assertRaisesRegex(ValueError,'12,000'):
            self.record('sucuri', dict(malware='x' * 12001))
        with self.assertRaisesRegex(ValueError,'30,000'):
            validate_fields('urlscan','domain',dict(summary='x' * 30001))

    def test_centralops_vertical_sections_preserve_newlines(self):
        lines = source_lines('centralops',dict(canonical_name='example.org',dns_records='A 1.1.1.1\nMX mail.example.org'),'',manual=True)
        note = '\n'.join(provider_note_lines('centralops',lines,'https://centralops.net/'))
        self.assertIn('CentralOps:\n  Canonical name:\n    example.org\n  DNS records:\n    A 1.1.1.1\n    MX mail.example.org',note)
