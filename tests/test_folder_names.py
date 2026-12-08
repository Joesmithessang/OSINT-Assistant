import datetime as dt
import tempfile
import unittest
from pathlib import Path

from osint.cases import CASE, open_case, history
from osint.engine import run
from osint.evidence import collection_folder_name, export


class FolderNameTests(unittest.TestCase):
    def test_readable_date_and_collision_suffix(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            stamp = dt.datetime(2026, 12, 6, 23, 59)
            base = 'OSINT-#TEST10-Dec-6-2026'
            self.assertEqual(collection_folder_name(root, 'TEST10', stamp), base)
            (root / base).mkdir()
            self.assertEqual(collection_folder_name(root, 'TEST10', stamp), base + '-02')
            (root / (base + '-02')).mkdir()
            self.assertEqual(collection_folder_name(root, 'TEST10', stamp), base + '-03')

    def test_saved_packages_reopen_and_remain_distinct(self):
        with tempfile.TemporaryDirectory() as directory:
            reports = []
            for indicator in ('iana.org', 'example.org'):
                report = run(indicator, enable=['rdap'])
                report['event_ref'] = 'TEST10'
                folder = export(report, directory)
                self.assertTrue(folder.name.startswith('OSINT-#TEST10-'))
                self.assertEqual(open_case(directory, folder.name)[1], report)
                reports.append(report)
            self.assertNotEqual(reports[0]['case_id'], reports[1]['case_id'])
            self.assertEqual(len(history(directory)['cases']), 2)

    def test_identifier_validation(self):
        for value in ('OSINT-#TEST10-Dec-6-2026', 'OSINT-#CASE-123-Dec-6-2026-02', 'OSINT-' + 'a' * 32):
            self.assertIsNotNone(CASE.fullmatch(value))
        for value in ('OSINT-#../TEST10-Dec-6-2026', 'OSINT-#TEST10/Dec-6-2026', 'OSINT-#TEST10-Dec-6-2026.txt'):
            self.assertIsNone(CASE.fullmatch(value))
