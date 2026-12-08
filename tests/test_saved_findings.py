import copy
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from osint.engine import run
from osint.evidence import export
from osint.cases import open_case,history
from osint.saved_findings import save_findings

class SavedFindingsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = Path(self.temp.name)
        self.original = run('iana.org',enable=['rdap']);self.original['event_ref'] = 'SAVE-TEST'
        self.original['collection']['completed_at'] = '2000-01-01T00:00:00+00:00'
        export(self.original,self.root)
    def tearDown(self): self.temp.cleanup()
    def changed(self):
        report = copy.deepcopy(self.original)
        report['sources']['rdap']['findings']['status'] = ['edited']
        return report
    def test_old_findings_update_same_folder_without_versions(self):
        report = self.changed(); folder = save_findings(report,self.original,self.root)
        self.assertEqual(folder.name,self.original['case_id'])
        self.assertEqual(open_case(self.root,folder.name)[1],report)
        self.assertEqual(len(history(self.root)['cases']),1)
        self.assertNotIn('version',report)
        self.assertNotIn('derived_from',report)
        self.assertEqual([p.name for p in folder.parent.iterdir()],[folder.name])
    def test_failed_save_restores_previous_files(self):
        rename = os.rename
        def fail(source,destination):
            if Path(source).name == 'package': raise OSError('simulated failure')
            return rename(source,destination)
        with patch('osint.evidence.os.rename',side_effect=fail):
            with self.assertRaises(OSError): save_findings(self.changed(),self.original,self.root)
        self.assertEqual(open_case(self.root,self.original['case_id'])[1],self.original)
    def test_stale_writer_cannot_overwrite_newer_save(self):
        save_findings(self.changed(),self.original,self.root)
        with self.assertRaisesRegex(ValueError,'changed while saving'):
            save_findings(self.changed(),self.original,self.root)
