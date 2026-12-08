"""Check the static interface contract used by the browser controller."""
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]

class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
    def handle_starttag(self, tag, attrs):
        self.ids.extend(value for key, value in attrs if key == 'id')

class InterfaceContractTests(unittest.TestCase):
    def test_controller_targets_exist_and_are_unique(self):
        page = Page()
        page.feed((ROOT / 'web/index.html').read_text(encoding='utf-8'))
        script = (ROOT / 'web/app.js').read_text(encoding='utf-8')
        targets = set(re.findall(r"\$\('([^']+)'\)", script))
        targets.update({'findingsView', 'notesView', 'findingsTab', 'notesTab'})
        self.assertEqual(targets - set(page.ids), set())
        self.assertEqual([key for key, count in Counter(page.ids).items() if count > 1], [])
