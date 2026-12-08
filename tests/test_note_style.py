import copy
import unittest
from osint.outputs import pairs, source_lines, provider_note_lines

class NoteStyleTests(unittest.TestCase):
    def test_punctuation_and_false_zero_values(self):
        self.assertEqual(pairs({'score':0,'flag':False,'tags':['a','b'],'details':{'x':1},'empty':[]}, [('score','Score'),('flag','Flag'),('tags','Tags'),('details','Details'),('empty','Empty')]), 'Score: 0; Flag: No; Tags: [a, b]; Details: (x: 1)')

    def test_domain_nameservers_are_complete_and_not_json_quoted(self):
        names = ['NS' + str(i) + '.' + 'a'*40 + '.example' for i in range(8)]
        record = dict(lookup_type='domain',registered_domain='example.org',nameservers=names,status=['active'])
        original = copy.deepcopy(record)
        text = ' '.join(source_lines('rdap',record,''))
        for name in names: self.assertIn(name,text)
        self.assertIn('Domain: example.org',text)
        self.assertIn('Status: [active]',text)
        self.assertNotIn('"',text)
        self.assertEqual(record,original)

    def test_referral_fallback_missing_and_redacted_are_distinct(self):
        record = dict(lookup_type='domain',queried_resource='example.org',registrar_record={'registered_domain':'example.org','nameservers':['ns.example.org']})
        text = ' '.join(source_lines('rdap',record,''))
        self.assertIn('Domain: example.org',text)
        self.assertIn('Nameservers: [ns.example.org]',text)
        self.assertNotIn('Redactions',text)
        record['registrar_record'] = {}
        text = ' '.join(source_lines('rdap',record,''))
        self.assertIn('Domain (queried): example.org',text)
        self.assertIn('Nameservers: Not provided',text)
        self.assertNotIn('Redactions',text)
        record['redacted'] = [{'name':{'type':'Registrant Name'}}]
        self.assertIn('Redactions: Provider explicitly', ' '.join(source_lines('rdap',record,'')))

    def test_ip_does_not_invent_domain_or_nameservers(self):
        text = ' '.join(source_lines('rdap',dict(lookup_type='ip',queried_resource='8.8.8.8',start_address='8.8.8.0'),''))
        self.assertNotIn('Domain:',text)
        self.assertNotIn('Nameservers:',text)

    def test_differing_nameservers_retained_with_source_label(self):
        record = dict(lookup_type='domain',registered_domain='example.org',nameservers=['ns1.example.org'],registrar_record={'nameservers':['ns2.example.org']})
        text = provider_note_lines('rdap',source_lines('rdap',record,''),'https://rdap.example.org')[0]
        self.assertIn('Nameservers: [ns1.example.org]',text)
        self.assertIn('Nameservers (registrar): [ns2.example.org]',text)
        self.assertTrue(text.endswith(' | https://rdap.example.org'))
