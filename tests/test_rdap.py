import datetime as dt
import json
import os
import unittest
from unittest.mock import patch

from osint.engine import run
from osint.errors import Outcome
from osint.rdap import BOOTSTRAP_TTL, _bootstrap_cache, normalize, select_service, target_for
from tests.test_osint import FIXTURES, response
from web_app import inspect_indicator

BASE = 'https://rdap.registry.example/'
DNS = {'services': [[['org'], [BASE]]], 'publication': '2026-01-01T00:00:00Z'}


class RDAPTests(unittest.TestCase):
    def setUp(self):
        _bootstrap_cache.clear()
        self.domain = json.loads((FIXTURES / 'rdap_domain.json').read_text())
        self.network = json.loads((FIXTURES / 'rdap_ip.json').read_text())

    def tearDown(self):
        _bootstrap_cache.clear()

    def test_registered_resource(self):
        cases = [('url','https://www.iana.org/path?private=value',('domain','iana.org')),
                 ('domain','a.b.example.co.uk',('domain','example.co.uk')),
                 ('domain','project.github.io',('domain','github.io')),
                 ('url','https://[2001:4860:4860::8888]/',('ip','2001:4860:4860::8888')),
                 ('domain','www.xn--bcher-kva.de',('domain','xn--bcher-kva.de'))]
        for kind, value, expected in cases:
            self.assertEqual(target_for(kind,value),expected)
        with self.assertRaises(Outcome):
            target_for('domain','co.uk')

    def test_longest_authoritative_match(self):
        services = [[['0.0.0.0/0'],['https://broad.example/']],
                    [['8.8.8.0/24'],[BASE]], [['8.0.0.0/8'],['https://eight.example/']]]
        self.assertEqual(select_service(services,'ip','8.8.8.8'),BASE)
        self.assertEqual(select_service([[['::/0'],[BASE]]],'ip','2001:4860::1'),BASE)
        services = [[['uk'],['https://uk.example/']],[['co.uk'],[BASE]]]
        self.assertEqual(select_service(services,'domain','example.co.uk'),BASE)
        with self.assertRaises(Outcome):
            select_service([[['org'],['http://unsafe.example/']]],'domain','iana.org')

    def test_domain_normalization(self):
        now = dt.datetime(2020,1,2,tzinfo=dt.timezone.utc)
        row = normalize(self.domain,'domain','iana.org',now)
        self.assertEqual(row['domain_age_days'],1)
        self.assertEqual(row['registrar'][0]['name'],'Synthetic Registrar')
        self.assertIsNone(row['updated_at'])
        self.assertIs(row['dnssec']['delegationSigned'],False)
        self.domain['events'] = [{'eventAction':'registration','eventDate':'bad timestamp'}]
        self.assertIsNone(normalize(self.domain,'domain','iana.org')['domain_age_days'])
        self.domain['events'] = [{'eventAction':'registration','eventDate':'2099-01-01T00:00:00Z'}]
        self.assertIsNone(normalize(self.domain,'domain','iana.org')['domain_age_days'])
        self.domain['events'] = []
        self.domain['entities'] = None
        self.assertIsNone(normalize(self.domain,'domain','iana.org')['registrar'])

    def test_identity_validation_and_personal_data_minimization(self):
        with self.assertRaises(ValueError):
            normalize(self.domain,'domain','different.org')
        with self.assertRaises(ValueError):
            normalize(self.network,'ip','1.1.1.1')
        self.network['entities'][0]['vcardArray'][1].extend([['email',{},'text','personal@example.org'],
                                                           ['tel',{},'text','555-0100']])
        row = normalize(self.network,'ip','8.8.8.8')
        self.assertEqual(row['registered_entities'][0]['name'],'Synthetic Network Operator')
        self.assertNotIn('personal@example.org',json.dumps(row))
        self.assertNotIn('555-0100',json.dumps(row))
        self.assertIsNone(row['domain_age_days'])

    @patch.dict(os.environ, {}, clear=True)
    def test_domain_transport_and_bootstrap_reuse(self):
        with patch('requests.request', side_effect=[response(DNS), response(self.domain), response(self.domain)]) as http:
            first = run('https://www.iana.org/private?token=value','live',['rdap'])['sources']['rdap']
            second = run('iana.org','live',['rdap'])['sources']['rdap']
        self.assertEqual(first['status'],'success')
        self.assertEqual(first['requests'],2)
        self.assertEqual(second['requests'],1)
        self.assertTrue(second['findings']['bootstrap']['cache_hit'])
        self.assertEqual(http.call_args_list[1].args,('GET', BASE+'domain/iana.org'))
        self.assertNotIn('private',str(http.call_args_list))
        self.assertEqual(second['report_url'],BASE+'domain/iana.org')
        self.assertTrue(next(s for s in inspect_indicator('iana.org')['sources'] if s['id']=='rdap')['configured'])

    def test_nested_abuse_contacts_retained(self):
        self.domain['entities'][0]['entities'] = [dict(handle='ABUSE', roles=['abuse'],
            vcardArray=['vcard', [['email',{},'text','abuse@example.org'], ['tel',{},'uri','tel:+1-555-0100']]])]
        row = normalize(self.domain,'domain','iana.org')
        self.assertEqual(row['abuse_contacts'][0]['abuse_email'],['abuse@example.org'])
        self.assertEqual(row['abuse_contacts'][0]['abuse_phone'],['tel:+1-555-0100'])
        self.assertEqual(len(row['entities']),2)

    @patch('osint.rdap.socket.getaddrinfo', return_value=[(2,1,6,'',('8.8.8.8',443))])
    def test_registrar_referral_separate_records_and_failure_fallback(self, dns):
        url = 'https://registrar.example/rdap/domain/iana.org'
        self.domain['links'] = [dict(rel='related',type='application/rdap+json',href=url)]
        registrar = dict(self.domain,events=[dict(eventAction='expiration',eventDate='2031-01-01T00:00:00Z')])
        with patch('requests.request',side_effect=[response(DNS),response(self.domain),response(registrar)]) as http:
            row = run('iana.org','live',['rdap'])['sources']['rdap']
        self.assertEqual(row['status'],'success')
        self.assertEqual(row['findings']['registrar_record']['expires_at'],'2031-01-01T00:00:00Z')
        self.assertNotEqual(row['findings']['expires_at'],'2031-01-01T00:00:00Z')
        self.assertEqual(http.call_args.args,('GET',url))
        self.assertFalse(http.call_args.kwargs['allow_redirects'])
        for body, code in [({},403), (dict(registrar,ldhName='different.org'),200)]:
            _bootstrap_cache.clear()
            with patch('requests.request',side_effect=[response(DNS),response(self.domain),response(body,code)]):
                row = run('iana.org','live',['rdap'])['sources']['rdap']
            self.assertEqual(row['status'],'success')
            self.assertNotIn('registrar_record',row['findings'])
            self.assertNotEqual(row['findings']['registrar_lookup']['status'],'success')
            self.assertEqual(row['report_url'],BASE+'domain/iana.org')

    def test_registrar_referral_rejects_private_or_unrelated_destinations(self):
        from osint.rdap import registrar_url
        for url in ('http://registrar.example/domain/iana.org', 'https://localhost/domain/iana.org',
                    'https://user:pass@registrar.example/domain/iana.org', 'https://registrar.example/domain/other.org'):
            raw = dict(links=[dict(rel='related',type='application/rdap+json',href=url)])
            with patch('osint.rdap.socket.getaddrinfo',return_value=[(2,1,6,'',('127.0.0.1',443))]):
                self.assertIsNone(registrar_url(raw,'iana.org'))

    def test_expired_bootstrap_refresh(self):
        with patch('requests.request',side_effect=[response(DNS),response(self.domain),response(DNS),response(self.domain)]) as http:
            run('iana.org','live',['rdap'])
            timestamp, raw, metadata = _bootstrap_cache['dns']
            _bootstrap_cache['dns'] = (timestamp-BOOTSTRAP_TTL-1,raw,metadata)
            result = run('iana.org','live',['rdap'])['sources']['rdap']
        self.assertEqual(http.call_count,4)
        self.assertFalse(result['findings']['bootstrap']['cache_hit'])

    def test_ip_transport(self):
        for ip, prefix, family in [('8.8.8.8','8.0.0.0/8','ipv4'),
                                    ('2001:4860:4860::8888','2001:4860::/32','ipv6')]:
            _bootstrap_cache.clear()
            raw = dict(self.network,startAddress=ip,endAddress=ip)
            registry = {'services':[[[prefix],[BASE]]]}
            with patch('requests.request', side_effect=[response(registry),response(raw)]) as http:
                result = run(ip,'live',['rdap'])['sources']['rdap']
            self.assertEqual(result['status'],'success')
            self.assertEqual(http.call_args_list[0].args[1],f'https://data.iana.org/rdap/{family}.json')
            self.assertEqual(result['findings']['start_address'],ip)

    def test_missing_unsupported_and_quota(self):
        for code, status in [(404,'no_results'),(429,'rate_limited'),(403,'access_denied')]:
            _bootstrap_cache.clear()
            with patch('requests.request',side_effect=[response(DNS),response({},code)]):
                row = run('iana.org','live',['rdap'])['sources']['rdap']
            self.assertEqual(row['status'],status)
            self.assertEqual(row['requests'],2)
            self.assertEqual(row['report_url'],BASE+'domain/iana.org')
        _bootstrap_cache.clear()
        with patch('requests.request',return_value=response({'services':[]})):
            self.assertEqual(run('iana.org','live',['rdap'])['sources']['rdap']['status'],'unsupported')

    def test_redirect_limits(self):
        for destination, expected in [('https://evil.example/domain/iana.org','request_failed'),
                                      ('http://rdap.registry.example/domain/iana.org','request_failed'),
                                      ('https://rdap.registry.example@evil.example/domain/iana.org','request_failed'),
                                      (BASE+'domain/IANA.ORG','success')]:
            _bootstrap_cache.clear()
            redirect = response({},302)
            redirect.headers = {'Location':destination}
            with patch('requests.request',side_effect=[response(DNS),redirect,response(self.domain)]) as http:
                row = run('iana.org','live',['rdap'])['sources']['rdap']
            self.assertEqual(row['status'],expected)
            self.assertEqual(http.call_count,3 if expected=='success' else 2)

    def test_demo_and_private_never_send_requests(self):
        with patch('requests.request') as http:
            self.assertEqual(run('iana.org',enable=['rdap'])['sources']['rdap']['status'],'mock')
            self.assertEqual(run('8.8.8.8',enable=['rdap'])['sources']['rdap']['status'],'mock')
            self.assertEqual(run('10.0.0.1','live',['rdap'])['sources']['rdap']['status'],'not_applicable')
            self.assertEqual(run('https://127.0.0.1/','live',['rdap'])['sources']['rdap']['status'],'not_applicable')
            self.assertEqual(run('a'*64,'live',['rdap'])['sources']['rdap']['status'],'not_applicable')
            http.assert_not_called()
