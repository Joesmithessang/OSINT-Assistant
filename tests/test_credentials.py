import json
import os
import tempfile
import unittest
from unittest.mock import patch
from osint import credentials
from osint.engine import run, collect
from osint.evidence import export
from tests import test_web

class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.keys={}
        self.patches=[patch.object(credentials,'_read',side_effect=lambda name:self.keys.get(name)),
                      patch.object(credentials,'_write',side_effect=lambda name,value:self.keys.__setitem__(name,value)),
                      patch.object(credentials,'_delete',side_effect=lambda name:self.keys.pop(name,None)),
                      patch.dict(os.environ,{},clear=True)]
        for p in self.patches:p.start()
    def tearDown(self):
        for p in reversed(self.patches):p.stop()

    def test_save_replace_remove_and_environment_fallback(self):
        os.environ['VT_API_KEY']='environment-test-token'
        self.assertEqual(credentials.resolve('virustotal'),'environment-test-token')
        credentials.save('virustotal',' saved-test-token ')
        self.assertEqual(credentials.resolve('virustotal'),'saved-test-token')
        self.assertEqual(credentials.status('virustotal')['origin'],'saved')
        credentials.save('virustotal','replacement-test-token')
        self.assertEqual(credentials.resolve('virustotal'),'replacement-test-token')
        self.assertNotIn('replacement-test-token',json.dumps(credentials.status('virustotal')))
        credentials.remove('virustotal')
        self.assertEqual(credentials.resolve('virustotal'),'environment-test-token')
        self.assertFalse(credentials.status('virustotal')['saved'])

    def test_apivoid_keeps_saved_credential_without_giving_urlvoid_a_key(self):
        self.keys[credentials.PREFIX + 'urlvoid'] = 'saved-api-void-test-token'
        self.assertEqual(credentials.resolve('apivoid'), 'saved-api-void-test-token')
        self.assertTrue(credentials.status('apivoid')['saved'])
        credentials.save('apivoid', 'replacement-api-void-test-token')
        self.assertEqual(credentials.resolve('apivoid'), 'replacement-api-void-test-token')
        with self.assertRaises(credentials.CredentialError):
            credentials.resolve('urlvoid')
        credentials.remove('apivoid')
        self.assertFalse(credentials.status('apivoid')['saved'])

    def test_validation_never_echoes_input(self):
        for value in ('', 'secret with whitespace', 'token\nheader', 'a'*2049, 123):
            with self.assertRaises(credentials.CredentialError):credentials.save('virustotal',value)
        for name in ('rdap','unknown','../virustotal',None):
            with self.assertRaises(credentials.CredentialError):credentials.save(name,'test-token')
        self.assertEqual(self.keys,{})

    def test_saved_key_used_by_collector_and_export_guard(self):
        credentials.save('virustotal','private-test-token')
        with patch('osint.providers.vt'):
            from osint.providers import REGISTRY, Source
            def lookup(client,kind,value):
                self.assertEqual(client.key,'private-test-token')
                return {},None
            with patch.dict(REGISTRY,virustotal=Source(('domain',),lookup,('VIRUSTOTAL_API_KEY',))):
                self.assertEqual(collect('virustotal','domain','iana.org','live',{'virustotal'},True)['status'],'success')
        report=run('iana.org',enable=[]);report['accidental']='private-test-token'
        with tempfile.TemporaryDirectory() as root, self.assertRaisesRegex(ValueError,'configured credential'):
            export(report,root)

    def test_http_no_secret_readback_or_unauthorized_changes(self):
        web=test_web.WebTests();web.setUp()
        try:
            body={'source':'virustotal','key':'private-http-token'}
            self.assertEqual(web.request('/api/keys/save',body,token=False)[0],403)
            self.assertEqual(web.request('/api/keys/save',body,origin='https://foreign.example')[0],403)
            self.assertFalse(self.keys)
            status,data=web.request('/api/keys/save',body)
            self.assertEqual(status,200);self.assertNotIn(b'private-http-token',data)
            self.assertEqual(next(s for s in json.loads(data)['sources'] if s['id']=='virustotal')['origin'],'saved')
            status,data=web.request('/api/identify',{'indicator':'iana.org'})
            self.assertTrue(next(s for s in json.loads(data)['sources'] if s['id']=='virustotal')['configured'])
            self.assertNotIn(b'private-http-token',data)
            self.assertEqual(web.request('/api/keys/remove',{'source':'virustotal'})[0],200)
            self.assertFalse(self.keys)
            web.server.collection_lock.acquire()
            try:self.assertEqual(web.request('/api/keys/save',body)[0],409)
            finally:web.server.collection_lock.release()
        finally:web.tearDown()

    def test_storage_failure_does_not_claim_ready_or_leak(self):
        with patch.object(credentials,'_read',side_effect=credentials.CredentialError('Storage unavailable')):
            status=credentials.status('virustotal')
            self.assertFalse(status['configured'])
            self.assertEqual(status['error'],'Storage unavailable')
