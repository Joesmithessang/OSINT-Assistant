import json
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from unittest.mock import patch

from web_app import Server


class WebTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = Server(0, self.temp.name, allow_test_fixtures=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.temp.cleanup()

    def request(self, path, body, token=True, origin=None):
        connection = HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['X-Session-Token'] = self.server.token
        if origin:
            headers['Origin'] = origin
        connection.request('POST', path, json.dumps(body), headers)
        response = connection.getresponse()
        status, data = response.status, response.read()
        connection.close()
        return status, data

    @patch.dict(os.environ, {'URLSCAN_API_KEY':'secret-test-value'}, clear=True)
    def test_classification_and_credentials(self):
        status, data = self.request('/api/identify', {'indicator':'a'*64})
        self.assertEqual(status,200)
        self.assertEqual(json.loads(data)['type'],'sha256')
        self.assertNotIn(b'secret-test-value',data)
        status, data = self.request('/api/identify', {'indicator':'https://a.com:99999/'})
        self.assertEqual(status,400)

    def test_reject_cross_origin_and_missing_token(self):
        body = {'indicator':'iana.org','mode':'live','sources':['urlscan']}
        with patch('web_app.run') as collector:
            self.assertEqual(self.request('/api/collect',body,token=False)[0],403)
            self.assertEqual(self.request('/api/collect',body,origin='https://elsewhere.example')[0],403)
            self.assertEqual(self.request('/api/collect',dict(body,sources=['unknown']))[0],400)
            collector.assert_not_called()

    def test_collection_and_bound_download(self):
        with patch('requests.request') as vendor:
            status, data = self.request('/api/collect', {'indicator':'iana.org','mode':'mock','sources':['urlscan']})
            self.assertEqual(status,200)
            result = json.loads(data)
            self.assertEqual(result['report']['sources']['urlscan']['status'],'mock')
            vendor.assert_not_called()
        case = result['report']['case_id']
        status, data = self.request('/api/download', {'name':'evidence.json','case_id':case})
        self.assertEqual(status,200)
        self.assertEqual(json.loads(data),result['report'])
        self.assertEqual(self.request('/api/download',{'name':'evidence.json','case_id':'wrong'})[0],409)
        self.assertEqual(self.request('/api/download',{'name':'../web_app.py','case_id':case})[0],400)
        with patch('web_app.run') as collector:
            body = {'indicator':'192.0.2.1','mode':'live','sources':['urlscan']}
            self.assertEqual(self.request('/api/collect',body)[0],400)
            collector.assert_not_called()
