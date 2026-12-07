import http.client
from threading import Thread
import unittest
from webapp import make_server


class WebAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server(0)
        cls.thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, path='/', method='GET', headers=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port)
        connection.request(method, path, headers=headers or {})
        response = connection.getresponse()
        data = response.read()
        result = response.status, dict(response.getheaders()), data
        connection.close()
        return result

    def test_application_loads(self):
        status, headers, body = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertIn(b'graph-canvas', body)
        self.assertEqual(self.server.server_address[0], '127.0.0.1')
        self.assertEqual(self.request(method='HEAD')[2], b'')

    def test_private_paths_are_never_served(self):
        for path in ['/../vault.py', '/private.bhmap', '/webapp.py', '/web/helmet.webp']:
            self.assertEqual(self.request(path)[0], 404)
        self.assertEqual(self.request(headers={'Host':'external.example'})[0],403)
        self.assertEqual(self.request(method='POST')[0],501)
