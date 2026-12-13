import http.client
import json
import queue
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest.mock import patch

import beacon

SHA_A = 'a' * 40
SHA_B = 'b' * 40


class WireTests(unittest.TestCase):
    def start_server(self, app):
        ready = queue.Queue()
        def factory(address, handler):
            server = ThreadingHTTPServer(('127.0.0.1', 0), handler)
            ready.put(server)
            return server
        with patch('beacon.ThreadingHTTPServer', factory):
            thread = threading.Thread(target=beacon.serve, args=(app, '127.0.0.1', 12345), daemon=True)
            thread.start()
            server = ready.get(timeout=5)
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def request(self, port, path):
        connection = http.client.HTTPConnection('127.0.0.1', port, timeout=3)
        try:
            connection.request('GET', path)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), json.loads(response.read())
        finally:
            connection.close()

    def test_public_private_and_no_store(self):
        private_port = self.start_server(beacon.Beacon('private', 'slot1', 'Lab', SHA_A))
        public_port = self.start_server(beacon.Beacon('public', 'edge', 'Release', SHA_B, ('127.0.0.1', private_port)))
        status, headers, data = self.request(public_port, '/hybrid')
        self.assertEqual(status, 200)
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(headers['Content-Type'], 'application/json')
        self.assertEqual((data['publicSha'], data['privateSha'], data['reading']), (SHA_B, SHA_A, 42))
        self.assertEqual(len(data['nonce']), 32)
        status, headers, health = self.request(private_port, '/healthz')
        self.assertEqual((status, health['privateSha']), (200, SHA_A))
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(self.request(private_port, '/reading?nonce=' + data['nonce'])[0], 400)
        self.assertEqual(self.request(public_port, '/hybrid?destination=other')[0], 404)

    def test_dependency_failure_does_not_break_health(self):
        def unavailable(*args):
            raise TimeoutError()
        port = self.start_server(beacon.Beacon('public', 'edge', 'Release', SHA_B, ('127.0.0.1', 9100), unavailable))
        status, headers, data = self.request(port, '/hybrid')
        self.assertEqual((status, data), (503, {'error': 'dependency unavailable'}))
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(self.request(port, '/healthz')[0], 200)
