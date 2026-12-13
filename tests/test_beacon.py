import json
import unittest
from unittest.mock import patch

from beacon import Beacon, MAX_RESPONSE

SHA_A = 'a' * 40
SHA_B = 'b' * 40
NONCE = '1' * 32


class BeaconTests(unittest.TestCase):
    def setUp(self):
        self.private = Beacon('private', 'slot1', 'Lab', SHA_A)

    def public(self, fetch):
        return Beacon('public', 'edge', 'Release', SHA_B, ('192.0.2.10', 9100), fetch)

    def test_private_version_nonce_and_replay(self):
        self.assertEqual(self.private.handle('/healthz'), (200, {'slot': 'slot1', 'privateSha': SHA_A}))
        status, result = self.private.handle('/reading?nonce=' + NONCE)
        self.assertEqual((status, result), (200, {'nonce': NONCE, 'privateSha': SHA_A, 'reading': 42}))
        self.assertEqual(self.private.handle('/reading?nonce=' + NONCE)[0], 400)
        self.assertEqual(self.private.handle('/reading?nonce=bad')[0], 400)
        self.assertEqual(self.private.handle('/reading?nonce=' + NONCE + '&nonce=' + NONCE)[0], 400)

    def test_good_hybrid_and_fresh_nonce(self):
        seen = []
        def fetch(ip, port, nonce):
            seen.append((ip, port, nonce))
            return json.dumps({'nonce': nonce, 'privateSha': SHA_A, 'reading': 42}).encode()
        app = self.public(fetch)
        first = app.handle('/hybrid')
        second = app.handle('/hybrid')
        self.assertEqual(first[0], 200)
        self.assertEqual(first[1]['publicSha'], SHA_B)
        self.assertEqual(first[1]['privateSha'], SHA_A)
        self.assertNotEqual(first[1]['nonce'], second[1]['nonce'])
        self.assertEqual(seen[0][:2], ('192.0.2.10', 9100))
        self.assertEqual(app.handle('/hybrid?url=anything')[0], 404)

    def test_invalid_upstream_is_generic_503(self):
        cases = [b'not json', b'x' * (MAX_RESPONSE + 1),
                 b'{"nonce":"wrong","privateSha":"' + SHA_A.encode() + b'","reading":42}',
                 b'{"nonce":"a","nonce":"a","privateSha":"' + SHA_A.encode() + b'","reading":42}',
                 b'[]']
        for raw in cases:
            with self.subTest(raw=raw[:30]):
                self.assertEqual(self.public(lambda *args: raw).handle('/hybrid'),
                                 (503, {'error': 'dependency unavailable'}))
        def unavailable(*args):
            raise TimeoutError('private details')
        app = self.public(unavailable)
        self.assertEqual(app.handle('/hybrid'), (503, {'error': 'dependency unavailable'}))
        self.assertEqual(app.handle('/healthz'), (200, {'label': 'Release', 'publicSha': SHA_B}))

    def test_malformed_fields_and_saturation(self):
        with patch('beacon.secrets.token_hex', return_value=NONCE):
            for data in [ {'nonce': NONCE, 'privateSha': SHA_A, 'reading': True},
                          {'nonce': NONCE, 'privateSha': SHA_A, 'reading': 101},
                          {'nonce': NONCE, 'privateSha': 'bad', 'reading': 42},
                          {'nonce': NONCE, 'privateSha': SHA_A, 'reading': 42, 'extra': 1} ]:
                self.assertEqual(self.public(lambda *args: json.dumps(data).encode()).handle('/hybrid')[0], 503)
        app = self.public(lambda *args: b'')
        for _ in range(8):
            self.assertTrue(app.upstream_slots.acquire(False))
        self.assertEqual(app.handle('/hybrid')[0], 503)
        for _ in range(8):
            app.upstream_slots.release()
        for _ in range(29):
            app.handle('/healthz')
        self.assertEqual(app.handle('/healthz')[0], 429)

    def test_configuration_validation(self):
        with self.assertRaises(ValueError):
            self.public(lambda *args: b'').__class__('public', 'edge', 'Release', SHA_B, ('example.com', 9100))
        with self.assertRaises(ValueError):
            Beacon('private', 'slot', 'Lab', 'bad')


if __name__ == '__main__':
    unittest.main()
