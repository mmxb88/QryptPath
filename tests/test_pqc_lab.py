import os
import unittest
from qryptpath.pqc_lab import GROUPS, qualify_tls


class PqcLabTests(unittest.TestCase):
    def test_invalid(self):
        for args in [('X25519',), ('https://example.com',)]:
            with self.assertRaises(ValueError): qualify_tls(*args)
        with self.assertRaises(ValueError): qualify_tls(GROUPS[0], hostname='external.example')

    @unittest.skipUnless(os.environ.get('QRYPTPATH_PQC_LAB') == '1', 'explicit local lab opt-in')
    def test_groups(self):
        for group in GROUPS:
            with self.subTest(group=group):
                r = qualify_tls(group)
                print(r)
                self.assertTrue(r['success']); self.assertFalse(r['production_ready'])

    @unittest.skipUnless(os.environ.get('QRYPTPATH_PQC_LAB') == '1', 'explicit local lab opt-in')
    def test_no_classical_fallback(self):
        r = qualify_tls(GROUPS[0], client_group='X25519')
        print(r)
        self.assertFalse(r['success']); self.assertFalse(r['application_response'])
        self.assertNotEqual(r['client_exit'], 0); self.assertEqual(r['refusal_reason'], 'handshake-failure')

    @unittest.skipUnless(os.environ.get('QRYPTPATH_PQC_LAB') == '1', 'explicit local lab opt-in')
    def test_wrong_identity(self):
        r = qualify_tls(GROUPS[0], hostname='wrong.local')
        print(r)
        self.assertFalse(r['success']); self.assertFalse(r['application_response'])
        self.assertNotEqual(r['client_exit'], 0); self.assertEqual(r['refusal_reason'], 'hostname-mismatch')
