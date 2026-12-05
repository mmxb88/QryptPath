import os
import unittest
from qryptpath.pqc_trust_lab import qualify_trust


class PqcTrustLabTests(unittest.TestCase):
    def test_invalid(self):
        with self.assertRaises(ValueError): qualify_trust('external')

    @unittest.skipUnless(os.environ.get('QRYPTPATH_PQC_LAB') == '1', 'explicit local lab opt-in')
    def test_chain(self):
        r=qualify_trust('valid-chain'); print(r)
        self.assertTrue(r['success']); self.assertFalse(r['production_ready'])

    @unittest.skipUnless(os.environ.get('QRYPTPATH_PQC_LAB') == '1', 'explicit local lab opt-in')
    def test_chain_refusals(self):
        for case, reason in [('untrusted-root','issuer-unavailable'),('missing-intermediate','issuer-unavailable'),('wrong-host','hostname-mismatch')]:
            with self.subTest(case=case):
                r=qualify_trust(case); print(r)
                self.assertFalse(r['success']); self.assertFalse(r['http']); self.assertNotEqual(r['exit'],0); self.assertEqual(r['reason'],reason)

    @unittest.skipUnless(os.environ.get('QRYPTPATH_PQC_LAB') == '1', 'explicit local lab opt-in')
    def test_independent_control(self):
        r=qualify_trust('gnutls-classical'); print(r)
        self.assertTrue(r['success']); self.assertEqual(r['group'],'X25519'); self.assertFalse(r['application_checked'])
        r=qualify_trust('gnutls-hybrid-only'); print(r)
        self.assertFalse(r['success']); self.assertLess(r['handshake_code'],0); self.assertEqual(r['alert'],40); self.assertIsNone(r['group'])
