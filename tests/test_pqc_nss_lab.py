import os
import unittest
from qryptpath.pqc_nss_lab import hello_groups, qualify_nss


class NssLabTests(unittest.TestCase):
    def test_invalid(self):
        with self.assertRaises(ValueError): qualify_nss('external')

    def test_parser(self):
        trace = 'ClientHello, Length=1337\n  extension_type=key_share(51), length=1222\n NamedGroup: X25519MLKEM768 (4588)\nSent Record\n NamedGroup: X25519MLKEM768 (4588)\nServerHello, Length=1174\n extension_type=supported_groups(10), length=4\n NamedGroup: ecdh_x25519 (29)\n extension_type=key_share(51), length=1124\n NamedGroup: X25519MLKEM768 (4588)\n'
        self.assertEqual(hello_groups(trace), {'client':[4588],'server':[4588]})
        self.assertEqual(hello_groups('NamedGroup: X25519MLKEM768 (4588)'), {'client':[],'server':[]})

    @unittest.skipUnless(os.environ.get('QRYPTPATH_PQC_LAB') == '1', 'explicit local lab opt-in')
    def test_independent_hybrid(self):
        r=qualify_nss('hybrid'); print(r)
        self.assertTrue(r['success']); self.assertTrue(r['group_checked'])
        self.assertEqual(r['hello_groups'],{'client':[4588],'server':[4588]})
        self.assertFalse(r['production_ready'])

    @unittest.skipUnless(os.environ.get('QRYPTPATH_PQC_LAB') == '1', 'explicit local lab opt-in')
    def test_classical_control(self):
        r=qualify_nss('classical'); print(r)
        self.assertTrue(r['success']); self.assertEqual(r['hello_groups'],{'client':[29],'server':[29]})

    @unittest.skipUnless(os.environ.get('QRYPTPATH_PQC_LAB') == '1', 'explicit local lab opt-in')
    def test_refusals(self):
        for case, reason in [('no-fallback','SSL_ERROR_NO_CYPHER_OVERLAP'),('untrusted-root','SEC_ERROR_UNKNOWN_ISSUER'),('wrong-identity','SSL_ERROR_BAD_CERT_DOMAIN')]:
            with self.subTest(case=case):
                r=qualify_nss(case); print(r)
                self.assertFalse(r['success']); self.assertFalse(r['http']); self.assertNotEqual(r['client_exit'],0)
                self.assertIn(reason,r['refusal'])
                if case=='no-fallback': self.assertEqual(r['hello_groups'],{'client':[29],'server':[]})
                else: self.assertEqual(r['hello_groups'],{'client':[4588],'server':[4588]})
