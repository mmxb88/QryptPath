import unittest
from qryptpath.tls_evidence import parse_tls


class TLSEvidenceTests(unittest.TestCase):
    def category(self, field, name):
        return parse_tls('negotiation', field, name)['algorithms'][0]['classification']

    def test_hybrid_groups(self):
        for name in ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'):
            self.assertEqual(self.category('group', name), 'hybrid-pqc-reported')

    def test_classical(self):
        for name in ('X25519', 'secp256r1', 'ffdhe2048'):
            self.assertEqual(self.category('group', name), 'classical-kex-reported')

    def test_cipher_not_kex(self):
        self.assertEqual(self.category('cipher-suite', 'TLS_AES_256_GCM_SHA384'), 'symmetric-policy-review')
        self.assertEqual(self.category('group', 'TLS_AES_256_GCM_SHA384'), 'unknown-review-required')
        self.assertEqual(self.category('cipher-suite', 'X25519MLKEM768'), 'unknown-review-required')

    def test_unknown_and_draft(self):
        for name in ('X25519Kyber768Draft00', 'X25519MLKEM768-fake', 'MLKEM512X25519', 'x25519mlkem768'):
            self.assertEqual(self.category('group', name), 'unknown-review-required')

    def test_sources_and_order(self):
        for source in ('capability', 'configuration'):
            result = parse_tls(source, 'group', 'X25519\r\nX25519MLKEM768\r\n')
            self.assertEqual(result['source'], source)
            self.assertEqual([a['algorithm'] for a in result['algorithms']], ['X25519', 'X25519MLKEM768'])

    def test_no_assurance(self):
        result = parse_tls('negotiation', 'group', 'X25519MLKEM768')
        self.assertEqual(result['assurance'], 'none')
        self.assertEqual(result['freshness'], 'unknown')
        self.assertEqual(result['provenance'], 'caller-supplied-unverified')
        self.assertFalse(result['authentication_assessed'])
        self.assertFalse(result['handshake_verified'])

    def test_reject_ambiguity(self):
        for source, field, value in [('negotiation', 'group', 'X25519\nX448'),
                                     ('configuration', 'group', 'X25519\nX25519'),
                                     ('configuration', 'group', '*X25519:X448'),
                                     ('configuration', 'group', 'X25519\rX448'),
                                     ('capability', 'group', 'X25519\n\n'),
                                     ('capability', 'group', 'X25519\x00'),
                                     ('capability', 'group', 'é'),
                                     ('capability', 'group', ''),
                                     ('capability', 'group', 'a'*129),
                                     ('capability', 'group', 'a'*16385),
                                     ('capability', 'group', '\n'.join('a'+str(i) for i in range(129))),
                                     ('capability', 'signature', 'X25519'),
                                     ('observed', 'group', 'X25519')]:
            with self.subTest(source=source, field=field, value=value[:40]):
                with self.assertRaises(ValueError):
                    parse_tls(source, field, value)
