import unittest
from qryptpath.ssh_evidence import parse_kex


class SSHEvidenceTests(unittest.TestCase):
    def test_capability(self):
        result = parse_kex('capability', 'mlkem768x25519-sha256\ncurve25519-sha256\n')
        self.assertEqual(result['source'], 'capability')
        self.assertEqual([a['classification'] for a in result['algorithms']],
                         ['hybrid-pqc-reported', 'classical-kex-reported'])
        self.assertEqual(result['assurance'], 'none')

    def test_configuration_order(self):
        result = parse_kex('configuration', 'kexalgorithms curve25519-sha256,mlkem768x25519-sha256')
        self.assertEqual(result['algorithms'][0]['algorithm'], 'curve25519-sha256')
        self.assertEqual(result['source'], 'configuration')

    def test_negotiation_not_attestation(self):
        result = parse_kex('negotiation', 'debug1: kex: algorithm: sntrup761x25519-sha512@openssh.com')
        self.assertEqual(result['provenance'], 'caller-supplied-unverified')
        self.assertEqual(result['freshness'], 'unknown')
        self.assertFalse(result['authentication_assessed'])
        self.assertEqual(result['assurance'], 'none')

    def test_unknown(self):
        for name in ('future-kem', 'mlkem768x25519-sha256@fake', 'MLKEM768X25519-SHA256'):
            with self.subTest(name=name):
                self.assertEqual(parse_kex('capability', name)['algorithms'][0]['classification'],
                                 'unknown-review-required')

    def test_reject_formats(self):
        for source, value in [('configuration', 'kexalgorithms +curve25519-sha256'),
                              ('configuration', 'kexalgorithms curve25519-sha256,*'),
                              ('negotiation', 'debug1: kex: algorithm: curve25519-sha256\nother'),
                              ('capability', '-----BEGIN PRIVATE KEY-----'),
                              ('capability', 'a\na'), ('capability', 'a\x00'),
                              ('capability', 'a\t'), ('capability', ''),
                              ('capability', 'é'), ('capability', 'a'*129),
                              ('capability', 'a'*16385), ('other', 'a'),
                              ('capability', '\n'.join('a'+str(i) for i in range(129)))]:
            with self.subTest(source=source, value=value[:40]):
                with self.assertRaises(ValueError):
                    parse_kex(source, value)

    def test_no_implicit_source_conversion(self):
        with self.assertRaises(ValueError):
            parse_kex('negotiation', 'mlkem768x25519-sha256')

    def test_crlf(self):
        self.assertEqual(parse_kex('capability', 'curve25519-sha256\r\n'),
                         parse_kex('capability', 'curve25519-sha256\n'))
