import unittest
from qryptpath.cert_evidence import parse_certificate_metadata, classify_oid
from qryptpath.evidence import envelope
from qryptpath.ssh_evidence import parse_kex
from qryptpath.tls_evidence import parse_tls


class CertificateEvidenceTests(unittest.TestCase):
    def test_distinct_roles(self):
        r = parse_certificate_metadata({'public_key_oid': '1.2.840.113549.1.1.1',
                                        'signature_oid': '2.16.840.1.101.3.4.3.18'})
        self.assertEqual([a['algorithm'] for a in r['algorithms']], ['RSA', 'ML-DSA-65'])
        self.assertFalse(r['chain_verified'])
        self.assertFalse(r['parameters_verified'])
        self.assertEqual(r['assurance'], 'none')

    def test_pqc_oid(self):
        for n, size in ((17, 44), (18, 65), (19, 87)):
            for field in ('public-key', 'certificate-signature'):
                r = classify_oid(f'2.16.840.1.101.3.4.3.{n}', field)
                self.assertEqual(r['algorithm'], f'ML-DSA-{size}')

    def test_wrong_role(self):
        self.assertEqual(classify_oid('1.2.840.10045.2.1', 'certificate-signature')['classification'], 'unknown-review-required')
        self.assertEqual(classify_oid('1.2.840.113549.1.1.11', 'public-key')['classification'], 'unknown-review-required')

    def test_unknown_oid(self):
        self.assertIsNone(classify_oid('2.999.1', 'public-key')['algorithm'])

    def test_invalid_oid(self):
        for oid in ('1.40.1', '3.1', '2.01', '2.1\n', '2', None, '2.'+'1'*130):
            with self.subTest(oid=oid), self.assertRaises(ValueError):
                classify_oid(oid, 'public-key')

    def test_no_extra_metadata(self):
        with self.assertRaises(ValueError):
            parse_certificate_metadata({'public_key_oid': '2.1', 'signature_oid': '2.2', 'subject': 'private'})

    def test_envelope_sources(self):
        for o in (parse_kex('capability', 'curve25519-sha256'),
                  parse_tls('negotiation', 'group', 'X25519MLKEM768'),
                  parse_certificate_metadata({'public_key_oid': '2.1', 'signature_oid': '2.2'})):
            e = envelope('tenant-a', 'asset-a', o, '2026-12-04T00:00:00Z')
            self.assertEqual(e['payload']['freshness'], 'unknown')
            self.assertEqual(e['payload']['assurance'], 'none')
            self.assertEqual(len(e['sha256']), 64)
            self.assertEqual(e, envelope('tenant-a', 'asset-a', dict(reversed(list(o.items()))), '2026-12-04T00:00:00Z'))
            self.assertNotEqual(e['sha256'], envelope('tenant-b', 'asset-a', o, '2026-12-04T00:00:00Z')['sha256'])
            o['assurance'] = 'changed'
            self.assertEqual(e['payload']['observation']['assurance'], 'none')

    def test_envelope_invalid(self):
        o = parse_kex('capability', 'curve25519-sha256')
        for t in ('2026-02-30T00:00:00Z', '2026-01-01', '2026-01-01T00:00:00+00:00'):
            with self.assertRaises(ValueError):
                envelope('t', 'a', o, t)
        with self.assertRaises(ValueError):
            envelope('../tenant', 'a', o)
        with self.assertRaises(ValueError):
            envelope('t', 'a', {'assurance': 'verified'})
        with self.assertRaises(ValueError):
            envelope('t', 'a', dict(o, extra='a'*65536))
