import copy
import unittest
from qryptpath.evidence import envelope
from qryptpath.evidence_graph import build_graph
from qryptpath.ssh_evidence import parse_kex
from qryptpath.tls_evidence import parse_tls
from qryptpath.cert_evidence import parse_certificate_metadata


def wrap(o, tenant='t', asset='a', at=None):
    return envelope(tenant, asset, o, at)


class EvidenceGraphTests(unittest.TestCase):
    def setUp(self):
        self.ssh = wrap(parse_kex('capability', 'curve25519-sha256'))
        self.tls = wrap(parse_tls('negotiation', 'group', 'X25519MLKEM768'))
        self.cert = wrap(parse_certificate_metadata({'public_key_oid': '1.2.840.113549.1.1.1', 'signature_oid': '2.16.840.1.101.3.4.3.18'}))

    def test_roles_and_sources(self):
        g = build_graph('t', [self.ssh, self.tls, self.cert])
        self.assertEqual(len(g['groups']), 4)
        self.assertEqual(len(g['records']), 3)
        self.assertFalse(g['migration_ready'])
        self.assertEqual(g['assurance'], 'none')

    def test_distinct_values_not_proven_conflict(self):
        other = wrap(parse_tls('negotiation', 'group', 'X25519'))
        g = build_graph('t', [self.tls, other])
        self.assertEqual(g['groups'][0]['state'], 'multiple-reported-values')
        self.assertEqual(len(g['groups'][0]['variants']), 2)

    def test_sources_not_compared(self):
        other = wrap(parse_tls('capability', 'group', 'X25519'))
        g = build_graph('t', [self.tls, other])
        self.assertEqual(len(g['groups']), 2)
        self.assertTrue(all(x['state'] == 'single-reported-value' for x in g['groups']))

    def test_dedup_and_order(self):
        self.assertEqual(build_graph('t', [self.ssh, self.tls]), build_graph('t', [self.tls, self.ssh, self.ssh]))

    def test_cross_tenant(self):
        with self.assertRaises(ValueError):
            build_graph('other', [self.ssh])

    def test_tamper(self):
        r = copy.deepcopy(self.tls)
        r['payload']['asset'] = 'different'
        with self.assertRaises(ValueError):
            build_graph('t', [r])

    def test_forged_classification_even_rehashed(self):
        o = copy.deepcopy(self.tls['payload']['observation'])
        o['algorithms'][0]['classification'] = 'safe'
        with self.assertRaises(ValueError):
            build_graph('t', [wrap(o)])

    def test_temporal_variants_preserved(self):
        o = self.ssh['payload']['observation']
        a = wrap(o, at='2026-12-01T00:00:00Z')
        b = wrap(o, at='2026-12-02T00:00:00Z')
        g = build_graph('t', [a, b])
        self.assertEqual(len(g['records']), 2)
        self.assertEqual(len(g['groups'][0]['variants'][0]['evidence']), 2)
        self.assertEqual(g['coverage'], 'unknown')

    def test_batch_bounds_and_empty(self):
        self.assertEqual(build_graph('t', [])['groups'], [])
        with self.assertRaises(ValueError):
            build_graph('t', [self.ssh]*1025)
        with self.assertRaises(ValueError):
            build_graph('../t', [])

    def test_unsupported_adapter(self):
        with self.assertRaises(ValueError):
            build_graph('t', [wrap({'provenance': 'caller-supplied-unverified', 'assurance': 'none'})])
