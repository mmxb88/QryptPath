import unittest
from qryptpath.evidence import envelope
from qryptpath.tls_evidence import parse_tls
from qryptpath.cert_evidence import parse_certificate_metadata
from qryptpath.unified_graph import build_unified
from test_dependency_graph import adcs, win


def tls(name='X25519', tenant='t', source='negotiation', at=None):
    return envelope(tenant, 'a', parse_tls(source, 'group', name), at)


K = ['crypto', 'a', 'TLS1.3', 'group', 'negotiation']
F = ['forest', 'f']
W = ['store', 'a', 'CurrentUser', 'u', 'My']


class UnifiedTests(unittest.TestCase):
    def test_all_scope_types(self):
        r = build_unified('t', [tls()], [adcs()], [win()], [W, K, F])
        self.assertEqual(r['scope_accounting']['reported_expected'], [K, F, W])
        self.assertEqual(r['scope_accounting']['missing_expected'], [])
        self.assertEqual(r['dependencies']['migration_precedence'], [])
        self.assertEqual(r['coverage'], 'unknown')
        self.assertFalse(r['migration_ready'])

    def test_missing_and_unexpected(self):
        r = build_unified('t', [tls()], [], [], [F])
        self.assertEqual(r['scope_accounting']['missing_expected'], [F])
        self.assertEqual(r['scope_accounting']['unexpected_reported'], [K])

    def test_divergence_retained(self):
        r = build_unified('t', [tls(), tls('X25519MLKEM768', at='2026-12-04T00:00:00Z')], [], [], [K])
        self.assertEqual(r['divergent_scopes'], [K])
        self.assertEqual(len(r['evidence']['records']), 2)
        self.assertEqual(r['assurance'], 'none')

    def test_different_sources_not_conflict(self):
        r = build_unified('t', [tls(), tls('X25519MLKEM768', source='capability')], [], [], [K])
        self.assertEqual(r['divergent_scopes'], [])
        self.assertEqual(len(r['scope_accounting']['unexpected_reported']), 1)

    def test_no_expected_not_complete(self):
        r = build_unified('t', [], [], [], [])
        self.assertEqual(r['scope_accounting']['expected_count'], 0)
        self.assertEqual(r['coverage'], 'unknown')

    def test_empty_forest_report_not_complete(self):
        report = dict(adcs(), templates=[], authorities=[])
        r = build_unified('t', [], [report], [], [F])
        self.assertEqual(r['scope_accounting']['reported_expected'], [F])
        self.assertEqual(r['coverage'], 'unknown')

    def test_reject_bad_expected(self):
        for scope in ([K, K], [['forest', '../f']], [['store', 'a', 'CurrentUser', '', 'My']],
                      [['store', 'a', 'LocalMachine', 'u', 'My']], [['crypto', 'a', 'TLS1.3', 'signature', 'negotiation']],
                      [['crypto', 'a', 'X.509', 'public-key', 'capability']], [['unknown']],
                      [['forest', str(i)] for i in range(4097)]):
            with self.subTest(scope=str(scope)[:80]), self.assertRaises(ValueError):
                build_unified('t', [], [], [], scope)

    def test_tenant_and_tamper_rejected(self):
        for args in (([tls(tenant='other')], [], []), ([], [adcs(tenant='other')], []), ([], [], [win(tenant='other')])):
            with self.assertRaises(ValueError):
                build_unified('t', *args, [])
        bad = tls()
        bad['sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            build_unified('t', [bad], [], [], [])

    def test_determinism(self):
        rs = [tls(), tls('X25519MLKEM768')]
        self.assertEqual(build_unified('t', rs, [adcs()], [win()], [K, W, F]),
                         build_unified('t', rs[::-1], [adcs()], [win()], [F, W, K]))

    def test_certificate_roles(self):
        cert = envelope('t', 'a', parse_certificate_metadata({'public_key_oid': '2.1', 'signature_oid': '2.2'}))
        r = build_unified('t', [cert], [], [], [])
        self.assertEqual(len(r['scope_accounting']['unexpected_reported']), 2)
        self.assertEqual(r['divergent_scopes'], [])
