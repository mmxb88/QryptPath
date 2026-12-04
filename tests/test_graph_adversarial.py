"""Synthetic adversarial invariants for the unified evidence view."""
import copy
import random
import unittest
from qryptpath.evidence import envelope
from qryptpath.tls_evidence import parse_tls
from qryptpath.unified_graph import build_unified


def record(asset, name='X25519', tenant='lab'):
    return envelope(tenant, asset, parse_tls('negotiation', 'group', name))


def scope(asset):
    return ['crypto', asset, 'TLS1.3', 'group', 'negotiation']


class GraphAdversarialTests(unittest.TestCase):
    def test_record_boundary(self):
        records = [record(f'a{i}') for i in range(1024)]
        result = build_unified('lab', records, [], [], [])
        self.assertEqual(len(result['evidence']['records']), 1024)
        self.assertFalse(result['migration_ready'])
        with self.assertRaises(ValueError):
            build_unified('lab', records + [records[0]], [], [], [])

    def test_expected_boundary(self):
        expected = [scope(f'a{i}') for i in range(4096)]
        result = build_unified('lab', [], [], [], expected)
        self.assertEqual(len(result['scope_accounting']['missing_expected']), 4096)
        with self.assertRaises(ValueError):
            build_unified('lab', [], [], [], expected + [scope('extra')])

    def test_permutations_and_duplicates(self):
        rng = random.Random(20261204)
        records = [record(f'a{i}', name) for i in range(8)
                   for name in ('X25519', 'X25519MLKEM768')]
        expected = [scope(f'a{i}') for i in range(12)]
        original = build_unified('lab', records, [], [], expected)
        self.assertEqual(len(original['divergent_scopes']), 8)
        self.assertEqual(len(original['scope_accounting']['missing_expected']), 4)
        for _ in range(64):
            sample = records + rng.choices(records, k=8)
            rng.shuffle(sample)
            rng.shuffle(expected)
            self.assertEqual(build_unified('lab', sample, [], [], expected), original)

    def test_forged_assurance_and_classification(self):
        for field, value in [('assurance', 'verified'), ('freshness', 'fresh'),
                             ('handshake_verified', True)]:
            observation = parse_tls('negotiation', 'group', 'X25519MLKEM768')
            observation[field] = value
            with self.assertRaises(ValueError):
                build_unified('lab', [envelope('lab', 'a', observation)], [], [], [])
        observation = parse_tls('negotiation', 'group', 'X25519')
        observation['algorithms'][0]['classification'] = 'hybrid-pqc-reported'
        with self.assertRaises(ValueError):
            build_unified('lab', [envelope('lab', 'a', observation)], [], [], [])

    def test_no_partial_result_or_input_mutation(self):
        records = [record('a'), record('b', tenant='other')]
        before = copy.deepcopy(records)
        with self.assertRaises(ValueError):
            build_unified('lab', records, [], [], [])
        self.assertEqual(records, before)
        self.assertEqual(len(build_unified('lab', records[:1], [], [], [])['evidence']['records']), 1)

    def test_complete_report_not_authorization(self):
        records = [record('a', 'X25519MLKEM768')]
        before = copy.deepcopy(records)
        result = build_unified('lab', records, [], [], [scope('a')])
        self.assertEqual(result['scope_accounting']['missing_expected'], [])
        self.assertEqual(result['coverage'], 'unknown')
        self.assertEqual(result['assurance'], 'none')
        self.assertFalse(result['migration_ready'])
        self.assertEqual(result['dependencies']['migration_precedence'], [])
        result['evidence']['records'][0]['payload']['asset'] = 'changed'
        self.assertEqual(records, before)
