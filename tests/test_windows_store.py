import copy
import unittest
from qryptpath.windows_store import parse_store


class WindowsStoreTests(unittest.TestCase):
    def setUp(self):
        self.report = {'schema': 'qryptpath-windows-store-1', 'location': 'CurrentUser',
                       'store': 'My', 'total': 3, 'rows': [
                           {'public_key_oid': '1.2.840.113549.1.1.1', 'signature_oid': '2.16.840.1.101.3.4.3.18', 'count': 2},
                           {'public_key_oid': '2.999.1', 'signature_oid': '2.999.2', 'count': 1}]}

    def test_counts_and_roles(self):
        r = parse_store(self.report)
        self.assertEqual(r['total'], 3)
        self.assertEqual([x['algorithm'] for x in r['rows'][0]['classification']], ['RSA', 'ML-DSA-65'])
        self.assertEqual(r['rows'][1]['classification'][0]['classification'], 'unknown-review-required')
        self.assertEqual(r['assurance'], 'none')
        self.assertEqual(r['coverage'], 'unknown')
        self.assertFalse(r['chain_verified'])

    def test_deterministic_order(self):
        r = parse_store(self.report)
        self.report['rows'].reverse()
        self.assertEqual(r, parse_store(self.report))

    def test_empty_not_safe(self):
        self.report.update(total=0, rows=[])
        self.assertEqual(parse_store(self.report)['coverage'], 'unknown')

    def test_reject_scope_and_schema(self):
        for key, value in [('schema', 'other'), ('location', 'Remote'), ('store', 'Other'), ('host', 'private')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                parse_store(dict(self.report, **{key: value}))

    def test_reject_counts(self):
        for total in (True, -1, 4097, 4, 2, 3.0):
            with self.subTest(total=total), self.assertRaises(ValueError):
                parse_store(dict(self.report, total=total))
        for n in (True, 0, -1, 4, 2.0):
            r = copy.deepcopy(self.report)
            r['rows'][0]['count'] = n
            with self.subTest(n=n), self.assertRaises(ValueError):
                parse_store(r)

    def test_duplicate_pair(self):
        self.report['rows'][1] = dict(self.report['rows'][0], count=1)
        with self.assertRaises(ValueError):
            parse_store(self.report)

    def test_reject_extra_and_invalid_oid(self):
        for k, v in [('subject', 'private'), ('public_key_oid', '1.40.1'), ('signature_oid', None)]:
            r = copy.deepcopy(self.report)
            r['rows'][0][k] = v
            with self.subTest(k=k), self.assertRaises(ValueError):
                parse_store(r)
