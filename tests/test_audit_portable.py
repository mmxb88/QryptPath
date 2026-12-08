"""Audit regressions for the portable source profile."""
import json
import unittest
from pathlib import Path

from qryptpath.core import MAX_DEPENDENCY_REFERENCES, plan
from qryptpath.ssh_evidence import parse_kex


class AuditPortableTests(unittest.TestCase):
    def test_ssh_line_endings(self):
        for source, raw in (
            ('capability', 'curve25519-sha256'),
            ('configuration', 'kexalgorithms curve25519-sha256'),
            ('negotiation', 'debug1: kex: algorithm: curve25519-sha256'),
        ):
            with self.subTest(source=source):
                self.assertEqual(parse_kex(source, raw + '\n'),
                                 parse_kex(source, raw + '\r\n'))
                with self.assertRaisesRegex(ValueError, 'bare carriage return'):
                    parse_kex(source, raw + '\r')
        with self.assertRaisesRegex(ValueError, 'bare carriage return'):
            parse_kex('capability', 'curve25519-sha256\rmlkem768x25519-sha256')

    def test_dependency_reference_limit(self):
        def asset(key, deps):
            return dict(id=key, role='unknown', algorithm='unknown',
                        duration_months=1, confidentiality_months=None,
                        criticality=1, depends_on=list(deps), evidence='fixture')
        roots = [f'root{i}' for i in range(100)]
        leaves = MAX_DEPENDENCY_REFERENCES // len(roots)
        self.assertEqual(leaves * len(roots), MAX_DEPENDENCY_REFERENCES)
        doc = dict(tenant='lab', assets=[asset(k, []) for k in roots] +
                   [asset('extra-root', [])] +
                   [asset(f'leaf{i}', roots) for i in range(leaves)])
        result = plan(doc, [60, 180])
        self.assertEqual(len(result['assets']), len(doc['assets']))
        self.assertEqual(max(a['earliest_finish_months'] for a in result['assets']), 2)
        doc['assets'][-1]['depends_on'].append('extra-root')
        with self.assertRaisesRegex(ValueError, 'dependency reference limit'):
            plan(doc, [60, 180])

    def test_reference_unchanged(self):
        root = Path(__file__).resolve().parents[1] / 'examples'
        doc = json.loads((root / 'synthetic.json').read_text(encoding='utf-8'))
        expected = (root / 'synthetic-result.json').read_bytes()
        actual = (json.dumps(plan(doc, [60, 180]), indent=2, sort_keys=True) + '\n').encode()
        self.assertEqual(actual, expected)


if __name__ == '__main__':
    unittest.main()
