import copy
import unittest
from qryptpath.adcs import parse_adcs


class ADCSInventoryTests(unittest.TestCase):
    def setUp(self):
        self.doc = {'schema': 'qryptpath-adcs-1', 'tenant': 'demo', 'forest': 'lab',
                    'templates': ['t2', 't1'], 'authorities': [
                        {'id': 'ca1', 'kind': 'enterprise', 'templates': ['t2', 't1', 'missing']},
                        {'id': 'ca2', 'kind': 'enterprise', 'templates': ['t1']},
                        {'id': 'ca3', 'kind': 'standalone', 'templates': []}]}

    def test_publication_and_unresolved(self):
        r = parse_adcs(self.doc)
        self.assertEqual(len(r['publications']), 4)
        self.assertEqual(r['unresolved_templates'], ['missing'])
        self.assertFalse(r['publications'][0]['template_present'])
        self.assertFalse(r['migration_ready'])
        self.assertEqual(r['assurance'], 'none')

    def test_determinism(self):
        r = parse_adcs(self.doc)
        self.doc['authorities'].reverse()
        self.doc['templates'].reverse()
        for row in self.doc['authorities']:
            row['templates'].reverse()
        self.assertEqual(r, parse_adcs(self.doc))

    def test_empty_unknown(self):
        r = parse_adcs(dict(self.doc, authorities=[], templates=[]))
        self.assertEqual(r['coverage'], 'unknown')
        self.assertFalse(r['migration_ready'])

    def test_invalid_scope(self):
        for key, value in [('tenant', '../x'), ('forest', None), ('schema', 'other'), ('domain', 'private')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                parse_adcs(dict(self.doc, **{key: value}))

    def test_duplicate(self):
        for key in ('templates', 'authorities'):
            d = copy.deepcopy(self.doc)
            d[key].append(copy.deepcopy(d[key][0]))
            with self.assertRaises(ValueError):
                parse_adcs(d)
        self.doc['authorities'][0]['templates'].append('t1')
        with self.assertRaises(ValueError):
            parse_adcs(self.doc)

    def test_standalone(self):
        self.doc['authorities'][2]['templates'] = ['t1']
        with self.assertRaises(ValueError):
            parse_adcs(self.doc)

    def test_unknown_kind(self):
        self.doc['authorities'][0]['kind'] = 'unknown'
        self.assertFalse(parse_adcs(self.doc)['migration_ready'])
        self.doc['authorities'][0]['kind'] = 'invalid'
        with self.assertRaises(ValueError):
            parse_adcs(self.doc)

    def test_bounds(self):
        with self.assertRaises(ValueError):
            parse_adcs(dict(self.doc, templates=['t'] * 4097))
        self.doc['authorities'] = [{'id': f'ca{i}', 'kind': 'enterprise',
                                    'templates': [f't{j}' for j in range(4096)]} for i in range(5)]
        with self.assertRaises(ValueError):
            parse_adcs(self.doc)

    def test_extra_fields(self):
        self.doc['authorities'][0]['hostname'] = 'private'
        with self.assertRaises(ValueError):
            parse_adcs(self.doc)
