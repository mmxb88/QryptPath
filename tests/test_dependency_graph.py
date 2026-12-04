import unittest
from qryptpath.dependency_graph import build_dependencies


def adcs(forest='f', tenant='t', missing=True):
    return {'schema': 'qryptpath-adcs-1', 'tenant': tenant, 'forest': forest,
            'templates': ['same'], 'authorities': [{'id': 'same', 'kind': 'enterprise',
                'templates': ['same', 'missing'] if missing else ['same']}]}


def win(asset='a', principal='u', location='CurrentUser', tenant='t'):
    return {'tenant': tenant, 'asset': asset, 'principal': principal,
            'report': {'schema': 'qryptpath-windows-store-1', 'location': location,
                       'store': 'My', 'total': 1, 'rows': [{'public_key_oid': '2.999.1',
                           'signature_oid': '2.999.2', 'count': 1}]}}


class DependencyTests(unittest.TestCase):
    def test_typed_unresolved(self):
        g = build_dependencies('t', [adcs()], [win()])
        self.assertIn({'id': ['f', 'template', 'missing'], 'state': 'unresolved'}, g['nodes'])
        self.assertEqual(len(g['nodes']), 3)
        self.assertEqual(len(g['relations']), 2)
        self.assertEqual(g['migration_precedence'], [])
        self.assertFalse(g['migration_ready'])
        self.assertEqual(g['assurance'], 'none')

    def test_forest_isolation(self):
        g = build_dependencies('t', [adcs('f1'), adcs('f2', missing=False)], [])
        self.assertEqual(len(g['nodes']), 5)
        self.assertTrue(all(e['source'][0] == e['target'][0] for e in g['relations']))

    def test_windows_scope(self):
        g = build_dependencies('t', [], [win(), win(principal='v'), win(principal=None, location='LocalMachine')])
        self.assertEqual(len(g['windows_aggregates']), 3)
        self.assertEqual(g['nodes'], [])
        self.assertEqual(g['relations'], [])
        self.assertNotIn('total', g)

    def test_cross_tenant(self):
        for a, w in [([adcs(tenant='other')], []), ([], [win(tenant='other')])]:
            with self.assertRaises(ValueError):
                build_dependencies('t', a, w)

    def test_duplicate_scopes(self):
        for a, w in [([adcs(), adcs(missing=False)], []), ([], [win(), win()])]:
            with self.assertRaises(ValueError):
                build_dependencies('t', a, w)

    def test_invalid_principal(self):
        for w in (win(principal=None), win(location='LocalMachine'), win(principal='../u')):
            with self.assertRaises(ValueError):
                build_dependencies('t', [], [w])

    def test_determinism(self):
        a = [adcs('f1'), adcs('f2')]
        w = [win('a'), win('b')]
        self.assertEqual(build_dependencies('t', a, w), build_dependencies('t', a[::-1], w[::-1]))

    def test_empty_and_report_limit(self):
        self.assertEqual(build_dependencies('t', [], [])['coverage'], 'unknown')
        with self.assertRaises(ValueError):
            build_dependencies('t', [adcs(str(i)) for i in range(65)], [])

    def test_global_item_limit(self):
        a = adcs()
        a['templates'] = [str(i) for i in range(4096)]
        a['authorities'] = [{'id': str(i), 'kind': 'enterprise', 'templates': a['templates']} for i in range(3)]
        with self.assertRaises(ValueError):
            build_dependencies('t', [a], [])

    def test_replay_import_validation(self):
        w = win()
        w['report']['total'] = 2
        with self.assertRaises(ValueError):
            build_dependencies('t', [], [w])
        a = adcs()
        a['authorities'][0]['kind'] = 'standalone'
        with self.assertRaises(ValueError):
            build_dependencies('t', [a], [])
