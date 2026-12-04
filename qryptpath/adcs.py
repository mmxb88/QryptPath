"""Offline normalized AD CS publication inventory; no directory access."""
import re

ID = re.compile(r'[A-Za-z0-9_.-]{1,100}', re.ASCII)
LIMIT = 4096
EDGE_LIMIT = 16384


def ident(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError('invalid opaque identifier')
    return value


def parse_adcs(doc):
    if not isinstance(doc, dict) or set(doc) != {'schema', 'tenant', 'forest', 'templates', 'authorities'}:
        raise ValueError('invalid snapshot schema')
    if doc['schema'] != 'qryptpath-adcs-1':
        raise ValueError('unsupported schema')
    tenant, forest = ident(doc['tenant']), ident(doc['forest'])
    templates, authorities = doc['templates'], doc['authorities']
    if any(not isinstance(x, list) or len(x) > LIMIT for x in (templates, authorities)):
        raise ValueError('invalid inventory size')
    known = set()
    for t in templates:
        t = ident(t)
        if t in known:
            raise ValueError('duplicate template')
        known.add(t)
    seen = set()
    nodes, edges, missing = [], [], set()
    for row in authorities:
        if not isinstance(row, dict) or set(row) != {'id', 'kind', 'templates'}:
            raise ValueError('invalid authority fields')
        ca = ident(row['id'])
        if ca in seen or row['kind'] not in ('enterprise', 'standalone', 'unknown'):
            raise ValueError('duplicate or invalid authority')
        seen.add(ca)
        refs = row['templates']
        if not isinstance(refs, list) or len(refs) > LIMIT or len(edges) + len(refs) > EDGE_LIMIT:
            raise ValueError('invalid publication list size')
        if row['kind'] == 'standalone' and refs:
            raise ValueError('standalone authority cannot publish templates')
        unique = set()
        for ref in refs:
            ref = ident(ref)
            if ref in unique:
                raise ValueError('duplicate publication')
            unique.add(ref)
            if ref not in known:
                missing.add(ref)
            edges.append({'authority': ca, 'template': ref, 'relation': 'publication-reported',
                          'template_present': ref in known})
        nodes.append({'id': ca, 'kind': row['kind']})
    return {'tenant': tenant, 'forest': forest, 'authorities': sorted(nodes, key=lambda x: x['id']),
            'templates': sorted(known), 'publications': sorted(edges, key=lambda x: (x['authority'], x['template'])),
            'unresolved_templates': sorted(missing), 'coverage': 'unknown',
            'provenance': 'caller-supplied-unverified', 'freshness': 'unknown',
            'assurance': 'none', 'migration_ready': False}
