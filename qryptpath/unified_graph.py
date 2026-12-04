"""Combine reported evidence and dependency views with explicit scope coverage."""
from .adcs import ident
from .dependency_graph import build_dependencies
from .evidence_graph import build_graph

MAX_SCOPES = 4096
FIELDS = {'SSH': ('key-establishment',), 'TLS1.3': ('group', 'cipher-suite'),
          'X.509': ('public-key', 'certificate-signature')}


def scope_key(row):
    if not isinstance(row, (list, tuple)) or not row:
        raise ValueError('invalid scope')
    kind = row[0]
    if kind == 'crypto' and len(row) == 5:
        _, asset, protocol, field, source = row
        ident(asset)
        if not isinstance(protocol, str) or field not in FIELDS.get(protocol, ()):
            raise ValueError('invalid protocol or field')
        sources = ('certificate-metadata',) if protocol == 'X.509' else ('capability', 'configuration', 'negotiation')
        if source not in sources:
            raise ValueError('invalid source')
    elif kind == 'forest' and len(row) == 2:
        ident(row[1])
    elif kind == 'store' and len(row) == 5:
        _, asset, location, principal, store = row
        ident(asset)
        if location == 'CurrentUser':
            ident(principal)
        elif location != 'LocalMachine' or principal != '':
            raise ValueError('invalid store location or principal')
        if store not in ('My', 'CA', 'Root'):
            raise ValueError('invalid store')
    else:
        raise ValueError('invalid scope type')
    return tuple(row)


def build_unified(tenant, records, adcs_reports, windows_reports, expected_scopes):
    """Expected scopes are caller claims, not an independently known inventory."""
    if not isinstance(expected_scopes, list) or len(expected_scopes) > MAX_SCOPES:
        raise ValueError('expected scope limit')
    expected = set()
    for row in expected_scopes:
        key = scope_key(row)
        if key in expected:
            raise ValueError('duplicate expected scope')
        expected.add(key)
    evidence = build_graph(tenant, records)
    dependencies = build_dependencies(tenant, adcs_reports, windows_reports)
    reported = set()
    divergent = []
    for group in evidence['groups']:
        key = ('crypto', group['asset'], group['protocol'], group['field'], group['source'])
        reported.add(key)
        if group['state'] == 'multiple-reported-values':
            divergent.append(list(key))
    for report in adcs_reports:
        reported.add(('forest', report['forest']))
    for entry in dependencies['windows_aggregates']:
        report = entry['report']
        reported.add(('store', entry['asset'], report['location'], entry['principal'] or '', report['store']))
    return {'tenant': tenant, 'evidence': evidence, 'dependencies': dependencies,
            'scope_accounting': {'expected_count': len(expected),
                                 'reported_expected': [list(x) for x in sorted(expected & reported)],
                                 'missing_expected': [list(x) for x in sorted(expected - reported)],
                                 'unexpected_reported': [list(x) for x in sorted(reported - expected)]},
            'divergent_scopes': sorted(divergent), 'coverage': 'unknown',
            'assurance': 'none', 'migration_ready': False}
