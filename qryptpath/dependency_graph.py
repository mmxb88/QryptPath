"""Reported AD CS relations and Windows aggregates, not migration precedence."""
from .adcs import ident, parse_adcs
from .windows_store import parse_store

MAX_REPORTS = 64
MAX_ITEMS = 16384


def build_dependencies(tenant, adcs_reports, windows_reports):
    ident(tenant)
    if any(not isinstance(r, list) for r in (adcs_reports, windows_reports)):
        raise ValueError('expected report lists')
    if len(adcs_reports) + len(windows_reports) > MAX_REPORTS:
        raise ValueError('report limit')
    nodes, edges, stores, forests = {}, [], {}, set()
    items = 0

    def reserve(n):
        nonlocal items
        items += n
        if items > MAX_ITEMS:
            raise ValueError('graph item limit')

    for raw in adcs_reports:
        report = parse_adcs(raw)
        forest = report['forest']
        if report['tenant'] != tenant or forest in forests:
            raise ValueError('tenant mismatch or duplicate forest snapshot')
        forests.add(forest)
        reserve(len(report['authorities']) + len(report['templates']) +
                len(report['unresolved_templates']) + len(report['publications']))
        for ca in report['authorities']:
            nodes[(forest, 'authority', ca['id'])] = ca['kind']
        for template in report['templates']:
            nodes[(forest, 'template', template)] = 'reported-present'
        for template in report['unresolved_templates']:
            nodes[(forest, 'template', template)] = 'unresolved'
        for pub in report['publications']:
            edges.append({'source': [forest, 'authority', pub['authority']],
                          'target': [forest, 'template', pub['template']],
                          'relation': 'publication-reported',
                          'target_present_in_snapshot': pub['template_present']})

    for row in windows_reports:
        if not isinstance(row, dict) or set(row) != {'tenant', 'asset', 'principal', 'report'}:
            raise ValueError('invalid Windows report wrapper')
        if row['tenant'] != tenant:
            raise ValueError('tenant mismatch')
        asset = ident(row['asset'])
        report = parse_store(row['report'])
        principal = row['principal']
        if report['location'] == 'CurrentUser':
            principal = ident(principal)
        elif principal is not None:
            raise ValueError('machine store must not have a principal')
        scope = (asset, report['location'], principal or '', report['store'])
        if scope in stores:
            raise ValueError('duplicate store snapshot')
        reserve(1 + len(report['rows']))
        stores[scope] = {'asset': asset, 'principal': principal, 'report': report}

    return {'tenant': tenant,
            'nodes': [{'id': list(k), 'state': nodes[k]} for k in sorted(nodes)],
            'relations': sorted(edges, key=lambda e: (e['source'], e['target'])),
            'windows_aggregates': [stores[k] for k in sorted(stores)],
            'migration_precedence': [], 'coverage': 'unknown',
            'assurance': 'none', 'migration_ready': False}
