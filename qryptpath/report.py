"""Offline, read-only inventory report; no migration or compliance assurance."""
import argparse
from collections import Counter
from html import escape
import json
from pathlib import Path
import sys

from .core import plan
from .__main__ import unique_pairs


LABELS = {
    'quantum-vulnerable': 'Quantum-vulnerable',
    'pqc-algorithm-reported': 'PQC reported (unverified)',
    'symmetric-policy-review': 'Symmetric policy review',
    'unknown-review-required': 'Unknown — review required',
}


def render_report(doc, horizon):
    result = plan(doc, horizon)
    rows = result['assets']
    inventory = {r['id']: r for r in doc['assets']}
    counts = Counter(r['classification'] for r in rows)
    e = lambda x: escape(str(x), quote=True)
    cards = ''.join(f'<div><strong>{counts[k]}</strong><span>{e(v)}</span></div>'
                    for k, v in LABELS.items())
    body = []
    for r in rows:
        a = inventory[r['id']]
        margin = r['margin_months']
        values = [r['id'], a['role'], a['algorithm'], LABELS[r['classification']],
                  r['urgency'], r['criticality'], r['earliest_finish_months'],
                  ' — '.join(map(str, margin)) if margin is not None else 'N/A',
                  ', '.join(r['depends_on']) or 'None', r['evidence']]
        body.append('<tr>' + ''.join(f'<td>{e(v)}</td>' for v in values) + '</tr>')
    lower = max((r['earliest_finish_months'] for r in rows), default=0)
    lo, hi = result['horizon_months']
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>QryptPath | Inventory review</title>
<style>body{{font:16px system-ui,sans-serif;color:#172b3a;background:#f3f6f8;margin:0}}main{{max-width:1400px;margin:auto;padding:32px}}header{{border-bottom:2px solid #176b72;padding-bottom:16px}}h1{{margin:0;font-size:2rem}}.muted{{color:#465968}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px;margin:24px 0}}.cards div,section{{background:white;border:1px solid #cdd8de;border-radius:8px;padding:18px}}.cards strong{{display:block;font-size:2rem}}.cards span{{display:block}}.table{{overflow:auto}}table{{border-collapse:collapse;width:100%;font-size:.875rem}}th,td{{padding:10px;text-align:left;border-bottom:1px solid #d9e2e7;vertical-align:top;overflow-wrap:anywhere}}th{{background:#e8f0f1}}section{{margin-top:16px}}@media print{{body{{background:white}}main{{padding:0}}.table{{overflow:visible}}}}</style></head>
<body><main><header><p class="muted">QRYPTPATH / OFFLINE RESEARCH PROTOTYPE</p><h1>Cryptographic inventory review</h1><p>Tenant: {e(result['tenant'])}</p></header>
<div class="cards">{cards}</div>
<section><h2>Planning assumptions</h2><p>Total assets: {len(rows)} | Dependency-only lower bound: {lower} months | Scenario horizon: {lo}–{hi} months.</p><p>{e(result['schedule'])}. {e(result['assurance'])}. Scenario horizon is an assumption, not a quantum-computer forecast. Resources, budgets and rollback are not evaluated here. No migration readiness or compliance conclusion.</p></section>
<section><h2>Asset inventory</h2><div class="table"><table><thead><tr><th>Asset</th><th>Role</th><th>Algorithm</th><th>Classification</th><th>Review priority</th><th>Criticality</th><th>Earliest finish (months)</th><th>Scenario margin (months)</th><th>Dependencies</th><th>Evidence reference</th></tr></thead><tbody>{''.join(body)}</tbody></table></div></section>
<p class="muted">Evidence references are supplied claims, not authenticated attestations. Treat this report as sensitive inventory data.</p></main></body></html>'''


def main(argv=None):
    p = argparse.ArgumentParser(description='Render an offline inventory HTML report')
    p.add_argument('inventory', type=Path)
    p.add_argument('--horizon', type=int, nargs=2, required=True)
    args = p.parse_args(argv)
    try:
        with args.inventory.open('rb') as f:
            raw = f.read(4_000_001)
        if len(raw) > 4_000_000:
            raise ValueError('inventory too large')
        report = render_report(json.loads(raw, object_pairs_hook=unique_pairs), args.horizon)
    except (ValueError, TypeError, OSError, RecursionError) as exc:
        print(f'Input rejected: {type(exc).__name__}', file=sys.stderr)
        return 2
    sys.stdout.buffer.write(report.encode('utf-8') + b'\n')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
