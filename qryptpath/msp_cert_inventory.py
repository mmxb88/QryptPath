"""Offline Windows certificate aggregate report. No certificate trust or usage inference."""
import argparse
import hashlib
import json
import sys
from html import escape
from pathlib import Path
from .windows_store import parse_store
from .__main__ import unique_pairs

MAX_BYTES=2_000_000


def assess_store(raw):
    if type(raw) is not bytes or len(raw)>MAX_BYTES:
        raise ValueError('invalid report size')
    # Windows PowerShell 5.1 redirects stdout as UTF-16LE with BOM.
    encoding='utf-16' if raw.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'
    report=parse_store(json.loads(raw.decode(encoding),object_pairs_hook=unique_pairs))
    counts={field:{'classical':0,'pqc-reported':0,'unknown':0}
            for field in ('public-key','certificate-signature')}
    for row in report['rows']:
        for a in row['classification']:
            category={'quantum-vulnerable-algorithm-reported':'classical',
                      'pqc-algorithm-reported':'pqc-reported',
                      'unknown-review-required':'unknown'}[a['classification']]
            counts[a['field']][category]+=row['count']
    return dict(report,counts=counts,source_sha256=hashlib.sha256(raw).hexdigest(),
                migration_authorized=False,coverage='unknown')


def render_store(report,language='fr'):
    if language not in ('fr','en'): raise ValueError('unsupported language')
    fr=language=='fr'
    def tr(a,b): return a if fr else b
    def e(x): return escape(str(x),quote=True)
    labels={'quantum-vulnerable-algorithm-reported':tr('Classique déclaré','Classical reported'),
            'pqc-algorithm-reported':tr('PQC déclaré','PQC reported'),
            'unknown-review-required':tr('Inconnu','Unknown')}
    rows=[]
    for row in report['rows']:
        cells=[row['count']]
        for a in row['classification']:
            cells.extend((a['algorithm'] or tr('Inconnu','Unknown'),a['oid'],labels[a['classification']]))
        rows.append('<tr>'+''.join('<td>'+e(x)+'</td>' for x in cells)+'</tr>')
    headings=tr(('Nombre','Clé publique','OID clé','État clé','Signature du certificat','OID signature','État signature'),
                ('Count','Public key','Key OID','Key status','Certificate signature','Signature OID','Signature status'))
    title=tr('Inventaire cryptographique Windows','Windows cryptographic inventory')
    note=tr('Métadonnées agrégées déclarées, non vérifiées. Les deux champs sont distincts et leurs nombres ne doivent pas être additionnés comme des certificats distincts. Aucun usage TLS, chaîne de confiance, paramètre de clé, identité, expiration, couverture complète ni sécurité post-quantique ne sont établis. Un magasin vide ne prouve pas la sécurité. Aucune migration autorisée.',
            'Reported, unverified aggregate metadata. The two fields are distinct; do not sum their counts as distinct certificates. TLS usage, trust chain, key parameters, identity, expiry, complete coverage and post-quantum security are not established. An empty store is not proof of safety. No migration authorized.')
    action=tr('Identifier les applications et les propriétaires autorisés, confirmer les usages et les dépendances, puis renseigner les durées et la criticité dans l’inventaire de migration MSP.',
              'Identify authorized applications and owners, confirm uses and dependencies, then supply durations and criticality in the MSP migration inventory.')
    return f"""<!doctype html><html lang="{language}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>{e(title)}</title><style>body{{font:15px/1.5 system-ui,sans-serif;color:#172d40;background:#f3f6f8;margin:0}}main{{max-width:1100px;margin:auto;padding:24px}}header{{font-weight:800;color:#12665d}}section{{background:white;border:1px solid #dbe4eb;border-radius:12px;padding:16px;margin:18px 0;overflow:auto}}aside{{background:#fff5df;border-left:4px solid #b77922;padding:14px}}table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:8px;border-bottom:1px solid #dbe4eb;overflow-wrap:anywhere}}footer{{overflow-wrap:anywhere;color:#53677b}}</style></head><body><main><header>QryptPath / MSP PILOT</header><h1>{e(title)}</h1><p>{e(report['location'])} / {e(report['store'])} — {report['total']} {tr('certificats observés','observed certificates')}</p><aside>{e(note)}</aside><section><table><thead><tr>{''.join('<th>'+e(h)+'</th>' for h in headings)}</tr></thead><tbody>{''.join(rows)}</tbody></table></section><h2>{tr('Prochaine action','Next action')}</h2><p>{e(action)}</p><footer>SHA-256: {e(report['source_sha256'])}<br>© 2026 Maher Daoud-Brikci · MIT</footer></main></body></html>"""


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory',type=Path)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--format',choices=('html','json'),default='html')
    p.add_argument('--language',choices=('fr','en'),default='fr')
    a=p.parse_args(argv)
    try:
        with a.inventory.open('rb') as f: raw=f.read(MAX_BYTES+1)
        report=assess_store(raw)
        body=render_store(report,a.language) if a.format=='html' else json.dumps(report,ensure_ascii=False,indent=2,sort_keys=True)
        with a.output.open('x',encoding='utf-8',newline='\n') as f: f.write(body+'\n')
    except (ValueError,TypeError,OSError,RecursionError) as exc:
        print('Certificate report refused: '+type(exc).__name__,file=sys.stderr)
        return 2
    return 0


if __name__=='__main__': raise SystemExit(main())
