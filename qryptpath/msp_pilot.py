"""QryptPath MSP Pilot: offline inventory assessment and migration report."""
import argparse
import csv
import hashlib
import io
import json
import sys
from collections import Counter
from html import escape
from pathlib import Path
from .core import plan
from .msp_report_publish import publish_report
from .__main__ import unique_pairs

VERSION = "0.1.0-pilot.1"
MAX_BYTES = 4_000_000
FIELDS = ("id", "role", "algorithm", "duration_months", "confidentiality_months",
          "criticality", "depends_on", "evidence")
CLASS_ORDER = {"quantum-vulnerable": 0, "unknown-review-required": 1,
               "symmetric-policy-review": 2, "pqc-algorithm-reported": 3}
LABELS = {
    "quantum-vulnerable": ("Vulnérable au quantique", "Quantum-vulnerable"),
    "unknown-review-required": ("Inconnu — à examiner", "Unknown — review required"),
    "symmetric-policy-review": ("Politique symétrique à examiner", "Symmetric policy review"),
    "pqc-algorithm-reported": ("PQC déclaré, non vérifié", "PQC reported, not verified"),
}
ACTIONS = {
    "quantum-vulnerable": ("Évaluer une alternative et valider les dépendances.", "Evaluate an alternative and validate dependencies."),
    "unknown-review-required": ("Identifier l’algorithme et obtenir une preuve.", "Identify the algorithm and obtain evidence."),
    "symmetric-policy-review": ("Vérifier la politique, les clés et leur cycle de vie.", "Review policy, keys and their lifecycle."),
    "pqc-algorithm-reported": ("Confirmer l’implémentation et l’interopérabilité.", "Confirm implementation and interoperability."),
}


def read_inventory(raw, fmt, tenant=None, *, csv_delimiter=","):
    if type(raw) is not bytes or len(raw) > MAX_BYTES:
        raise ValueError("inventory too large or invalid")
    text = raw.decode("utf-8-sig")
    if fmt == "json":
        if tenant is not None:
            raise ValueError("JSON already declares tenant")
        return json.loads(text, object_pairs_hook=unique_pairs)
    if fmt != "csv" or tenant is None:
        raise ValueError("CSV requires explicit tenant")
    if csv_delimiter not in (",", ";"):
        raise ValueError("invalid CSV separator")
    reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=csv_delimiter, strict=True)
    if reader.fieldnames is None or len(reader.fieldnames) != len(FIELDS) or set(reader.fieldnames) != set(FIELDS):
        raise ValueError("invalid CSV columns")
    rows = []
    for row in reader:
        if len(rows) >= 10000 or None in row or any(v is None for v in row.values()):
            raise ValueError(f"invalid CSV row at line {reader.line_num}")
        for field in ("duration_months", "confidentiality_months", "criticality"):
            val = row[field]
            if field == "confidentiality_months" and val == "":
                row[field] = None
            elif not val.isascii() or not val.isdecimal() or len(val) > 4:
                raise ValueError(f"invalid CSV integer at line {reader.line_num}: {field}")
            else:
                row[field] = int(val)
        row["depends_on"] = row["depends_on"].split("|") if row["depends_on"] else []
        rows.append(row)
    return {"tenant": tenant, "assets": rows}


REVIEW_POLICY="scenario-exposure-v1"

def review_sort_key(row):
    """Indicative review order, not a risk score or execution order."""
    classification=row["classification"]
    margin=row["margin_months"]
    # Within the classical class, prioritize positive exposure in all scenarios,
    # then some scenarios, exact boundary, missing estimate, and negative margin.
    # Keep unknown estimates visible; never equate them with a favorable margin.
    if classification=="quantum-vulnerable":
        if margin is None:band=3
        elif margin[0]>0:band=0
        elif margin[1]>0:band=1
        elif margin[1]==0:band=2
        else:band=4
    else:band=0
    return (CLASS_ORDER[classification],band,-row["criticality"],
            -margin[1] if margin is not None else 0,row["id"])

def assess(raw, fmt, horizon, tenant=None, *, csv_delimiter=","):
    doc = read_inventory(raw, fmt, tenant, csv_delimiter=csv_delimiter)
    result = plan(doc, horizon)
    source = {a["id"]: a for a in doc["assets"]}
    rows = result["assets"]
    for row in rows:
        asset = source[row["id"]]
        row.update(role=asset["role"], algorithm=asset["algorithm"].upper(),
                   duration_months=asset["duration_months"])
    counts = Counter(row["classification"] for row in rows)
    ranked = sorted(rows, key=review_sort_key)
    return dict(version=VERSION, source_sha256=hashlib.sha256(raw).hexdigest(),
                evidence_verified=False, migration_authorized=False,
                inventory_size=len(rows), counts={k: counts[k] for k in CLASS_ORDER},
                critical_path_months=max((r["earliest_finish_months"] for r in rows), default=0),
                review_policy=REVIEW_POLICY, review_order=[r["id"] for r in ranked], analysis=result)


def render_html(report, language):
    if language not in ("fr", "en"):
        raise ValueError("invalid language")
    from .msp_dashboard import dashboard
    dashboard(report, report['analysis']['tenant'])
    lang = 0 if language == "fr" else 1
    def tr(a, b): return (a,b)[lang]
    def e(value): return escape(str(value), quote=True)
    analysis = report["analysis"]
    rows = {r["id"]:r for r in analysis["assets"]}
    cells = []
    for key in report["review_order"]:
        r = rows[key]
        margin = r["margin_months"]
        vals = (key, r["role"], r["algorithm"], LABELS[r["classification"]][lang],
                r["criticality"], r["earliest_finish_months"], " / ".join(map(str,margin)) if margin is not None else "—",
                ", ".join(r["depends_on"]) or "—", r["evidence"], ACTIONS[r["classification"]][lang])
        cells.append("<tr>"+"".join("<td>"+e(v)+"</td>" for v in vals)+"</tr>")
    headers = tr(
        ("Actif","Rôle","Algorithme","Classification","Criticité","Fin (mois)","Marge (mois)","Dépendances","Référence","Action proposée"),
        ("Asset","Role","Algorithm","Classification","Criticality","Finish (months)","Margin (months)","Dependencies","Reference","Proposed action"))
    metrics = "".join(f"<div class='tile'><small>{e(LABELS[k][lang])}</small><strong>{v}</strong></div>" for k,v in report["counts"].items())
    warning = tr("Inventaire fourni, non vérifié. Aucun audit de conformité, aucune migration autorisée. L’horizon est un scénario, pas une prévision quantique. Le calendrier est une borne inférieure selon les dépendances, sans contrainte de ressources. L’ordre de revue est indicatif : exposition selon les scénarios, criticité et données manquantes ; il ne constitue pas un ordre d’exécution.",
                 "Supplied, unverified inventory. No compliance audit or migration authorization. Horizon is a scenario, not a quantum forecast. Schedule is a dependency-only lower bound without resource constraints. Review order is indicative: scenario exposure, criticality and missing estimates; it is not an execution order.")
    return f"""<!doctype html><html lang="{language}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>QryptPath MSP</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#f2f5f8;color:#172d40;font:15px/1.55 system-ui,sans-serif}}main{{max-width:1280px;margin:auto;padding:24px}}header{{border-bottom:1px solid #ccd8e2;padding:18px 0;color:#12665d;font-weight:800}}h1{{font-size:clamp(28px,4vw,44px);margin:24px 0 4px}}.notice{{background:#fff5df;border-left:4px solid #b77922;padding:14px;margin:20px 0}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}}.tile,section{{background:white;border:1px solid #d8e1e9;border-radius:12px;padding:16px}}.tile strong{{display:block;font-size:34px}}section{{margin-top:18px}}.scroll{{overflow:auto}}table{{border-collapse:collapse;min-width:1050px;width:100%}}th,td{{text-align:left;padding:10px;border-bottom:1px solid #e2e8ef;vertical-align:top;overflow-wrap:anywhere}}th{{background:#edf3f6}}footer{{margin:24px 0;overflow-wrap:anywhere;color:#53677b}}@media print{{body{{background:white}}main{{max-width:none;padding:0}}table{{min-width:0;font-size:8pt}}th,td{{padding:4px}}tr{{break-inside:avoid}}.scroll{{overflow:visible}}}}
</style></head><body><main><header>QryptPath / MSP PILOT · {VERSION}</header><h1>{tr('Plan de migration post-quantique','Post-quantum migration plan')}</h1><p>{e(analysis['tenant'])} · {report['inventory_size']} {tr('actifs','assets')} · {tr('Horizon','Horizon')} {e(analysis['horizon_months'])} {tr('mois','months')}</p><div class="notice">{e(warning)}</div><div class="grid">{metrics}<div class="tile"><small>{tr('Chemin critique (mois)','Critical path (months)')}</small><strong>{report['critical_path_months']}</strong></div></div><section><h2>{tr('Priorités de revue et dépendances','Review priorities and dependencies')}</h2><div class="scroll"><table><thead><tr>{''.join('<th>'+e(h)+'</th>' for h in headers)}</tr></thead><tbody>{''.join(cells)}</tbody></table></div></section><footer>{tr('SHA-256 de l’inventaire fourni (non signé)','Supplied inventory SHA-256 (unsigned)')}: {e(report['source_sha256'])}<br>© 2026 Maher Daoud-Brikci · MIT · {tr('Rapport local confidentiel : partager uniquement avec autorisation.','Confidential local report: share only with authorization.')}</footer></main></body></html>"""


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("inventory", type=Path)
    p.add_argument("--input-format", choices=("json","csv"), required=True)
    p.add_argument("--tenant")
    p.add_argument("--horizon", type=int, nargs=2, required=True, metavar=("MIN","MAX"))
    p.add_argument("--format", choices=("json","html"), default="html")
    p.add_argument("--language", choices=("fr","en"), default="fr")
    p.add_argument("--output", type=Path, required=True)
    a = p.parse_args(argv)
    try:
        with a.inventory.open("rb") as stream:
            raw = stream.read(MAX_BYTES+1)
        report = assess(raw, a.input_format, a.horizon, a.tenant)
        output = render_html(report,a.language) if a.format == "html" else json.dumps(report,ensure_ascii=False,indent=2,sort_keys=True)
        publish_report(a.output, (output+'\n').encode('utf-8'))
    except (ValueError, TypeError, OSError, RecursionError, csv.Error) as exc:
        print("Assessment refused: "+type(exc).__name__,file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
