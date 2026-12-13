"""Local, read-only, bilingual QryptPath decision view for scoped review records."""
import argparse
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import html
import json
from pathlib import Path
import re

ASSET_KINDS = {
    "tls": ("key-exchange", "server-auth", "issuer"),
    "ssh": ("key-exchange", "server-auth", "client-auth"),
    "pki": ("issuer",),
}
CLASSES = {
    "key-exchange": {
        "X25519": "classical", "P-256": "classical",
        "X25519MLKEM768": "hybrid", "mlkem768x25519-sha256": "hybrid",
        "ML-KEM-768": "pqc",
    },
    "server-auth": {
        "ecdsa_secp256r1_sha256": "classical", "ssh-ed25519": "classical",
        "rsa_pss_rsae_sha256": "classical", "mldsa65": "pqc", "mldsa44": "pqc",
    },
    "client-auth": {"ssh-ed25519": "classical", "ecdsa_secp256r1_sha256": "classical", "mldsa65": "pqc"},
    "issuer": {"ECDSA": "classical", "RSA": "classical", "ML-DSA-44": "pqc", "ML-DSA-65": "pqc"},
}
SOURCE_KINDS = frozenset(("native-observed", "imported", "declared"))
DIMENSIONS = frozenset(CLASSES)
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z", re.ASCII)
MAX_BYTES = 24_000_000
MAX_RECORDS = 120_000
MAX_ASSETS = 1000
AGE = timedelta(days=1)

def ident(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise ValueError("invalid opaque identifier")
    return value

def iso(value):
    if not isinstance(value, str) or len(value) != 20:
        raise ValueError("expected canonical UTC timestamp")
    parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ValueError("expected canonical UTC timestamp")
    return parsed

def no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result: raise ValueError("duplicate JSON field")
        result[key] = value
    return result

def asset_map(document):
    if not isinstance(document, dict) or set(document) != {"schema", "tenant", "assets", "records"} or document["schema"] != "qryptpath-decision-review-03":
        raise ValueError("unsupported dashboard document")
    ident(document["tenant"])
    if not isinstance(document["assets"], list) or not 1 <= len(document["assets"]) <= MAX_ASSETS:
        raise ValueError("invalid asset count")
    if not isinstance(document["records"], list) or len(document["records"]) > MAX_RECORDS:
        raise ValueError("invalid evidence count")
    assets = {}
    for item in document["assets"]:
        if not isinstance(item, dict) or set(item) != {"id", "kind", "criticality", "dependencies"}:
            raise ValueError("invalid asset fields")
        key = ident(item["id"])
        if key in assets or item["kind"] not in ASSET_KINDS or item["criticality"] not in ("standard", "high"):
            raise ValueError("invalid or duplicate asset")
        deps = item["dependencies"]
        if not isinstance(deps, list) or len(deps) > 32 or len(set(ident(d) for d in deps)) != len(deps) or key in deps:
            raise ValueError("invalid dependencies")
        assets[key] = item
    if any(dep not in assets for a in assets.values() for dep in a["dependencies"]):
        raise ValueError("missing dependency asset")
    return assets

def validate_record(r, assets, tenant):
    required = {"id", "tenant", "asset", "dimension", "value", "source_kind", "source", "observed_at"}
    if not isinstance(r, dict) or set(r) != required or r["tenant"] != tenant:
        raise ValueError("invalid source schema or tenant")
    ident(r["id"])
    ident(r["source"])
    ident(r["asset"])
    ident(r["value"])
    if r["asset"] not in assets or r["dimension"] not in ASSET_KINDS[assets[r["asset"]]["kind"]] or r["source_kind"] not in SOURCE_KINDS:
        raise ValueError("unsupported asset evidence")
    return iso(r["observed_at"])

def index_records(document, assets):
    by_asset = defaultdict(list)
    seen = {}
    for r in document["records"]:
        dt = validate_record(r, assets, document["tenant"])
        if r["id"] in seen:
            if seen[r["id"]] != r:
                raise ValueError("conflicting use of evidence identifier")
            continue
        seen[r["id"]] = r
        by_asset[r["asset"]].append((r, dt))
    return by_asset

def summarize_one(asset, records, at):
    dims = []
    for dimension in ASSET_KINDS[asset["kind"]]:
        rows = []
        freshness_values = set()
        relevant = [x for x in records if x[0]["dimension"] == dimension]
        for row, ts in sorted(relevant, key=lambda x: (x[1], x[0]["id"]), reverse=True):
            freshness = "future" if ts > at else ("stale" if at-ts > AGE else "current")
            if freshness == "current" and row["source_kind"] == "native-observed":
                freshness_values.add(row["value"])
            rows.append({**row, "freshness": freshness})
        if len(freshness_values) > 1:
            status, value = "conflict", None
        elif freshness_values:
            value = next(iter(freshness_values))
            status = CLASSES[dimension].get(value, "unknown")
        else:
            status, value = "unknown", None
        dims.append({"dimension": dimension, "status": status, "value": value, "evidence": rows})
    flags = {i["status"] for i in dims}
    partial = "classical" in flags and bool(flags & {"pqc", "hybrid"})
    if "conflict" in flags:
        action = "resolve-conflict"
    elif partial:
        action = "finish-migration"
    elif "classical" in flags:
        action = "plan-classical"
    elif "unknown" in flags:
        action = "collect-proof"
    else:
        action = "verify-remaining-gates"
    return {"asset": asset["id"], "criticality": asset["criticality"], "dimensions": dims,
            "dependencies": list(asset["dependencies"]), "partial": partial, "action": action}

def decisions(document, at):
    assets = asset_map(document)
    index = index_records(document, assets)
    summaries = {key: summarize_one(asset, index.get(key, []), at) for key, asset in assets.items()}
    # Asset definitions are declared, not proof of deployed dependencies.
    ordered = []
    awaiting = {key: set(value["dependencies"]) for key, value in assets.items()}
    # Kahn dependency order, with urgency breaking ties (rather than violating a dependency).
    weights = {"resolve-conflict": 0, "finish-migration": 1, "plan-classical": 2,
               "collect-proof": 3, "verify-remaining-gates": 4}
    rank = lambda key: (weights[summaries[key]["action"]], assets[key]["criticality"] != "high", key)
    while awaiting:
        ready = sorted((key for key, deps in awaiting.items() if not deps), key=rank)
        if not ready: raise ValueError("cycle in declared dependencies")
        first = ready[0]
        ordered.append(first)
        del awaiting[first]
        for deps in awaiting.values(): deps.discard(first)
    reverse = defaultdict(list)
    for key, row in summaries.items():
        for predecessor in row["dependencies"]: reverse[predecessor].append(key)
    for key, row in summaries.items():
        row["downstream"] = sorted(reverse[key])
        row["direct_review_blockers"] = [dep for dep in row["dependencies"] if summaries[dep]["action"] != "verify-remaining-gates"]
        row["verified_complete"] = False
    return [summaries[key] for key in ordered]

STRINGS = {
    "fr": {
        "title": "QryptPath | Décisions de migration",
        "lede": "Un ordre de revue fondé sur les observations, sans inventer les mécanismes manquants.",
        "scope": "Enregistrement local, non attesté. Vérifiez le périmètre et les preuves indépendantes avant toute modification. Dépendances déclarées, pas attestées sur les systèmes déployés.",
        "domain": "Périmètre", "question": "Quoi examiner, et dans quel ordre ?", "because": "Pourquoi ?",
        "blockers": "Dépendances directes à résoudre", "deps": "Dépendances déclarées", "downstream": "Actifs dépendants",
        "open": "Comment vérifier la fin ?", "reference": "UTC de référence", "source": "Provenance",
        "none": "Aucune dans les données", "unknown": "Inconnu", "conflict": "Contradictoire",
        "pqc": "Post-quantique observé", "classical": "Classique observé", "hybrid": "Hybride observé",
        "key-exchange": "Échange de clés", "server-auth": "Authentification du serveur",
        "client-auth": "Authentification du client", "issuer": "Signature de l’émetteur",
        "current": "Courante", "stale": "Périmée", "future": "Horodatage futur",
        "native-observed": "Observation native rapportée", "imported": "Import non attesté", "declared": "Déclaration",
        "resolve-conflict": "Résoudre les preuves contradictoires", "finish-migration": "Migration partielle : traiter les protections classiques",
        "plan-classical": "Planifier la transition des mécanismes classiques", "collect-proof": "Compléter les preuves avant de décider",
        "verify-remaining-gates": "Vérifier les critères restants",
        "gates": "Répéter les observations natives dans le périmètre exact ; lever les contradictions et les dépendances bloquantes ; vérifier séparément compatibilité, confiance et révocation. Aucune ligne n’est une preuve de migration terminée.",
    },
    "en": {
        "title": "QryptPath | Migration decisions",
        "lede": "An evidence-led review order that never invents missing mechanisms.",
        "scope": "Local record, not an attestation. Verify scope and independent evidence before any change. Declared dependencies are not verified deployed relationships.",
        "domain": "Scope", "question": "What to review, and in which order?", "because": "Why?",
        "blockers": "Direct dependencies needing review", "deps": "Declared dependencies", "downstream": "Downstream assets",
        "open": "How to verify completion?", "reference": "UTC reference time", "source": "Provenance",
        "none": "None in the supplied data", "unknown": "Unknown", "conflict": "Conflicting",
        "pqc": "Post-quantum observed", "classical": "Classical observed", "hybrid": "Hybrid observed",
        "key-exchange": "Key exchange", "server-auth": "Server authentication", "client-auth": "Client authentication", "issuer": "Issuer signature",
        "current": "Current", "stale": "Stale", "future": "Future timestamp",
        "native-observed": "Reported native observation", "imported": "Unattested import", "declared": "Declaration",
        "resolve-conflict": "Resolve contradictory evidence", "finish-migration": "Partial migration: address classical protections",
        "plan-classical": "Plan the transition of classical mechanisms", "collect-proof": "Gather evidence before deciding",
        "verify-remaining-gates": "Verify remaining gates",
        "gates": "Repeat native observations for the exact scope, resolve contradictions and blocking dependencies, and verify compatibility, trust and revocation separately. No row establishes migration completion.",
    },
}
CSS = """
*{box-sizing:border-box}body{margin:0;background:#f4f7fa;color:#142438;font:17px/1.5 system-ui,sans-serif}
main{max-width:1000px;margin:auto;padding:clamp(1rem,4vw,3rem)}
h1{line-height:1.14;font-size:clamp(2rem,7vw,3.5rem);margin:.4em 0}
h2{font-size:1.5rem;margin-top:1.5rem}.tag{color:#174e61;font-size:.86rem;font-weight:800;text-transform:uppercase;letter-spacing:.07em}
.note,article{border:1px solid #ccd9e4;background:white;border-radius:14px;padding:1rem 1.35rem;margin:1.1rem 0}
.note{background:#e5f1f2}.tag+strong{display:block}h3{margin:.25rem 0;color:#182e46}
strong,code{overflow-wrap:anywhere}summary{font-weight:650;cursor:pointer} p{margin:.45em 0}
ol,ul{padding-left:1.35rem}li{margin:.5rem 0} article.focus{border-left:6px solid #823700}
"""
def render_fixture(document, at, language):
    s = STRINGS[language]
    e = html.escape
    esc_list = lambda x: ", ".join(map(e, x)) or e(s["none"])
    output = [
        "<!doctype html>", f'<html lang="{language}"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
        f'<title>{e(s["title"])}</title><style>{CSS}</style></head><body><main>',
        f'<div class="tag">{e(s["domain"])} · {e(document["tenant"])}</div><h1>{e(s["title"])}</h1>',
        f'<p>{e(s["lede"])}</p><p class="note">{e(s["scope"])}<br>{e(s["reference"])} : {e(at.isoformat())}</p>',
        f'<h2>{e(s["question"])}</h2>',
    ]
    for number, row in enumerate(decisions(document, at), 1):
        cls = "focus" if row["partial"] or row["action"] == "resolve-conflict" else "normal"
        output.append(f'<article class="{cls}"><div class="tag">{number:02d} · {e(row["asset"])}</div><h3>{e(s[row["action"]])}</h3>')
        output.append(f'<p><strong>{e(s["blockers"])} :</strong> {esc_list(row["direct_review_blockers"])}</p>')
        output.append(f'<p>{e(s["deps"])} : {esc_list(row["dependencies"])}. {e(s["downstream"])} : {esc_list(row["downstream"])}.</p>')
        output.append(f'<details open><summary>{e(s["because"])}</summary><ul>')
        for dim in row["dimensions"]:
            output.append(f'<li><strong>{e(s[dim["dimension"]])} :</strong> {e(s[dim["status"]])}')
            if dim["value"] is not None: output.append(f' · <code>{e(dim["value"])}</code>')
            if dim["evidence"]:
                output.append(f'<details><summary>{e(s["source"])} ({len(dim["evidence"])})</summary><ul>')
                for r in dim["evidence"]:
                    output.append(f'<li><code>{e(r["id"])}</code> · {e(r["source"])} · {e(s[r["source_kind"]])} · {e(s[r["freshness"]])} · {e(r["observed_at"])} · <code>{e(r["value"])}</code></li>')
                output.append("</ul></details>")
            output.append("</li>")
        output.append("</ul></details></article>")
    output.append(f'<h2>{e(s["open"])}</h2><p>{e(s["gates"])}</p></main></body></html>')
    return "\n".join(output)+"\n"

INDEX_STATES = {
    "fr": {
        "conflict": "Observations contradictoires", "stale": "Preuve périmée", "partial": "Migration partielle",
        "verify": "Preuves à vérifier", "observed": "Observation limitée",
    },
    "en": {
        "conflict": "Conflicting observations", "stale": "Stale evidence", "partial": "Partial migration",
        "verify": "Evidence needs review", "observed": "Bounded observation",
    },
}
FIELD_LABELS = {
    "fr": ("Priorité", "Pourquoi", "Prochaine action", "Comment vérifier", "Sources indiquées", "Aucune décision dans ce périmètre"),
    "en": ("Priority", "Why", "Next action", "How to verify", "Reported sources", "No decisions in this scope"),
}
INDEX_TOKENS = {
    "OID_CONFLICT": {"fr": "Des sources rapportent des identifiants d’algorithme différents pour la même empreinte.", "en": "Sources report different algorithm identifiers for the same fingerprint."},
    "RECOLLECT_CERT": {"fr": "Relever à nouveau les métadonnées du certificat auprès d’une source native autorisée.", "en": "Recollect certificate metadata with an authorized native source."},
    "MATCH_FINGERPRINT_AND_OIDS": {"fr": "Comparer l’empreinte et les identifiants de clé et de signature ; consigner toute divergence restante.", "en": "Compare the fingerprint and key and signature identifiers; record any remaining discrepancy."},
    "STALE_TLS": {"fr": "L’observation de session n’est plus assez récente pour cette décision.", "en": "The session observation is outside the decision freshness window."},
    "REPEAT_AUTHENTICATED_SESSION": {"fr": "Répéter une session authentifiée sur le service autorisé.", "en": "Repeat an authenticated session against the authorized service."},
    "FRESH_SIGNED_SCOPE": {"fr": "Vérifier la fraîcheur, l’authentification du pair et le périmètre exact de la session.", "en": "Verify freshness, peer authentication and the exact session scope."},
    "HYBRID_CLASSICAL": {"fr": "Un échange hybride est rapporté, mais une preuve d’authentification ou de signature reste classique.", "en": "A hybrid exchange is reported, but authentication or signature evidence remains classical."},
    "PLAN_AUTHENTICATION": {"fr": "Planifier séparément la transition de l’authentification et vérifier les dépendances de confiance.", "en": "Plan authentication migration separately and review trust dependencies."},
    "VERIFY_AUTH_AND_CHAIN": {"fr": "Observer séparément la signature de session et les signatures de la chaîne de certificats, avec preuve de confiance.", "en": "Observe the session signature and certificate-chain signatures separately, with trust evidence."},
    "MISSING_TLS_DIMENSIONS": {"fr": "Le groupe ou la signature de négociation n’est pas observable dans les preuves fournies.", "en": "The group or handshake signature is not observable in the supplied evidence."},
    "COLLECT_GROUP_SIGNATURE": {"fr": "Mesurer le groupe et la signature avec un fournisseur compatible, sans déduire l’un de l’autre.", "en": "Measure the group and signature with a compatible provider; never infer one from the other."},
    "CHECK_BOTH_PROVIDER_FIELDS": {"fr": "Contrôler que les deux mécanismes sont explicitement rapportés pour la même session.", "en": "Check both mechanisms are explicitly reported for the same session."},
    "REPORTED_ONLY": {"fr": "La source rapporte l’observation sans attester le déploiement ni son usage.", "en": "The source reports an observation without attesting deployment or use."},
    "CONFIRM_DEPLOYMENT": {"fr": "Obtenir une observation native autorisée du service et confirmer son lien avec l’inventaire.", "en": "Obtain an authorized native service observation and confirm its inventory relationship."},
    "CHECK_REAL_SERVICE_SCOPE": {"fr": "Vérifier le service, le périmètre et les preuves avant de conclure à un usage ou à une migration réalisée.", "en": "Verify service identity, scope and evidence before concluding use or migration completion."},
}

def render(report, language="fr"):
    """Render a bounded index decision report as offline HTML; never execute evidence."""
    s = STRINGS[language]
    labels = FIELD_LABELS[language]
    if (not isinstance(report, dict) or
        report.get("schema") != "qryptpath-quality03-decisions-1" or
        report.get("scope") != "reported-local-evidence-only"):
        raise ValueError("invalid decision profile")
    if not isinstance(report.get("decisions"), list) or len(report["decisions"]) > 500:
        raise ValueError("decision view limit")
    def bounded(v, n=500):
        if not isinstance(v, str) or not 1 <= len(v) <= n or any(ord(c)<32 for c in v):
            raise ValueError("invalid display value")
        return html.escape(v)
    e = html.escape
    banner = [f'<div class="tag">{e(s["domain"])} · {bounded(report["tenant"],128)}</div>',
        f'<h1>{e(s["title"])}</h1><p>{e(s["lede"])}</p><p class="note">{e(s["scope"])}</p>']
    if "selection" in report:
        selection = report["selection"]
        if not isinstance(selection,dict) or set(selection) != {"fleet","machine","service","fingerprint"}:
            raise ValueError("invalid decision selection")
        selected = " / ".join(bounded(selection[k],128) for k in ("fleet","machine"))
        if selection["service"] is not None:
            selected += " · " + bounded(selection["service"],128)
        reference = bounded(report["as_of"],32)
        banner.append(f'<p>{e(s["domain"])} : {selected} · {e(s["reference"])} : {reference}</p>')
    out = ['<!doctype html>',f'<html lang="{language}"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           """<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">""",
           f'<title>{e(s["title"])}</title><style>{CSS}</style></head><body><main>', *banner, f'<h2>{e(s["question"])}</h2>']
    ordered=list(enumerate(report["decisions"]))
    for _, row in ordered:
        if not isinstance(row,dict) or type(row.get("priority")) is not int or row["priority"] not in (1,2,3) or row.get("state") not in INDEX_STATES[language]:
            raise ValueError("invalid decision fields")
    ordered.sort(key=lambda t:(t[1]["priority"],t[0]))
    if not ordered: out.append(f"<p>{e(labels[5])}</p>")
    for _, row in ordered:
        cls = "focus" if row["priority"] == 1 else "normal"
        state = INDEX_STATES[language][row["state"]]
        out.append(f'<article class="{cls}"><p class="tag">{e(labels[0])} {row["priority"]} · {e(state)}</p><h3>{bounded(row["key"],250)}</h3>')
        for i, key in enumerate(("why","action","verification"),1):
            msg=row.get(key)
            if not isinstance(msg,str): raise ValueError("invalid decision explanation")
            msg=INDEX_TOKENS.get(msg,{}).get(language,msg)
            out.append(f'<p><strong>{e(labels[i])} :</strong> {bounded(msg)}</p>')
        evidence=row.get("evidence")
        if not isinstance(evidence,list) or len(evidence)>100: raise ValueError("invalid evidence list")
        count = row.get("evidence_count",len(evidence))
        if type(count) is not int or not len(evidence) <= count <= 100_000_000:
            raise ValueError("invalid evidence total")
        short = count != len(evidence)
        counts_text = ((f"{len(evidence)} sur {count} affichées" if language=="fr" else f"{len(evidence)} of {count} shown")
                       if short else str(count))
        if evidence:
            out.append(f'<details><summary>{e(labels[4])} ({counts_text})</summary><ul>')
        elif short:
            out.append(f'<p>{e(labels[4])} ({counts_text})</p>')
        for r in evidence:
            if not isinstance(r,dict) or not isinstance(r.get("source"),str) or not re.fullmatch("[0-9a-f]{64}",r["source"]):
                raise ValueError("invalid provenance digest")
            detail=" · ".join(bounded(r[k],250) for k in ("machine","kind","identity"))
            if "evidence_id" in r:
                evidence_id = r["evidence_id"]
                if type(evidence_id) is not str or not re.fullmatch("[0-9a-f]{64}",evidence_id):
                    raise ValueError("invalid evidence identity")
                bases = {
                    "reported-validated-loopback": ("Capture de boucle locale validée à l’import, pas une attestation",
                                                     "Loopback capture validated on import, not an attestation"),
                    "reported-unattested": ("Rapport importé non attesté", "Unattested imported report"),
                }
                basis = bases.get(r["basis"])
                if basis is None or r["deployment_verified"] is not False or r["freshness"] not in (
                    "unknown","current","stale","future"
                ):
                    raise ValueError("invalid scoped evidence basis")
                when = bounded(r["reported_at"],32) if r["reported_at"] is not None else e(s["unknown"])
                detail += (f' · {e(basis[language=="en"])} · {when} ({e(s[r["freshness"]])})'
                           f' · ID <code>{evidence_id}</code>')
            out.append(f'<li>{detail} · SHA-256 <code>{r["source"]}</code></li>')
        if evidence: out.append("</ul></details>")
        out.append("</article>")
    out.append(f'<h2>{e(s["open"])}</h2><p>{e(s["gates"])}</p></main></body></html>')
    return "\n".join(out)+"\n"

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--lang", choices=STRINGS, required=True)
    p.add_argument("--as-of")
    p.add_argument("--authorized", action="store_true", required=True)
    a = p.parse_args()
    with a.input.open("rb") as f: raw = f.read(MAX_BYTES + 1)
    if not 1 <= len(raw) <= MAX_BYTES: raise ValueError("invalid dashboard input size")
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicates)
    if data.get("schema") == "qryptpath-quality03-decisions-1":
        result = render(data, a.lang)
    else:
        if a.as_of is None: raise ValueError("--as-of required for source fixture")
        result = render_fixture(data, iso(a.as_of), a.lang)
    with a.output.open("x", encoding="utf-8") as f: f.write(result)
if __name__ == "__main__":
    main()
