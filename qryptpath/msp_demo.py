"""Read-only MSP demonstration. All assets and financial inputs are fictional."""
import argparse
from html import escape
from itertools import product
from pathlib import Path
from .core import integer, plan
from .pqc_lab_admission import plan_lab_supported, profile
from .scheduler_coupled import digest


def demo(log, budget=120, staff=1):
    integer(budget, 0, 1000); integer(staff, 1, 4)
    assets = [dict(id=k, role=r, algorithm=a, duration_months=d, confidentiality_months=c,
                   criticality=v, depends_on=[], evidence='fictional') for k,r,a,d,c,v in [
        ('edge-a','key-establishment','X25519',2,120,5),('edge-b','key-establishment','ECDH',2,84,4),
        ('issuing-ca','signature','RSA',4,None,5),('archive','symmetric','AES-256',0,120,3),
        ('legacy-vpn','unknown','unknown',3,None,4)]]
    inventory = plan(dict(tenant='demo-msp',assets=assets), [60,120])
    tasks = [dict(id=k, deadline=8, depends_on=[], alternatives=[dict(id='hybrid',duration=d,demands={'staff':1},cost=c,margin_offset=0)]) for k,d,c in [('edge-a',3,55),('edge-b',2,45)]]
    doc = dict(tenant='demo-msp',horizon=8,capacities={'staff':[staff]*8},budget=budget,tasks=tasks)
    policy = dict(tenant='demo-msp',version='demo-v1',approvals=[dict(task=t['id'],alternative='hybrid',reference='fictional-approval') for t in tasks])
    states = ['initial','during:hybrid','after:hybrid']
    matrix = dict(input_sha256=digest([doc,policy]),links=[dict(left='edge-a',right='edge-b',allowed=[list(p) for p in product(states,repeat=2)])])
    requirements = dict(input_sha256=digest([doc,policy,matrix]),records=[dict(task=t['id'],alternative='hybrid',profile=profile()) for t in tasks])
    result = plan_lab_supported(doc,policy,matrix,requirements,log,expected_version='demo-v1')
    return dict(inventory=inventory,algorithms={a['id']:a['algorithm'] for a in assets},result=result,budget=budget,staff=staff,horizon=8)


def render(data):
    e = lambda x: escape(str(x), quote=True)
    inv = data['inventory']['assets']; result = data['result']; candidate = result['candidate'] or {}
    schedule = candidate.get('schedule'); objective = candidate.get('objective')
    labels = {'quantum-vulnerable':'Vulnérable au quantique','pqc-algorithm-reported':'PQC déclaré','symmetric-policy-review':'Politique à revoir','unknown-review-required':'Inconnu — à examiner'}
    risk = ''.join(f'<tr><td>{e(a["id"])}</td><td>{e(data["algorithms"][a["id"]])}</td><td>{e(labels[a["classification"]])}</td><td>{e(a["criticality"])}/5</td><td>Fictif</td></tr>' for a in inv)
    bars = ''.join(f'<div class="lane"><b>{e(p["id"])}</b><div class="track"><span style="grid-column:{integer(p["start"],0,7)+1} / {integer(p["finish"],1,8)+1}">{e(p["start"])}–{e(p["finish"])}</span></div></div>' for p in (schedule or []))
    cost = e(objective[2]) if objective else '—'; duration = e(objective[1]) if objective else '—'
    count = sum(a['classification']=='quantum-vulnerable' for a in inv)
    return f'''<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="author" content="Maher Daoud-Brikci"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>QryptPath | MSP Lab</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#101821;color:#eaf0f6;font:15px/1.5 system-ui,sans-serif}}main{{max-width:1100px;margin:auto;padding:28px 20px 60px}}header{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;border-bottom:1px solid #334151;padding-bottom:18px}}.brand{{font-size:23px;font-weight:800;letter-spacing:-1px}}.accent{{color:#6de5d2}}small,.muted{{color:#a9bdce}}nav{{display:flex;gap:18px;flex-wrap:wrap}}a{{color:#6de5d2}}h1{{font-size:clamp(28px,5vw,46px);line-height:1.1;margin:32px 0 12px}}h2{{font-size:20px;margin-top:0}}.notice{{border-left:3px solid #f5bf6b;background:#242930;padding:12px 16px;margin:22px 0;color:#fce3bd}}.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:12px}}.tile,section{{background:#192530;border:1px solid #334151;border-radius:12px;padding:18px}}.tile strong{{display:block;font-size:32px}}section{{margin-top:18px}}.scroll{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;min-width:540px}}td,th{{text-align:left;padding:11px;border-bottom:1px solid #334151}}th{{font-size:12px;color:#a9bdce}}.lane{{display:grid;grid-template-columns:80px 1fr;gap:12px;align-items:center;margin:10px 0}}.track{{display:grid;grid-template-columns:repeat(8,1fr);background:#101821;border-radius:6px;min-height:36px}}.track span{{background:#6de5d2;color:#102b2a;font-weight:700;border-radius:5px;text-align:center;padding:7px 0;white-space:nowrap}}details{{border-top:1px solid #334151;padding:14px 0;overflow-wrap:anywhere}}summary{{cursor:pointer;font-weight:650}}code{{color:#a9bdce;overflow-wrap:anywhere}}footer{{margin-top:24px;color:#a9bdce}}@media(max-width:500px){{main{{padding:18px 12px 32px}}section,.tile{{padding:14px}}nav{{gap:12px}}}}
</style></head><body><main><header><div class="brand">Qrypt<span class="accent">Path</span> <small> / MSP LAB</small></div><nav><a href="#inventory">Inventaire</a><a href="#migration">Migration</a><a href="#evidence">Preuves</a></nav></header><h1>Préparer la transition<br>post-quantique.</h1><p class="muted">Portefeuille démo · analyse locale · lecture seule</p><div class="notice">Démonstration fictive. Aucune infrastructure cliente examinée. Aucune migration autorisée.</div><div class="metrics"><div class="tile"><small>Actifs fictifs</small><strong>{len(inv)}</strong></div><div class="tile"><small>Vulnérables</small><strong>{count}</strong></div><div class="tile"><small>Durée simulée (périodes)</small><strong>{duration}</strong></div><div class="tile"><small>Coût fictif (unités)</small><strong>{cost}</strong></div></div><section id="inventory"><h2>01 / Inventaire cryptographique</h2><div class="scroll"><table><thead><tr><th>Actif</th><th>Algorithme</th><th>Classification</th><th>Criticité</th><th>Source</th></tr></thead><tbody>{risk}</tbody></table></div><p class="muted">Horizon de risque hypothétique : 60–120 mois, sans prévision de disponibilité quantique.</p></section><section id="migration"><h2>02 / Calendrier de migration</h2><p>Statut du modèle : <b>{e(result['status'])}</b> · Budget {e(data['budget'])} unités · Équipe {e(data['staff'])}</p>{bars or '<p>Aucun calendrier admis.</p>'}<p class="muted">Deux passerelles seulement. Horizon : 8 périodes abstraites. Autres actifs, dépendances réelles et restauration hors périmètre.</p></section><section id="evidence"><h2>03 / Niveaux de preuve</h2><details open><summary>Laboratoire historique — profil exact</summary><p>NSS 3.110 → OpenSSL 3.5.5 · TLS 1.3 · X25519MLKEM768 · ECDSA-P256 · boucle locale.</p><p>{e(result['matched_approvals'])} alternatives fictives correspondant au profil observé. Pas de preuve cryptographique sur les actifs fictifs.</p><code>SHA-256 : {e(result['lab_log_sha256'])}</code></details><details><summary>Modèle de compatibilité</summary><p>Approbations et matrice synthétiques. Le calendrier est calculé par le moteur QryptPath; aucune validation opérationnelle.</p></details><details><summary>Production — non qualifiée</summary><p>Identité des actifs, preuves fraîches, compatibilité réelle, récupération et autorisation client non établies. L'authentification ML-DSA indépendante n'est pas démontrée ici.</p></details></section><footer>QryptPath R5.1 · démonstration hors ligne · aucun service externe<br>© 2026 Maher Daoud-Brikci · MIT</footer></main></body></html>'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log',required=True,type=Path); parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--budget',type=int,default=120); parser.add_argument('--staff',type=int,default=1)
    args=parser.parse_args()
    with args.log.open('rb') as f: log=f.read(65537)
    args.output.write_text(render(demo(log,args.budget,args.staff)),encoding='utf-8')


if __name__ == '__main__': main()
