"""Bilingual offline MSP explorer with scoped, fictional JSON exports."""
import argparse
import base64
import hashlib
import json
import re
from html import escape
from pathlib import Path
from .msp_interactive import build, scenarios, SCRIPT
from .pqc_lab_admission import profile

# Only applied to the fixed fictional demonstration, never arbitrary customer text.
TRANSLATIONS = {
    'Préparer la transition<br>post-quantique.': 'Prepare for the<br>post-quantum transition.',
    'Portefeuille démo · analyse locale · lecture seule': 'Demo portfolio · local analysis · read-only',
    'Démonstration fictive. Aucune infrastructure cliente examinée. Aucune migration autorisée.': 'Fictional demonstration. No customer infrastructure examined. No migration authorized.',
    '20 scénarios précalculés par QryptPath. Aucun calcul ni appel réseau dans le navigateur.': '20 scenarios precomputed by QryptPath. No calculation or network request in the browser.',
    'JavaScript désactivé : seul le scénario initial est affiché.': 'JavaScript disabled: only the initial scenario is displayed.',
    'Horizon de risque hypothétique : 60–120 mois, sans prévision de disponibilité quantique.': 'Hypothetical risk horizon: 60–120 months, not a prediction of quantum availability.',
    'Deux passerelles seulement. Horizon : 8 périodes abstraites. Autres actifs, dépendances réelles et restauration hors périmètre.': 'Two gateways only. Horizon: 8 abstract periods. Other assets, real dependencies and restoration are out of scope.',
    'alternatives fictives correspondant au profil observé. Pas de preuve cryptographique sur les actifs fictifs.': 'fictional alternatives matching the observed profile. No cryptographic evidence on fictional assets.',
    'Approbations et matrice synthétiques. Le calendrier est calculé par le moteur QryptPath; aucune validation opérationnelle.': 'Synthetic approvals and matrix. The schedule is computed by QryptPath; no operational validation.',
    "Identité des actifs, preuves fraîches, compatibilité réelle, récupération et autorisation client non établies. L'authentification ML-DSA indépendante n'est pas démontrée ici.": 'Asset identity, fresh evidence, real compatibility, recovery and customer authorization are not established. Independent ML-DSA authentication is not demonstrated here.',
    'Inventaire cryptographique': 'Cryptographic inventory', 'Calendrier de migration': 'Migration schedule',
    'Simulateur de migration': 'Migration simulator', 'Budget fictif (unités)': 'Fictional budget (units)',
    'Techniciens': 'Technicians', 'Actifs fictifs': 'Fictional assets', 'Vulnérables': 'Vulnerable',
    'Durée simulée (périodes)': 'Simulated duration (periods)', 'Coût fictif (unités)': 'Fictional cost (units)',
    'Statut du modèle :': 'Model status:', ' unités · Équipe ': ' units · Staff ',
    'Aucun calendrier admis.': 'No admitted schedule.', 'Vulnérable au quantique': 'Quantum-vulnerable',
    'Politique à revoir': 'Policy review required', 'Inconnu — à examiner': 'Unknown — review required',
    'PQC déclaré': 'PQC reported', '>Actif<': '>Asset<', '>Algorithme<': '>Algorithm<',
    'Criticité': 'Criticality', '>Fictif<': '>Fictional<', '>Inventaire<': '>Inventory<', '>Preuves<': '>Evidence<',
    'Niveaux de preuve': 'Evidence levels', 'Laboratoire historique — profil exact': 'Historical lab — exact profile',
    'boucle locale': 'loopback', 'Modèle de compatibilité': 'Compatibility model',
    'Production — non qualifiée': 'Production — not qualified',
    'démonstration hors ligne · aucun service externe': 'offline demonstration · no external service',
    '120 unités / 1 technicien(s)': '120 units / 1 technician(s)',
}

SCRIPT_V3 = """(() => {
  const languages = ['fr','en'];
  const reports = JSON.parse(document.getElementById('report-data').content.textContent);
  let language = 'fr', budget = '120', staff = '1';
  function update() {
    document.documentElement.lang = language;
    for (const lang of languages) {
      const root = document.getElementById('view-' + lang);
      root.hidden = lang !== language;
      root.querySelector('[data-budget]').value = budget;
      root.querySelector('[data-staff]').value = staff;
      for (const panel of root.querySelectorAll('[data-scenario]')) panel.hidden = panel.dataset.scenario !== budget + '-' + staff;
      root.querySelector('[data-selection]').textContent = budget + (lang === 'fr' ? ' unités / ' : ' units / ') + staff + (lang === 'fr' ? ' technicien(s)' : ' technician(s)');
    }
    for (const lang of languages) document.getElementById('lang-' + lang).setAttribute('aria-pressed', String(lang === language));
  }
  for (const lang of languages) {
    const root = document.getElementById('view-' + lang);
    document.getElementById('lang-' + lang).addEventListener('click', () => { language = lang; update(); });
    root.querySelector('[data-budget]').addEventListener('change', e => { budget = e.target.value; update(); });
    root.querySelector('[data-staff]').addEventListener('change', e => { staff = e.target.value; update(); });
    root.querySelector('[data-export]').addEventListener('click', () => {
      const key = budget + '-' + staff;
      if (!Object.hasOwn(reports, key)) return;
      const url = URL.createObjectURL(new Blob([JSON.stringify(reports[key], null, 2) + '\\n'], {type:'application/json'}));
      const a = document.createElement('a');
      a.href = url; a.download = 'qryptpath-fictional-' + key + '.json';
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  }
  update();
})();"""


def report(data):
    r = data['result']; c = r['candidate'] or {}
    return dict(schema='qryptpath-fictional-report-v1', fictional=True, migration_ready=False,
                project=dict(name='QryptPath', founder='Maher Daoud-Brikci', copyright_year=2026, license='MIT'),
                production_evidence_verified=False, recovery_verified=False, tenant='demo-msp',
                budget=data['budget'], staff=data['staff'], horizon=data['horizon'],
                unit='abstract-periods-and-fictional-cost-units', status=r['status'],
                inventory=data['inventory']['assets'], algorithms=data['algorithms'],
                schedule=c.get('schedule'), objective=c.get('objective'),
                model_optimal=c.get('model_optimal', False),
                evidence=dict(assurance=r['assurance'], profile=profile(), log_sha256=r['lab_log_sha256'],
                              source_commit=r['lab_source_commit'], input_sha256=r['input_sha256']))


def build_bilingual(log):
    page = build(log)
    start = page.index('<main>'); end = page.index('</main>') + len('</main>')
    main = page[start:end]
    views = []
    for lang in ('fr','en'):
        body = main
        if lang == 'en':
            for src, dest in TRANSLATIONS.items(): body = body.replace(src,dest)
        for name in ('budget','staff','selection'):
            body = body.replace('id="'+name+'"','id="'+name+'" data-'+name)
        body = re.sub(r'\b(id|for)="([a-z-]+)"',lambda m: m[1]+'="'+lang+'-'+m[2]+'"',body)
        body = re.sub(r'href="#([a-z-]+)"',lambda m: 'href="#'+lang+'-'+m[1]+'"',body)
        label = 'Exporter le scénario (JSON)' if lang == 'fr' else 'Export scenario (JSON)'
        body = body.replace('</noscript>','</noscript><button type="button" data-export>'+label+'</button>',1)
        views.append('<div id="view-'+lang+'" lang="'+lang+'"'+(' hidden' if lang=='en' else '')+'>'+body+'</div>')
    reports = {f'{b}-{s}': report(d) for (b,s),d in scenarios(log).items()}
    payload = escape(json.dumps(reports,sort_keys=True,ensure_ascii=True,allow_nan=False),quote=False)
    toolbar = '<div class="language" aria-label="Language / Langue"><button id="lang-fr" type="button" aria-pressed="true">Français</button><button id="lang-en" type="button" aria-pressed="false">English</button></div>'
    page = page[:start]+toolbar+''.join(views)+'<template id="report-data">'+payload+'</template>'+page[end:]
    old = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    new = base64.b64encode(hashlib.sha256(SCRIPT_V3.encode()).digest()).decode()
    page = page.replace('sha256-'+old,'sha256-'+new,1).replace('<script>'+SCRIPT+'</script>','<script>'+SCRIPT_V3+'</script>',1)
    page = page.replace('</style>', '.language{max-width:1100px;margin:12px auto 0;padding:0 20px;display:flex;gap:8px}button{font:inherit;border:1px solid #61758a;border-radius:8px;padding:9px 14px;background:#192530;color:#eaf0f6;cursor:pointer}button[aria-pressed=true]{border-color:#6de5d2;color:#6de5d2}button:focus-visible{outline:2px solid #6de5d2;outline-offset:2px}</style>',1)
    return page.replace('QryptPath R5.2','QryptPath R5.3')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log',required=True,type=Path); parser.add_argument('--output',required=True,type=Path)
    args = parser.parse_args()
    with args.log.open('rb') as f: log=f.read(65537)
    args.output.write_text(build_bilingual(log),encoding='utf-8')


if __name__ == '__main__': main()
