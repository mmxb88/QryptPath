"""Offline finite scenario explorer; every displayed plan is engine-computed."""
import argparse
import base64
import hashlib
from pathlib import Path
from .msp_demo import demo, render

BUDGETS = (80, 99, 100, 120, 200)
STAFF = (1, 2, 3, 4)
SCRIPT = """(() => {
  const budget = document.getElementById('budget');
  const staff = document.getElementById('staff');
  const panels = document.querySelectorAll('[data-scenario]');
  function update() {
    const key = budget.value + '-' + staff.value;
    for (const panel of panels) panel.hidden = panel.dataset.scenario !== key;
    document.getElementById('selection').textContent = budget.value + ' unités / ' + staff.value + ' technicien(s)';
  }
  budget.addEventListener('change', update);
  staff.addEventListener('change', update);
  update();
})();"""


def scenarios(log):
    return {(b,s): demo(log,budget=b,staff=s) for b in BUDGETS for s in STAFF}


def build(log):
    cases = scenarios(log)
    base = render(cases[120,1])
    start = base.index('<div class="metrics">')
    inv = base.index('<section id="inventory">')
    mig = base.index('<section id="migration">')
    evidence = base.index('<section id="evidence">')
    panels = []
    for (b,s), data in cases.items():
        page = render(data)
        metrics = page[page.index('<div class="metrics">'):page.index('<section id="inventory">')]
        calendar = page[page.index('<section id="migration">'):page.index('<section id="evidence">')].replace(' id="migration"','',1)
        hidden = '' if (b,s)==(120,1) else ' hidden'
        panels.append(f'<div data-scenario="{b}-{s}"{hidden}>{metrics}{calendar}</div>')
    def options(values, selected):
        return ''.join(f'<option value="{v}"'+(' selected' if v==selected else '')+f'>{v}</option>' for v in values)
    controls = ('<section id="migration"><h2>Simulateur de migration</h2>'
                '<p class="muted">20 scénarios précalculés par QryptPath. Aucun calcul ni appel réseau dans le navigateur.</p>'
                '<div class="controls"><label for="budget">Budget fictif (unités)<select id="budget">'+options(BUDGETS,120)+'</select></label>'
                '<label for="staff">Techniciens<select id="staff">'+options(STAFF,1)+'</select></label></div>'
                '<p id="selection" role="status" aria-live="polite">120 unités / 1 technicien(s)</p>'
                '<noscript>JavaScript désactivé : seul le scénario initial est affiché.</noscript></section>')
    html = base[:start]+controls+''.join(panels)+base[inv:mig]+base[evidence:]
    sha = base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
    html = html.replace("style-src 'unsafe-inline';", "style-src 'unsafe-inline'; script-src 'sha256-"+sha+"';",1)
    html = html.replace('</style>', '.controls{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:16px}.controls label{display:grid;gap:6px}.controls select{font:inherit;color:#eaf0f6;background:#101821;border:1px solid #61758a;border-radius:8px;padding:10px;width:100%}.controls select:focus-visible{outline:2px solid #6de5d2;outline-offset:2px}[hidden]{display:none!important}</style>',1)
    return html.replace('QryptPath R5.1','QryptPath R5.2').replace('</body>', '<script>'+SCRIPT+'</script></body>',1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--log', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    with args.log.open('rb') as f: log=f.read(65537)
    args.output.write_text(build(log),encoding='utf-8')


if __name__ == '__main__': main()
