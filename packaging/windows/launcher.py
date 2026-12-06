"""Windows distribution entry point, with a synthetic-only executable smoke test."""
import json
import sys
import tempfile
from pathlib import Path
from qryptpath.msp_desktop import main, build
from qryptpath.msp_local_discovery import collect_windows


def smoke(output):
    import tkinter as tk
    root=tk.Tk()
    root.withdraw()
    try:
        app=build(root)
        root.update()
        base=Path(getattr(sys,'_MEIPASS',Path(__file__).resolve().parents[2]))
        sample=base/'examples'/'msp-pilot.csv'
        collector=base/'collectors'/'msp_windows_inventory.ps1'
        if not collector.is_file():
            raise RuntimeError('collector missing')
        app.path.set(str(sample))
        app.tenant.set('demo-only')
        # Analyze via the real UI handler, without user interaction.
        app.analyze_button.invoke()
        root.update()
        r=app.session.report
        if r is None or len(app.tree.get_children())!=5 or r['counts']['quantum-vulnerable']!=2:
            raise RuntimeError('synthetic UI acceptance failed')
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/'assessment.html'
            app.session.export(p,'html','en')
            if 'Post-quantum migration plan' not in p.read_text(encoding='utf-8'):
                raise RuntimeError('export failed')
        evidence={'profile':'synthetic-desktop-smoke','frozen':bool(getattr(sys,'frozen',False)),
                  'assets':r['inventory_size'],'vulnerable':r['counts']['quantum-vulnerable'],
                  'tk':str(tk.TkVersion),'collector_bundled':True,'html_export':True}
        with Path(output).open('x',encoding='utf-8') as f:
            json.dump(evidence,f,sort_keys=True)
    finally:
        root.destroy()
    return 0


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--self-test':
        raise SystemExit(smoke(sys.argv[2]))
    if len(sys.argv)!=1:
        raise SystemExit(2)
    raise SystemExit(main())
