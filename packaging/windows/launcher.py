"""Windows distribution entry point, with a synthetic-only executable smoke test."""
import json
import sys
import tempfile
import subprocess
from pathlib import Path
from qryptpath.msp_desktop import main, build
from qryptpath.msp_local_discovery import collect_windows
from qryptpath.msp_encrypted_workspace import driver, generate_key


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
        with tempfile.TemporaryDirectory() as tmp:
            base_tmp=Path(tmp)
            db=base_tmp/'workspace.db'
            key=base_tmp/'workspace.key'
            wrong=base_tmp/'wrong.key'
            generate_key(key)
            generate_key(wrong)
            view=app.workspace()
            try:
                controller=view.controller
                controller.open(db,True,key_file=key)
                if not controller.encrypted: raise RuntimeError('encrypted profile required')
                if controller.save(sample,'demo-only',[60,180],0)!=1:
                    raise RuntimeError('revision failed')
                view.refresh('demo-only')
                if len(view.clients.get_children())!=1 or len(view.history.get_children())!=1:
                    raise RuntimeError('workspace widget refresh failed')
                raw=db.read_bytes()
                if raw.startswith(b'SQLite format 3') or b'demo-only' in raw:
                    raise RuntimeError('plaintext storage detected')
                controller.open(db,False,key_file=key)
                if not controller.workspace.integrity() or controller.workspace.read('demo-only',1)['report']['inventory_size']!=5:
                    raise RuntimeError('encrypted reopen or integrity failed')
                try:
                    controller.open(db,False,key_file=wrong)
                except ValueError:
                    if controller.workspace is not None: raise RuntimeError('stale workspace')
                else: raise RuntimeError('wrong key accepted')
                engine=driver().connect(':memory:')
                try: version=engine.execute('PRAGMA cipher_version').fetchone()[0]
                finally: engine.close()
                if not version.startswith('4.20.0'): raise RuntimeError('unexpected cipher version')
                evidence.update(sqlcipher_version=version,encrypted_workspace=True,wrong_key_refused=True,workspace_widgets=True)
            finally:
                view.controller.workspace=None
                view.window.destroy()
        with Path(output).open('x',encoding='utf-8') as f:
            json.dump(evidence,f,sort_keys=True)
    finally:
        root.destroy()
    return 0


def collect_report(location,store,output):
    """Explicit opt-in local collection; no implicit scan or file overwrite."""
    try:
        p=Path(output)
        if p.exists():
            raise FileExistsError('choose a new output path')
        r=collect_windows(location,store)
        with p.open('x',encoding='utf-8') as f:
            json.dump(r,f,ensure_ascii=False,indent=2,sort_keys=True)
            f.write('\n')
    except (ValueError,TypeError,OSError,KeyError,RecursionError,subprocess.SubprocessError):
        return 2
    return 0


if __name__=='__main__':
    if len(sys.argv)==3 and sys.argv[1]=='--self-test':
        raise SystemExit(smoke(sys.argv[2]))
    if len(sys.argv)==5 and sys.argv[1]=='--collect-report':
        raise SystemExit(collect_report(*sys.argv[2:]))
    if len(sys.argv)!=1:
        raise SystemExit(2)
    raise SystemExit(main())
