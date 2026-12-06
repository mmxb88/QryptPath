"""Windows distribution entry point, with a synthetic-only executable smoke test."""
import json
import sys
import tempfile
import subprocess
import secrets
import ssl
from pathlib import Path
from qryptpath.msp_desktop import main, build
from qryptpath.msp_local_discovery import collect_windows
from qryptpath.msp_encrypted_workspace import driver, generate_key
from qryptpath.msp_windows_dpapi import protect_key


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
            key=base_tmp/'workspace.dpapi'
            wrong=base_tmp/'wrong.key'
            protect_key(secrets.token_bytes(32),key)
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
                controller.open(db,False,key_file=key)
                backup=base_tmp/'backup.db'
                recovered=base_tmp/'recovered.db'
                receipt=controller.copy(backup,key)
                if not receipt['integrity_checked'] or receipt['snapshots']!=1:
                    raise RuntimeError('encrypted backup failed')
                controller.open(backup,False,key_file=key)
                restored=controller.copy(recovered,key)
                if restored['logical_sha256']!=receipt['logical_sha256']:
                    raise RuntimeError('restored digest mismatch')
                controller.open(recovered,False,key_file=key)
                view.refresh('demo-only')
                view.lock()
                if controller.workspace is not None or view.clients.get_children():
                    raise RuntimeError('session lock failed')
                evidence.update(dpapi_key=True,backup_restore=True,session_lock=True)
                engine=driver().connect(':memory:')
                try:
                    engine.execute("PRAGMA key = 'synthetic-only'")
                    engine.execute('CREATE TABLE probe(x)')
                    version=engine.execute('PRAGMA cipher_version').fetchone()[0]
                    provider=engine.execute('PRAGMA cipher_provider_version').fetchone()[0]
                finally: engine.close()
                if not version.startswith('4.21.0') or not provider.startswith('OpenSSL 3.5.10 '):
                    raise RuntimeError('unexpected cipher runtime')
                if sys.version_info[:3]!=(3,14,10) or not ssl.OPENSSL_VERSION.startswith('OpenSSL 3.5.9 '):
                    raise RuntimeError('unexpected Python runtime')
                evidence.update(sqlcipher_provider_version=provider,python_openssl=ssl.OPENSSL_VERSION,python_version=sys.version.split()[0])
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
