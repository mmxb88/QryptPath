"""Offline desktop UI for the MSP pilot. Tk is optional; no local web server."""
import json
import sys
import subprocess
from pathlib import Path
from .msp_pilot import assess, render_html, MAX_BYTES, LABELS
from .msp_cert_inventory import assess_store, render_store
from .msp_local_discovery import collect_windows
from .msp_tls_discovery import observe, render_tls, validate_endpoint
import threading
import queue


class Session:
    """No file writes until an explicit export; no cached result after failure."""
    def __init__(self):
        self.report = None

    def clear(self):
        self.report = None

    def analyze(self, path, tenant, horizon):
        self.clear()
        path = Path(path)
        fmt = path.suffix.lower().lstrip('.')
        if fmt not in ('csv', 'json'):
            raise ValueError('CSV or JSON required')
        if fmt == 'json' and tenant:
            raise ValueError('JSON already declares tenant')
        with path.open('rb') as stream:
            raw = stream.read(MAX_BYTES+1)
        self.report = assess(raw, fmt, horizon, tenant or None)
        return self.report

    def analyze_certificates(self, path):
        self.clear()
        with Path(path).open('rb') as stream:
            raw = stream.read(2_000_001)
        self.report = assess_store(raw)
        return self.report

    def export(self, path, fmt, language):
        if self.report is None:
            raise ValueError('analyze inventory first')
        if fmt == 'html':
            if self.report.get('schema')=='qryptpath-msp-tls-observation-1':
                body=render_tls(self.report,language)
            else:
                body = render_store(self.report, language) if 'location' in self.report else render_html(self.report, language)
        elif fmt == 'json':
            body = json.dumps(self.report, ensure_ascii=False, indent=2, sort_keys=True)
        else:
            raise ValueError('unsupported export')
        with Path(path).open('x', encoding='utf-8', newline='\n') as stream:
            stream.write(body+'\n')


def build(root):
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    import csv

    class Desktop:
        def __init__(self):
            self.session = Session()
            self.generation = 0
            self.tls_busy = False
            self.path = tk.StringVar()
            self.tenant = tk.StringVar()
            self.lo = tk.StringVar(value='60')
            self.hi = tk.StringVar(value='180')
            self.language = tk.StringVar(value='fr')
            self.status = tk.StringVar(value='Importez un inventaire CSV ou JSON.')
            root.title('QryptPath | MSP Pilot')
            root.geometry('1060x670')
            root.minsize(700, 480)
            page = ttk.Frame(root, padding=20)
            page.pack(fill='both', expand=True)
            page.columnconfigure(1, weight=1)
            page.rowconfigure(7, weight=1)
            ttk.Label(page, text='QryptPath  /  MSP PILOT', font=('TkDefaultFont', 20, 'bold')).grid(row=0,column=0,columnspan=3,sticky='w',pady=(0,14))
            ttk.Label(page, text='Inventaire non vérifié · analyse locale · aucune migration automatique', wraplength=650).grid(row=1,column=0,columnspan=3,sticky='w',pady=(0,14))
            ttk.Label(page,text='Inventaire').grid(row=2,column=0,sticky='w')
            ttk.Entry(page,textvariable=self.path,state='readonly').grid(row=2,column=1,sticky='ew',padx=8)
            ttk.Button(page,text='Parcourir…',command=self.choose).grid(row=2,column=2)
            ttk.Label(page,text='Client (CSV uniquement)').grid(row=3,column=0,sticky='w',pady=8)
            self.tenant_entry=ttk.Entry(page,textvariable=self.tenant)
            self.tenant_entry.grid(row=3,column=1,sticky='ew',padx=8)
            controls=ttk.Frame(page)
            controls.grid(row=4,column=0,columnspan=3,sticky='w',pady=8)
            ttk.Label(controls,text='Horizon hypothétique (mois)').pack(side='left')
            ttk.Entry(controls,width=6,textvariable=self.lo).pack(side='left',padx=8)
            ttk.Label(controls,text='à').pack(side='left')
            ttk.Entry(controls,width=6,textvariable=self.hi).pack(side='left',padx=8)
            ttk.Label(controls,text='Rapport').pack(side='left',padx=(20,4))
            ttk.Combobox(controls,textvariable=self.language,values=('fr','en'),state='readonly',width=5).pack(side='left')
            actions=ttk.Frame(page)
            actions.grid(row=5,column=0,columnspan=3,sticky='w',pady=8)
            self.analyze_button=ttk.Button(actions,text='Analyser',command=self.analyze)
            self.analyze_button.pack(side='left')
            ttk.Button(actions,text='Importer certificats',command=self.certificates).pack(side='left',padx=8)
            self.html_button=ttk.Button(actions,text='Exporter HTML',command=lambda:self.save('html'),state='disabled')
            self.html_button.pack(side='left',padx=8)
            self.json_button=ttk.Button(actions,text='Exporter JSON',command=lambda:self.save('json'),state='disabled')
            self.json_button.pack(side='left')
            self.collect_button=ttk.Button(actions,text='Collecter Windows',command=self.collect,state='normal' if sys.platform=='win32' else 'disabled')
            self.collect_button.pack(side='left',padx=8)
            self.tls_button=ttk.Button(actions,text='Observer TLS',command=self.tls_dialog)
            self.tls_button.pack(side='left',padx=8)
            ttk.Button(page,text='Centre de contrôle MSP',command=self.workspace).grid(row=0,column=2,sticky='e')
            self.summary=ttk.Label(page,text='Aucun résultat',font=('TkDefaultFont',12,'bold'),wraplength=650)
            self.summary.grid(row=6,column=0,columnspan=3,sticky='w',pady=8)
            table=ttk.Frame(page)
            table.grid(row=7,column=0,columnspan=3,sticky='nsew')
            table.rowconfigure(0,weight=1)
            table.columnconfigure(0,weight=1)
            self.tree=ttk.Treeview(table,columns=('id','algorithm','classification','criticality','finish'),show='headings')
            for col,label,width in [('id','Actif',180),('algorithm','Algorithme',130),('classification','Classification',290),('criticality','Criticité',80),('finish','Fin (mois)',90)]:
                self.tree.heading(col,text=label)
                self.tree.column(col,width=width,minwidth=70)
            scroll=ttk.Scrollbar(table,orient='vertical',command=self.tree.yview)
            horizontal=ttk.Scrollbar(table,orient='horizontal',command=self.tree.xview)
            self.tree.configure(yscrollcommand=scroll.set,xscrollcommand=horizontal.set)
            self.tree.grid(row=0,column=0,sticky='nsew')
            scroll.grid(row=0,column=1,sticky='ns')
            horizontal.grid(row=1,column=0,sticky='ew')
            ttk.Label(page,textvariable=self.status,wraplength=650).grid(row=8,column=0,columnspan=3,sticky='w',pady=12)
            ttk.Label(page,text='© 2026 Maher Daoud-Brikci · MIT · Profil pilote').grid(row=9,column=0,columnspan=3,sticky='w')
            for var in (self.path,self.tenant,self.lo,self.hi):
                var.trace_add('write',self.invalidate)

        def workspace(self):
            from .msp_workspace_desktop import open_window
            return open_window(root)

        def invalidate(self,*args):
            self.generation += 1
            self.session.clear()
            children=self.tree.get_children()
            if children: self.tree.delete(*children)
            self.summary.configure(text='Aucun résultat')
            for col,label in [('id','Actif'),('algorithm','Algorithme'),('classification','Classification'),('criticality','Criticité'),('finish','Fin (mois)')]:
                self.tree.heading(col,text=label)
            self.html_button.configure(state='disabled')
            self.json_button.configure(state='disabled')
            self.status.set('Analyse requise.')

        def choose(self):
            path=filedialog.askopenfilename(parent=root,filetypes=[('Inventaires','*.csv *.json')])
            if path:
                self.path.set(path)
                self.tenant.set('')
                self.tenant_entry.configure(state='normal' if Path(path).suffix.lower()=='.csv' else 'disabled')

        def analyze(self):
            self.invalidate()
            try:
                if not self.path.get(): raise ValueError('select inventory')
                horizon=[int(self.lo.get()),int(self.hi.get())]
                r=self.session.analyze(self.path.get(),self.tenant.get(),horizon)
            except (ValueError,TypeError,OSError,RecursionError,csv.Error) as exc:
                self.status.set('Inventaire refusé : '+type(exc).__name__)
                messagebox.showerror('Analyse refusée','Vérifiez le fichier, le client et les paramètres.',parent=root)
                return
            by_id={a['id']:a for a in r['analysis']['assets']}
            for key in r['review_order']:
                a=by_id[key]
                self.tree.insert('','end',values=(key,a['algorithm'],LABELS[a['classification']][0],a['criticality'],a['earliest_finish_months']))
            self.summary.configure(text=f"{r['inventory_size']} actifs · {r['counts']['quantum-vulnerable']} vulnérables · {r['counts']['unknown-review-required']} inconnus · chemin critique {r['critical_path_months']} mois")
            self.html_button.configure(state='normal')
            self.json_button.configure(state='normal')
            self.status.set('Analyse terminée. Les rapports locaux sont en clair : protéger leur accès.')

        def certificates(self):
            path=filedialog.askopenfilename(parent=root,filetypes=[('Inventaire certificats','*.json')])
            if not path: return
            self.invalidate()
            self.path.set('')
            try:
                r=self.session.analyze_certificates(path)
            except (ValueError,TypeError,OSError,RecursionError) as exc:
                self.status.set('Inventaire certificats refusé : '+type(exc).__name__)
                messagebox.showerror('Import refusé','Vérifiez le rapport du collecteur Windows.',parent=root)
                return
            self.show_certificate_report(r)

        def collect(self):
            dialog=tk.Toplevel(root)
            dialog.title('Collecte locale en lecture seule')
            dialog.transient(root)
            ttk.Label(dialog,text='Sélectionnez uniquement un magasin autorisé.',padding=12).pack()
            location=tk.StringVar(value='CurrentUser')
            store=tk.StringVar(value='Root')
            ttk.Combobox(dialog,textvariable=location,values=('CurrentUser','LocalMachine'),state='readonly').pack(padx=12,pady=6)
            ttk.Combobox(dialog,textvariable=store,values=('My','CA','Root'),state='readonly').pack(padx=12,pady=6)
            def confirm():
                scope=(location.get(),store.get())
                if not messagebox.askyesno('Autorisation','Confirmez-vous la lecture des métadonnées de ce magasin local autorisé ?',parent=dialog):
                    return
                dialog.destroy()
                self.collect_scope(*scope)
            ttk.Button(dialog,text='Collecter',command=confirm).pack(pady=8)
            ttk.Button(dialog,text='Annuler',command=dialog.destroy).pack(pady=(0,12))
            dialog.grab_set()

        def collect_scope(self,location,store):
            self.invalidate()
            self.path.set('')
            self.status.set('Collecte locale en cours (20 secondes maximum pour le processus)…')
            root.update_idletasks()
            try:
                r=collect_windows(location,store)
            except (ValueError,TypeError,OSError,KeyError,RecursionError,subprocess.SubprocessError) as exc:
                self.status.set('Collecte refusée : '+type(exc).__name__)
                messagebox.showerror('Collecte refusée','Vérifiez les autorisations, le magasin et la politique PowerShell. Aucun contournement automatique.',parent=root)
                return
            self.session.report=r
            self.show_certificate_report(r)

        def show_certificate_report(self,r):
            for col,label in [('id','Champ'),('algorithm','Algorithme'),('classification','Classification'),('criticality','Nombre'),('finish','OID')]:
                self.tree.heading(col,text=label)
            for row in r['rows']:
                for a in row['classification']:
                    self.tree.insert('','end',values=(a['field'],a['algorithm'] or a['oid'],a['classification'],row['count'],a['oid']))
            self.summary.configure(text=f"{r['total']} certificats observés · {r['counts']['public-key']['classical']} clés classiques · {r['counts']['certificate-signature']['classical']} signatures classiques")
            self.html_button.configure(state='normal')
            self.json_button.configure(state='normal')
            self.status.set('Métadonnées agrégées non vérifiées. Chaque ligne représente un champ algorithmique, pas un certificat distinct.')

        def tls_dialog(self):
            if self.tls_busy: return
            dialog=tk.Toplevel(root)
            dialog.title('Observation TLS autorisée')
            dialog.transient(root)
            host=tk.StringVar()
            port=tk.StringVar(value='443')
            ca=tk.StringVar()
            for label,var in [('Serveur DNS ou IP',host),('Port',port),('CA privée facultative (PEM)',ca)]:
                ttk.Label(dialog,text=label).pack(padx=12,pady=(8,0))
                ttk.Entry(dialog,textvariable=var,width=48).pack(padx=12,pady=4)
            def select_ca():
                path=filedialog.askopenfilename(parent=dialog,filetypes=[('Certificats PEM','*.pem *.crt'),('Tous','*')])
                if path: ca.set(path)
            ttk.Button(dialog,text='Choisir CA…',command=select_ca).pack()
            def confirm():
                try:
                    endpoint=validate_endpoint(host.get(),int(port.get()))
                except (ValueError,TypeError):
                    messagebox.showerror('Serveur invalide','Saisissez un nom DNS ou une IP et un port.',parent=dialog)
                    return
                if not messagebox.askyesno('Autorisation',f'Confirmez-vous la permission de connecter {endpoint[0]}:{endpoint[1]}, y compris ses adresses résolues ? Une seule observation TLS, sans requête applicative.',parent=dialog): return
                cafile=ca.get() or None
                dialog.destroy()
                self.start_tls(*endpoint,cafile=cafile,authorized=True)
            ttk.Button(dialog,text='Observer',command=confirm).pack(pady=8)
            ttk.Button(dialog,text='Annuler',command=dialog.destroy).pack(pady=(0,12))
            dialog.grab_set()

        def start_tls(self,host,port,cafile=None,*,authorized=False):
            if authorized is not True or self.tls_busy: return
            host,port=validate_endpoint(host,port)
            self.invalidate()
            self.path.set('')
            token=self.generation
            self.tls_busy=True
            self.tls_button.configure(state='disabled')
            self.status.set('Observation TLS en cours…')
            result=queue.Queue(maxsize=1)
            def worker():
                try: result.put((True,observe(host,port,authorized=True,cafile=cafile)))
                except (ValueError,TypeError,OSError,RecursionError) as exc: result.put((False,type(exc).__name__))
            def poll():
                try: ok,value=result.get_nowait()
                except queue.Empty:
                    root.after(50,poll)
                    return
                self.tls_busy=False
                self.tls_button.configure(state='normal')
                if token!=self.generation: return
                if not ok:
                    self.status.set('Observation TLS refusée : '+value)
                    return
                self.session.report=value
                self.show_tls_report(value)
            threading.Thread(target=worker,daemon=True).start()
            root.after(50,poll)

        def show_tls_report(self,r):
            for col,label in [('id','Serveur'),('algorithm','Protocole'),('classification','Suite TLS'),('criticality','Confiance'),('finish','PQC')]:
                self.tree.heading(col,text=label)
            self.tree.insert('','end',values=(f"{r['host']}:{r['port']}",r['protocol'],r['cipher_suite'],'Profil vérifié','Inconnu'))
            self.summary.configure(text='Connexion TLS observée · statut post-quantique inconnu')
            self.html_button.configure(state='normal')
            self.json_button.configure(state='normal')
            self.status.set('Un seul échange TLS. Groupe négocié, signature et révocation non établis.')

        def save(self,fmt):
            if self.session.report is None: return
            path=filedialog.asksaveasfilename(parent=root,defaultextension='.'+fmt,filetypes=[(fmt.upper(),'*.'+fmt)])
            if not path: return
            try:
                self.session.export(path,fmt,self.language.get())
            except (ValueError,OSError) as exc:
                messagebox.showerror('Export refusé','Choisissez un nouveau fichier accessible. Aucun écrasement autorisé.',parent=root)
                self.status.set('Export refusé : '+type(exc).__name__)
                return
            self.status.set('Rapport enregistré localement.')

    return Desktop()


def main():
    import sys
    try:
        import tkinter as tk
    except ImportError:
        print('Tkinter unavailable; use python -m qryptpath.msp_pilot instead.',file=sys.stderr)
        return 2
    try:
        root=tk.Tk()
    except tk.TclError:
        print('Desktop unavailable; use python -m qryptpath.msp_pilot instead.',file=sys.stderr)
        return 2
    build(root)
    root.mainloop()
    return 0


if __name__=='__main__':
    raise SystemExit(main())
