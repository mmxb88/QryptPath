"""Local single-operator desktop workspace with optional SQLCipher storage."""
import csv
import os
import secrets
import json
import queue
import sqlite3
import time
from pathlib import Path
from .msp_workspace import Workspace
from .msp_encrypted_workspace import EncryptedWorkspace, load_key, generate_key, driver
from .msp_workspace_backup import copy_workspace
from .msp_windows_dpapi import protect_key, load_protected_key
from .msp_pilot import MAX_BYTES, read_inventory
from .core import identifier

ERRORS=(ValueError,TypeError,OSError,RecursionError,csv.Error,sqlite3.Error)
KEY_FILTERS=[('Clé protégée Windows','*.dpapi'),('Clé binaire','*.key'),('Tous','*')]


def read_selected_key(path):
    # Explicit file extension chooses the provider; never fall back on failure.
    if Path(path).suffix.lower()=='.tpm':raise ValueError('TPM key usage not qualified')
    if Path(path).suffix.lower()=='.dpapi':return load_protected_key(path)
    return load_key(path)


class Controller:
    def __init__(self):
        self.workspace=None
        self.read_only=False
        self.generation=0

    def lock(self):
        self.workspace=None
        self.read_only=False
        self.generation+=1

    def open(self,path,create=False,*,key_file=None,read_only=False):
        self.lock()
        if type(read_only) is not bool or (create and read_only):
            raise ValueError('invalid session mode')
        if key_file is not None:
            key=read_selected_key(key_file)
            candidate=EncryptedWorkspace.create(path,key) if create else EncryptedWorkspace(path,key)
        else:
            candidate=Workspace.create(path) if create else Workspace(path)
        clients=candidate.clients()
        self.workspace=candidate
        self.read_only=read_only
        return clients

    def require_write(self):
        w=self.require()
        if self.read_only: raise ValueError('consultation mode')
        return w

    def copy(self,destination,key_file):
        return copy_workspace(self.require_write(),destination,read_selected_key(key_file))

    @property
    def encrypted(self):
        return isinstance(self.workspace,EncryptedWorkspace)
    def require(self):
        if self.workspace is None: raise ValueError('open workspace first')
        return self.workspace
    def authenticated_export(self,tenant,revision,source,key_file,destination,*,generation):
        import hashlib
        import hmac
        from .msp_report_cli import _read,_encode
        from .msp_report_manifest import create_bundle
        from .msp_report_publish import publish_report
        if generation!=self.generation:raise ValueError('session changed')
        w=self.require_write()
        report=w.read(tenant,revision)['report']
        fmt=Path(source).suffix.lower().lstrip('.')
        raw=_read(source,MAX_BYTES)
        if hashlib.sha256(raw).hexdigest()!=report['source_sha256']:
            raise ValueError('exact source inventory required')
        key=load_key(key_file)
        if self.encrypted and hmac.compare_digest(key,w._key):
            raise ValueError('dedicated report key required')
        data,manifest=create_bundle(raw,fmt,tenant,revision,
                                    report['analysis']['horizon_months'],'html','fr',key)
        if generation!=self.generation or self.require_write() is not w:
            raise ValueError('session changed')
        publish_report(destination,_encode(data,manifest))
        return revision

    def save(self,path,tenant,horizon,expected):
        w=self.require_write()
        identifier(tenant)
        p=Path(path)
        fmt=p.suffix.lower().lstrip('.')
        if fmt not in ('csv','json'): raise ValueError('CSV or JSON required')
        with p.open('rb') as f: raw=f.read(MAX_BYTES+1)
        return w.save(tenant,raw,fmt,horizon,expected)


def open_window(parent):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    from .msp_pilot import render_html

    class View:
        def __init__(self):
            self.controller=Controller()
            self.tpm_dialog=None
            self.last_activity=time.monotonic()
            self.idle_seconds=300
            self.timer=None
            self.window=tk.Toplevel(parent)
            self.window.title('QryptPath | MSP Control Center')
            self.window.geometry('1060x680')
            page=ttk.Frame(self.window,padding=16)
            page.pack(fill='both',expand=True)
            ttk.Label(page,text='MSP CONTROL CENTER',font=('TkDefaultFont',18,'bold')).pack(anchor='w')
            ttk.Label(page,text='Opérateur local unique · profil chiffré optionnel · utiliser un emplacement privé protégé.',wraplength=850).pack(anchor='w',pady=(4,12))
            toolbar=ttk.Frame(page)
            toolbar.pack(fill='x')
            ttk.Button(toolbar,text='Créer espace',command=lambda:self.choose_workspace(True)).pack(side='left')
            ttk.Button(toolbar,text='Ouvrir espace',command=lambda:self.choose_workspace(False)).pack(side='left',padx=6)
            ttk.Button(toolbar,text='Créer chiffré',command=lambda:self.choose_encrypted(True)).pack(side='left',padx=6)
            ttk.Button(toolbar,text='Ouvrir chiffré',command=lambda:self.choose_encrypted(False)).pack(side='left')
            ttk.Button(toolbar,text='Nouvelle clé',command=self.new_key).pack(side='left',padx=6)
            ttk.Button(toolbar,text='Intégrité',command=self.integrity).pack(side='left')
            ttk.Button(toolbar,text='Verrouiller',command=self.lock).pack(side='left',padx=6)
            self.consultation=tk.BooleanVar(value=False)
            ttk.Checkbutton(toolbar,text='Consultation à l’ouverture',variable=self.consultation).pack(side='left')
            protection=ttk.Frame(page)
            protection.pack(fill='x',pady=(6,0))
            ttk.Button(protection,text='Sauvegarder vers une nouvelle base',command=lambda:self.copy_dialog(False)).pack(side='left')
            ttk.Button(protection,text='Restaurer vers une nouvelle base',command=lambda:self.copy_dialog(True)).pack(side='left',padx=6)
            if os.name=='nt':
                ttk.Button(protection,text='Nouvelle clé DPAPI',command=self.new_protected_key).pack(side='left',padx=6)
                ttk.Button(protection,text='Protéger une clé existante',command=self.wrap_key).pack(side='left')
                self.tpm_button=ttk.Button(protection,text='Diagnostic TPM',command=self.open_tpm)
                self.tpm_button.pack(side='left',padx=6)
            self.status=tk.StringVar(value='Aucun espace ouvert.')
            ttk.Label(page,textvariable=self.status,wraplength=850).pack(anchor='w',pady=8)
            columns=ttk.Panedwindow(page,orient='horizontal')
            columns.pack(fill='both',expand=True)
            left=ttk.Frame(columns,padding=4); right=ttk.Frame(columns,padding=4)
            columns.add(left,weight=1); columns.add(right,weight=3)
            ttk.Label(left,text='Clients').pack(anchor='w')
            self.clients=ttk.Treeview(left,columns=('tenant','rev'),show='headings',height=8,selectmode='browse')
            for k,t,w in [('tenant','Entreprise',160),('rev','Révision',70)]:
                self.clients.heading(k,text=t);self.clients.column(k,width=w)
            self.clients.pack(fill='both',expand=True)
            self.clients.bind('<<TreeviewSelect>>',self.select_client)
            ttk.Label(right,text='Historique du client').pack(anchor='w')
            self.history=ttk.Treeview(right,columns=('rev','date','horizon'),show='headings',height=7,selectmode='browse')
            for k,t,w in [('rev','Révision',70),('date','Date UTC',250),('horizon','Horizon',100)]:
                self.history.heading(k,text=t);self.history.column(k,width=w)
            self.history.pack(fill='x')
            form=ttk.Frame(right)
            form.pack(fill='x',pady=8)
            self.tenant=tk.StringVar();self.expected=tk.StringVar(value='0')
            self.lo=tk.StringVar(value='60');self.hi=tk.StringVar(value='180')
            self.before=tk.StringVar(value='1');self.after=tk.StringVar(value='2')
            for i,(label,var,w) in enumerate([('Client',self.tenant,20),('Rév. attendue',self.expected,6),('Horizon min',self.lo,6),('max',self.hi,6)]):
                ttk.Label(form,text=label).grid(row=0,column=i,sticky='w')
                ttk.Entry(form,textvariable=var,width=w).grid(row=1,column=i,sticky='ew',padx=(0,6))
            ttk.Button(right,text='Importer et enregistrer CSV/JSON',command=self.save_inventory).pack(anchor='w')
            bar=ttk.Frame(right);bar.pack(fill='x',pady=8)
            ttk.Label(bar,text='Comparer').pack(side='left')
            ttk.Entry(bar,textvariable=self.before,width=5).pack(side='left',padx=4)
            ttk.Entry(bar,textvariable=self.after,width=5).pack(side='left',padx=4)
            ttk.Button(bar,text='Comparer',command=self.compare).pack(side='left')
            ttk.Button(bar,text='Exporter révision HTML',command=self.export).pack(side='left',padx=6)
            ttk.Button(bar,text='Export authentifié',command=self.export_authenticated).pack(side='left',padx=6)
            self.output=tk.Text(right,height=10,wrap='word',state='disabled')
            self.output.pack(fill='both',expand=True)
            ttk.Label(page,text='© 2026 Maher Daoud-Brikci · MIT · Aucun résultat ne constitue une preuve de remédiation.').pack(anchor='w',pady=8)

            self.window.bind('<KeyPress>',self.touch,add='+')
            self.window.bind('<ButtonPress>',self.touch,add='+')
            self.window.protocol('WM_DELETE_WINDOW',self.close)
            self.window.bind('<Destroy>',self.on_destroy,add='+')
            self.timer=self.window.after(1000,self.tick)

        def open_tpm(self):
            if os.name!='nt':return
            if self.tpm_dialog is not None and not self.tpm_dialog.closed:
                self.tpm_dialog.window.lift()
                return self.tpm_dialog
            if self.tpm_dialog is not None and self.tpm_dialog.pending is not None:
                # A closed diagnostic may still have one pending native call.
                try:self.tpm_dialog.pending.get_nowait()
                except queue.Empty:
                    self.status.set('Diagnostic précédent encore en cours. Aucun nouvel appel.')
                    return
            from .msp_tpm_desktop import open_dialog
            self.tpm_dialog=open_dialog(self.window)
            return self.tpm_dialog

        def touch(self,event=None):
            self.last_activity=time.monotonic()

        def tick(self):
            if self.controller.workspace is not None and time.monotonic()-self.last_activity>=self.idle_seconds:
                self.lock()
            self.timer=self.window.after(1000,self.tick)

        def lock(self):
            self.controller.lock()
            self.clear()
            self.status.set('Session verrouillée. Rouvrir explicitement la base et sa clé le cas échéant.')

        def on_destroy(self,event):
            if event.widget is self.window:
                self.controller.lock()
                if self.timer is not None:
                    self.window.after_cancel(self.timer)
                    self.timer=None

        def close(self):
            self.window.destroy()

        def show(self,value):
            self.output.configure(state='normal')
            self.output.delete('1.0','end')
            self.output.insert('1.0',value)
            self.output.configure(state='disabled')

        def error(self,exc):
            self.status.set('Opération refusée : '+type(exc).__name__)
            messagebox.showerror('Opération refusée','Vérifiez les paramètres, les révisions et le fichier.',parent=self.window)

        def choose_workspace(self,create):
            if create:
                path=filedialog.asksaveasfilename(parent=self.window,defaultextension='.sqlite',filetypes=[('SQLite','*.sqlite')])
            else:
                path=filedialog.askopenfilename(parent=self.window,filetypes=[('SQLite','*.sqlite')])
            if not path:return
            self.clear()
            try:
                self.controller.open(path,create,read_only=(not create and self.consultation.get()))
                self.touch()
                self.refresh()
                self.status.set('Espace ouvert · stockage local en clair.'+(' · Consultation' if self.controller.read_only else ''))
            except ERRORS as exc:self.error(exc)

        def new_key(self):
            if not messagebox.askyesno('Clé de chiffrement','Conserver cette clé séparément de la base et en faire une sauvegarde protégée. Sa perte empêche la réouverture. Continuer ?',parent=self.window):return
            path=filedialog.asksaveasfilename(parent=self.window,defaultextension='.key',filetypes=[('Clé binaire','*.key')])
            if not path:return
            try:
                driver()
                generate_key(path)
                self.status.set('Clé créée. Stocker et sauvegarder séparément.')
            except ERRORS as exc:self.error(exc)

        def new_protected_key(self):
            if not messagebox.askyesno('Clé Windows','Clé liée au compte Windows. La récupération sur un autre compte ou ordinateur n’est pas garantie. Si vous avez besoin d’une clé de récupération indépendante, utilisez une clé binaire protégée séparément et la fonction Protéger une clé existante. Continuer ?',parent=self.window):return
            path=filedialog.asksaveasfilename(parent=self.window,defaultextension='.dpapi',filetypes=[('Clé protégée Windows','*.dpapi')])
            if not path:return
            try:
                if Path(path).suffix.lower()!='.dpapi':raise ValueError('protected extension required')
                driver()
                protect_key(secrets.token_bytes(32),path)
                self.status.set('Clé DPAPI créée pour le compte Windows courant.')
            except ERRORS as exc:self.error(exc)

        def wrap_key(self):
            source=filedialog.askopenfilename(parent=self.window,title='Clé binaire source à conserver',filetypes=[('Clé binaire','*.key')])
            if not source:return
            path=filedialog.asksaveasfilename(parent=self.window,defaultextension='.dpapi',filetypes=[('Clé protégée Windows','*.dpapi')])
            if not path:return
            if not messagebox.askyesno('Protection Windows','Créer une enveloppe DPAPI ? La clé source restera intacte et en clair. Conservez-la dans un emplacement de récupération indépendant et protégé.',parent=self.window):return
            try:
                if Path(path).suffix.lower()!='.dpapi':raise ValueError('protected extension required')
                driver()
                protect_key(load_key(source),path)
                self.status.set('Clé protégée. Original conservé, à sécuriser séparément.')
            except ERRORS as exc:self.error(exc)

        def choose_encrypted(self,create):
            if create:
                path=filedialog.asksaveasfilename(parent=self.window,defaultextension='.db',filetypes=[('Base chiffrée','*.db')])
            else:
                path=filedialog.askopenfilename(parent=self.window,filetypes=[('Base chiffrée','*.db')])
            if not path:return
            key=filedialog.askopenfilename(parent=self.window,filetypes=KEY_FILTERS)
            if not key:return
            self.clear()
            self.controller.lock()
            try:
                self.controller.open(path,create,key_file=key,read_only=(not create and self.consultation.get()))
                self.touch()
                self.refresh()
                self.status.set('Espace SQLCipher ouvert · exports et sources restent en clair.'+(' · Consultation' if self.controller.read_only else ''))
            except ERRORS as exc:self.error(exc)

        def copy_dialog(self,restore):
            try:
                self.controller.require_write()
                generation=self.controller.generation
                if not self.controller.encrypted:raise ValueError('encrypted source required')
            except ERRORS as exc:self.error(exc);return
            operation='Restauration' if restore else 'Sauvegarde'
            path=filedialog.asksaveasfilename(parent=self.window,title=operation+' — nouvelle base',defaultextension='.db',filetypes=[('Base chiffrée','*.db')])
            if not path:return
            key=filedialog.askopenfilename(parent=self.window,title='Clé de destination existante',filetypes=KEY_FILTERS)
            if not key:return
            if not messagebox.askyesno(operation,'Copier la base chiffrée actuellement ouverte vers un nouveau fichier ? La source restera inchangée. La clé de destination doit être conservée séparément. Une restauration ne prouve pas la fraîcheur des données.',parent=self.window):return
            self.show('')
            self.status.set(operation+' en cours…')
            self.window.update_idletasks()
            try:
                if generation!=self.controller.generation:raise ValueError('session changed')
                result=self.controller.copy(path,key)
                self.show(json.dumps(result,indent=2,ensure_ascii=False))
                self.status.set(f"{operation} vérifiée : {result['snapshots']} révisions. Source inchangée.")
            except ERRORS as exc:
                self.error(exc)
                self.status.set(operation+' refusée. Ne pas utiliser une destination éventuellement incomplète.')
        def integrity(self):
            try:
                w=self.controller.require()
                if not self.controller.encrypted:raise ValueError('encrypted workspace required')
                if not w.integrity():raise ValueError('integrity failed')
                self.status.set('Intégrité SQLCipher : contrôle réussi.')
            except ERRORS as exc:self.error(exc)

        def clear(self):
            for tree in (self.clients,self.history):
                for item in tree.get_children():tree.delete(item)
            self.tenant.set('');self.expected.set('0');self.show('')

        def refresh(self,tenant=None):
            self.clear()
            for row in self.controller.require().clients():
                item=self.clients.insert('','end',values=(row['tenant'],row['revision']))
                if row['tenant']==tenant:self.clients.selection_set(item)
            if tenant:self.select_client()

        def select_client(self,event=None):
            items=self.clients.selection()
            if not items:return
            tenant,rev=self.clients.item(items[0],'values')
            self.tenant.set(tenant);self.expected.set(str(rev))
            for item in self.history.get_children():self.history.delete(item)
            self.show('')
            try:
                for r in self.controller.require().history(tenant):
                    self.history.insert('','end',values=(r['revision'],r['created'],' – '.join(map(str,r['horizon']))))
            except ERRORS as exc:self.error(exc)

        def save_inventory(self):
            try:
                self.controller.require_write()
                generation=self.controller.generation
                tenant=identifier(self.tenant.get())
                expected=int(self.expected.get())
                horizon=[int(self.lo.get()),int(self.hi.get())]
            except ERRORS as exc:self.error(exc);return
            path=filedialog.askopenfilename(parent=self.window,filetypes=[('Inventaires','*.csv *.json')])
            if not path:return
            profile='dans la base chiffrée' if self.controller.encrypted else 'en clair'
            if not messagebox.askyesno('Enregistrer',f'Enregistrer cet inventaire {profile} pour {tenant}, après la révision {expected} ?',parent=self.window):return
            try:
                if generation!=self.controller.generation:raise ValueError('session changed')
                revision=self.controller.save(path,tenant,horizon,expected)
                self.refresh(tenant)
                self.status.set(f'Révision {revision} enregistrée.')
            except ERRORS as exc:self.error(exc)

        def selected_tenant(self):
            selected=self.clients.selection()
            if not selected:raise ValueError('select client')
            return self.clients.item(selected[0],'values')[0]

        def compare(self):
            self.show('')
            try:
                result=self.controller.require().compare(self.selected_tenant(),int(self.before.get()),int(self.after.get()))
                summary=f"Actifs conservés : {result['retained']}\nAjouts : {len(result['added'])}\nSuppressions : {len(result['removed'])}\nChangements algorithmiques : {len(result['changed'])}\n"
                self.show(summary+'\n'+json.dumps(result,ensure_ascii=False,indent=2))
            except ERRORS as exc:self.error(exc)

        def export(self):
            try:
                self.controller.require_write()
                generation=self.controller.generation
                tenant=self.selected_tenant()
                items=self.history.selection()
                if not items:raise ValueError('select revision')
                revision=int(self.history.item(items[0],'values')[0])
                report=self.controller.require().read(tenant,revision)['report']
                body=render_html(report,'fr')
                path=filedialog.asksaveasfilename(parent=self.window,defaultextension='.html',filetypes=[('HTML','*.html')])
                if not path:return
                if generation!=self.controller.generation:raise ValueError('session changed')
                self.controller.require_write()
                from .msp_report_publish import publish_report
                publish_report(path,(body+'\n').encode('utf-8'))
                self.status.set('Rapport enregistré localement.')
            except ERRORS as exc:self.error(exc)
        def export_authenticated(self):
            try:
                self.controller.require_write()
                generation=self.controller.generation
                tenant=self.selected_tenant()
                items=self.history.selection()
                if not items:raise ValueError('select revision')
                revision=int(self.history.item(items[0],'values')[0])
                if not messagebox.askyesno('Export authentifié',
                    f'Exporter {tenant}, révision {revision}, avec une clé HMAC dédiée ? Le conteneur reste en clair. Aucune preuve de conformité ou de fraîcheur externe.',
                    parent=self.window):return
                source=filedialog.askopenfilename(parent=self.window,title='Inventaire source exact',filetypes=[('Inventaires','*.csv *.json')])
                if not source:return
                key=filedialog.askopenfilename(parent=self.window,title='Clé HMAC dédiée (32 octets)',filetypes=[('Clé binaire','*.key')])
                if not key:return
                destination=filedialog.asksaveasfilename(parent=self.window,defaultextension='.json',filetypes=[('Conteneur authentifié','*.json')])
                if not destination:return
                if (generation!=self.controller.generation or self.selected_tenant()!=tenant
                        or self.history.selection()!=items
                        or int(self.history.item(items[0],'values')[0])!=revision):
                    raise ValueError('selection changed')
                self.controller.authenticated_export(tenant,revision,source,key,destination,generation=generation)
                self.status.set('Conteneur authentifié enregistré. Vérification hors ligne requise.')
            except ERRORS as exc:self.error(exc)
    return View()
