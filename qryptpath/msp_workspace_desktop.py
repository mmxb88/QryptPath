"""Local single-operator desktop workspace; storage is plaintext."""
import csv
import json
import sqlite3
from pathlib import Path
from .msp_workspace import Workspace
from .msp_pilot import MAX_BYTES, read_inventory
from .core import identifier

ERRORS=(ValueError,TypeError,OSError,RecursionError,csv.Error,sqlite3.Error)


class Controller:
    def __init__(self):
        self.workspace=None
    def open(self,path,create=False):
        self.workspace=None
        self.workspace=Workspace.create(path) if create else Workspace(path)
        return self.workspace.clients()
    def require(self):
        if self.workspace is None: raise ValueError('open workspace first')
        return self.workspace
    def save(self,path,tenant,horizon,expected):
        identifier(tenant)
        p=Path(path)
        fmt=p.suffix.lower().lstrip('.')
        if fmt not in ('csv','json'): raise ValueError('CSV or JSON required')
        with p.open('rb') as f: raw=f.read(MAX_BYTES+1)
        return self.require().save(tenant,raw,fmt,horizon,expected)


def open_window(parent):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    from .msp_pilot import render_html

    class View:
        def __init__(self):
            self.controller=Controller()
            self.window=tk.Toplevel(parent)
            self.window.title('QryptPath | MSP Control Center')
            self.window.geometry('1060x680')
            page=ttk.Frame(self.window,padding=16)
            page.pack(fill='both',expand=True)
            ttk.Label(page,text='MSP CONTROL CENTER',font=('TkDefaultFont',18,'bold')).pack(anchor='w')
            ttk.Label(page,text='Opérateur local unique · SQLite en clair · utiliser un emplacement privé protégé.',wraplength=850).pack(anchor='w',pady=(4,12))
            toolbar=ttk.Frame(page)
            toolbar.pack(fill='x')
            ttk.Button(toolbar,text='Créer espace',command=lambda:self.choose_workspace(True)).pack(side='left')
            ttk.Button(toolbar,text='Ouvrir espace',command=lambda:self.choose_workspace(False)).pack(side='left',padx=6)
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
            self.output=tk.Text(right,height=10,wrap='word',state='disabled')
            self.output.pack(fill='both',expand=True)
            ttk.Label(page,text='© 2026 Maher Daoud-Brikci · MIT · Aucun résultat ne constitue une preuve de remédiation.').pack(anchor='w',pady=8)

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
                self.controller.open(path,create)
                self.refresh()
                self.status.set('Espace ouvert · stockage local en clair.')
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
                self.controller.require()
                tenant=identifier(self.tenant.get())
                expected=int(self.expected.get())
                horizon=[int(self.lo.get()),int(self.hi.get())]
            except ERRORS as exc:self.error(exc);return
            path=filedialog.askopenfilename(parent=self.window,filetypes=[('Inventaires','*.csv *.json')])
            if not path:return
            if not messagebox.askyesno('Enregistrer',f'Enregistrer cet inventaire en clair pour {tenant}, après la révision {expected} ?',parent=self.window):return
            try:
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
                tenant=self.selected_tenant()
                items=self.history.selection()
                if not items:raise ValueError('select revision')
                revision=int(self.history.item(items[0],'values')[0])
                report=self.controller.require().read(tenant,revision)['report']
                body=render_html(report,'fr')
                path=filedialog.asksaveasfilename(parent=self.window,defaultextension='.html',filetypes=[('HTML','*.html')])
                if not path:return
                with Path(path).open('x',encoding='utf-8',newline='\n') as f:f.write(body+'\n')
                self.status.set('Rapport enregistré localement.')
            except ERRORS as exc:self.error(exc)
    return View()
