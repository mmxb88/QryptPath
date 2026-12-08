"""Explicit local Windows collection and imported aggregate evidence; no network."""
import json
import os
import subprocess
import sys
from pathlib import Path
from .msp_cert_inventory import assess_store, render_store, MAX_BYTES

LOCATIONS=('CurrentUser','LocalMachine')
STORES=('My','CA','Root')


def collect_windows(location, store):
    if location not in LOCATIONS or store not in STORES:
        raise ValueError('unsupported store')
    if sys.platform!='win32':
        raise OSError('Windows required')
    # Explicit executable and bundled script; do not search PATH, invoke a shell,
    # elevate privileges or change execution policy.
    system=Path(os.environ.get('SystemRoot',r'C:\Windows'))
    exe=system/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    script=Path(__file__).resolve().parents[1]/'collectors'/'msp_windows_inventory.ps1'
    if not exe.is_file() or not script.is_file():
        raise OSError('collector unavailable')
    result=subprocess.run([str(exe),'-NoLogo','-NoProfile','-NonInteractive',
                           '-File',str(script),'-Location',location,'-Store',store],
                          stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL,timeout=30,check=True,
                          creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    report=assess_store(result.stdout)
    if (report['location'],report['store'])!=(location,store):
        raise ValueError('unexpected collector scope')
    return report


class CertificateSession:
    def __init__(self):
        self.report=None

    def clear(self):
        self.report=None

    def import_file(self,path):
        self.clear()
        with Path(path).open('rb') as f:
            self.report=assess_store(f.read(MAX_BYTES+1))
        return self.report

    def collect(self,location,store):
        self.clear()
        self.report=collect_windows(location,store)
        return self.report

    def export(self,path,fmt,language):
        if self.report is None:
            raise ValueError('no certificate report')
        if fmt=='html':
            body=render_store(self.report,language)
        elif fmt=='json':
            body=json.dumps(self.report,ensure_ascii=False,indent=2,sort_keys=True)
        else:
            raise ValueError('unknown output format')
        from .msp_report_publish import publish_report
        publish_report(path,(body+'\n').encode('utf-8'))


def open_window(parent):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    from queue import Queue,Empty
    from threading import Thread

    class CertificateWindow:
        def __init__(self):
            self.session=CertificateSession()
            self.win=tk.Toplevel(parent)
            self.win.title('QryptPath | Certificats Windows')
            self.win.geometry('930x560')
            self.win.minsize(640,420)
            self.location=tk.StringVar(value='CurrentUser')
            self.store=tk.StringVar(value='My')
            self.language=tk.StringVar(value='fr')
            self.status=tk.StringVar(value='Importez un rapport ou choisissez un magasin local autorisé.')
            self.busy=False
            self.generation=0
            self.results=Queue()
            page=ttk.Frame(self.win,padding=16)
            page.pack(fill='both',expand=True)
            page.columnconfigure(0,weight=1)
            page.rowconfigure(4,weight=1)
            ttk.Label(page,text='Inventaire des certificats',font=('TkDefaultFont',18,'bold')).grid(row=0,column=0,sticky='w')
            ttk.Label(page,text='Lecture seule · OID agrégés · aucun accès aux clés privées · aucune validation de chaîne',wraplength=600).grid(row=1,column=0,sticky='w',pady=8)
            controls=ttk.Frame(page)
            controls.grid(row=2,column=0,sticky='w',pady=8)
            self.loc_box=ttk.Combobox(controls,textvariable=self.location,values=LOCATIONS,state='readonly',width=15)
            self.loc_box.pack(side='left')
            self.store_box=ttk.Combobox(controls,textvariable=self.store,values=STORES,state='readonly',width=6)
            self.store_box.pack(side='left',padx=5)
            self.collect_button=ttk.Button(controls,text='Collecter',command=self.collect,state='normal' if sys.platform=='win32' else 'disabled')
            self.collect_button.pack(side='left',padx=5)
            self.import_button=ttk.Button(controls,text='Importer JSON',command=self.load)
            self.import_button.pack(side='left',padx=5)
            self.summary=ttk.Label(page,text='Aucun résultat',wraplength=600)
            self.summary.grid(row=3,column=0,sticky='w',pady=8)
            table=ttk.Frame(page)
            table.grid(row=4,column=0,sticky='nsew')
            table.columnconfigure(0,weight=1)
            table.rowconfigure(0,weight=1)
            self.tree=ttk.Treeview(table,columns=('count','key','sig'),show='headings')
            for key,label,width in [('count','Nombre',80),('key','Clé publique',360),('sig','Signature du certificat',360)]:
                self.tree.heading(key,text=label)
                self.tree.column(key,width=width)
            y=ttk.Scrollbar(table,orient='vertical',command=self.tree.yview)
            x=ttk.Scrollbar(table,orient='horizontal',command=self.tree.xview)
            self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
            self.tree.grid(row=0,column=0,sticky='nsew')
            y.grid(row=0,column=1,sticky='ns')
            x.grid(row=1,column=0,sticky='ew')
            buttons=ttk.Frame(page)
            buttons.grid(row=5,column=0,sticky='w',pady=8)
            ttk.Combobox(buttons,textvariable=self.language,values=('fr','en'),state='readonly',width=5).pack(side='left')
            self.html=ttk.Button(buttons,text='Exporter HTML',command=lambda:self.save('html'),state='disabled')
            self.html.pack(side='left',padx=5)
            self.js=ttk.Button(buttons,text='Exporter JSON',command=lambda:self.save('json'),state='disabled')
            self.js.pack(side='left')
            ttk.Label(page,textvariable=self.status,wraplength=600).grid(row=6,column=0,sticky='w')
            for v in (self.location,self.store):
                v.trace_add('write',self.invalidate)

        def invalidate(self,*args):
            self.generation+=1
            self.session.clear()
            rows=self.tree.get_children()
            if rows: self.tree.delete(*rows)
            self.summary.configure(text='Aucun résultat')
            self.html.configure(state='disabled')
            self.js.configure(state='disabled')
            self.status.set('Nouvelle analyse requise.')

        def show(self,r):
            self.session.report=r
            for row in r['rows']:
                k,s=row['classification']
                self.tree.insert('','end',values=(row['count'],k['algorithm'] or 'Inconnu ('+k['oid']+')',s['algorithm'] or 'Inconnu ('+s['oid']+')'))
            self.summary.configure(text=f"{r['location']} / {r['store']} · {r['total']} certificats · clés classiques : {r['counts']['public-key']['classical']} · signatures classiques : {r['counts']['certificate-signature']['classical']}")
            self.html.configure(state='normal')
            self.js.configure(state='normal')
            self.status.set('Métadonnées non vérifiées. Rapports locaux en clair.')

        def load(self):
            if self.busy: return
            path=filedialog.askopenfilename(parent=self.win,filetypes=[('JSON','*.json')])
            if not path: return
            self.invalidate()
            try: self.show(self.session.import_file(path))
            except (ValueError,TypeError,OSError,RecursionError):
                self.status.set('Rapport refusé.')
                messagebox.showerror('Import refusé','Vérifiez le rapport agrégé.',parent=self.win)

        def collect(self):
            if self.busy or sys.platform!='win32': return
            location,store=self.location.get(),self.store.get()
            generation=self.generation
            if not messagebox.askyesno('Collecte locale',f'Autorisez-vous la lecture seule de {location} / {store} sur cet ordinateur ?',parent=self.win): return
            if self.busy or generation!=self.generation or (location,store)!=(self.location.get(),self.store.get()):return
            self.invalidate()
            self.collection_generation=self.generation
            self.busy=True
            for widget in (self.collect_button,self.import_button,self.loc_box,self.store_box):
                widget.configure(state='disabled')
            self.status.set('Collecte locale en cours…')
            def worker():
                try: self.results.put((True,collect_windows(location,store)))
                except Exception:
                    self.results.put((False,None))
            try:Thread(target=worker,daemon=True).start()
            except Exception:
                self.results.put((False,None))
            self.win.after(100,self.poll)

        def poll(self):
            try: ok,r=self.results.get_nowait()
            except Empty:
                self.win.after(100,self.poll)
                return
            self.busy=False
            self.collect_button.configure(state='normal')
            self.import_button.configure(state='normal')
            self.loc_box.configure(state='readonly')
            self.store_box.configure(state='readonly')
            if ok and self.collection_generation==self.generation: self.show(r)
            else: self.status.set('Collecte refusée ou indisponible. Vérifiez les droits et la politique PowerShell.')

        def save(self,fmt):
            if self.busy or self.session.report is None: return
            generation=self.generation
            report=self.session.report
            path=filedialog.asksaveasfilename(parent=self.win,defaultextension='.'+fmt,filetypes=[(fmt.upper(),'*.'+fmt)])
            if not path or self.busy or generation!=self.generation or report is not self.session.report:return
            try: self.session.export(path,fmt,self.language.get())
            except (OSError,ValueError):
                messagebox.showerror('Export refusé','Choisissez un nouveau fichier accessible.',parent=self.win)
                return
            self.status.set('Rapport enregistré localement.')

    return CertificateWindow()
