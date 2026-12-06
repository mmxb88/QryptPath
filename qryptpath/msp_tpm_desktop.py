"""Read-only TPM diagnostic dialog; never admits hardware key operations."""
import json
import queue
import threading
import time
from pathlib import Path
from .msp_windows_tpm import probe, PROVIDER

LABELS={
    'unavailable':'Fournisseur TPM indisponible',
    'implementation-unknown':'Implémentation non déterminée',
    'hardware-reported':'Matériel déclaré par Windows (non attesté)',
    'software-reported':'Implémentation logicielle déclarée',
    'implementation-ambiguous':'Implémentation ambiguë',
    'unsupported-platform':'Plateforme non prise en charge',
}

def summarize(report):
    if (report.get('schema')!='qryptpath-windows-tpm-capability-1'
            or report.get('provider')!=PROVIDER or report.get('status') not in LABELS
            or any(report.get(k) is not False for k in
                   ('physical_tpm_verified','key_protection_verified','attestation_verified','system_modified'))
            or type(report.get('keys_created')) is not int or report['keys_created']!=0):
        raise ValueError('invalid read-only capability report')
    detail=LABELS[report['status']]
    if report.get('virtual_isolation_reported') is True:detail+=' · isolation virtuelle déclarée'
    return detail+'. Aucune protection matérielle qualifiée.'

def open_dialog(parent):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox

    class Dialog:
        def __init__(self):
            self.window=tk.Toplevel(parent)
            self.window.title('QryptPath | Diagnostic TPM')
            self.window.geometry('680x440')
            self.window.transient(parent)
            self.report=None
            self.pending=None
            self.timer=None
            self.deadline=None
            self.closed=False
            page=ttk.Frame(self.window,padding=16)
            page.pack(fill='both',expand=True)
            ttk.Label(page,text='Diagnostic TPM Windows',font=('TkDefaultFont',16,'bold')).pack(anchor='w')
            ttk.Label(page,text='Lecture seule. Aucun changement TPM, aucune création de clé, aucune attestation.',wraplength=620).pack(anchor='w',pady=8)
            self.status=tk.StringVar(value='Diagnostic non exécuté.')
            ttk.Label(page,textvariable=self.status,wraplength=620).pack(anchor='w',pady=6)
            bar=ttk.Frame(page);bar.pack(fill='x',pady=6)
            self.run_button=ttk.Button(bar,text='Diagnostiquer',command=self.start)
            self.run_button.pack(side='left')
            self.export_button=ttk.Button(bar,text='Exporter JSON',command=self.export,state='disabled')
            self.export_button.pack(side='left',padx=8)
            ttk.Button(bar,text='Fermer',command=self.window.destroy).pack(side='right')
            self.output=tk.Text(page,height=12,wrap='word',state='disabled')
            self.output.pack(fill='both',expand=True)
            ttk.Label(page,text='Création et usage de clés TPM désactivés : qualification matérielle nécessaire.',wraplength=620).pack(anchor='w',pady=8)
            self.window.bind('<Destroy>',self.destroyed,add='+')

        def display(self,text):
            self.output.configure(state='normal')
            self.output.delete('1.0','end')
            self.output.insert('1.0',text)
            self.output.configure(state='disabled')

        def start(self):
            if self.closed or self.pending is not None:return
            self.report=None
            self.display('')
            self.export_button.configure(state='disabled')
            self.run_button.configure(state='disabled')
            self.status.set('Interrogation du fournisseur Windows…')
            result=queue.Queue(maxsize=1)
            self.pending=result
            self.deadline=time.monotonic()+10
            def worker():
                try:
                    r=probe()
                    result.put((True,r,summarize(r)))
                except Exception:
                    result.put((False,None,'Diagnostic indisponible. Aucun résultat utilisable.'))
            threading.Thread(target=worker,daemon=True).start()
            self.timer=self.window.after(50,self.poll)

        def poll(self):
            self.timer=None
            if self.closed or self.pending is None:return
            try:ok,r,detail=self.pending.get_nowait()
            except queue.Empty:
                if time.monotonic()>=self.deadline:
                    self.status.set('Délai dépassé. Aucun résultat utilisable ; fermer cette fenêtre.')
                    # Do not launch another native call or pretend to cancel it.
                    return
                self.timer=self.window.after(50,self.poll)
                return
            self.pending=None
            self.run_button.configure(state='normal')
            if time.monotonic()>=self.deadline:
                self.status.set('Délai dépassé. Aucun résultat utilisable.')
                return
            self.status.set(detail)
            if ok:
                self.report=r
                self.display(json.dumps(r,ensure_ascii=False,indent=2,sort_keys=True))
                self.export_button.configure(state='normal')

        def export(self):
            if self.report is None or self.closed:return
            snapshot=self.report
            path=filedialog.asksaveasfilename(parent=self.window,defaultextension='.json',filetypes=[('JSON','*.json')])
            if not path or self.closed or self.report is not snapshot:return
            try:
                with Path(path).open('x',encoding='utf-8') as f:
                    json.dump(snapshot,f,ensure_ascii=False,indent=2,sort_keys=True)
                    f.write('\n')
            except OSError:
                messagebox.showerror('Export refusé','Choisissez un nouveau fichier accessible.',parent=self.window)

        def destroyed(self,event):
            if event.widget is self.window:
                self.closed=True
                self.report=None
                if self.timer is not None:
                    self.window.after_cancel(self.timer)
                    self.timer=None
    return Dialog()
