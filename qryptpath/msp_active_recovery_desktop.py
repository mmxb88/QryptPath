"""Experimental active portfolio recovery GUI; no service control or key display."""
import queue
import threading
import tkinter as tk
from tkinter import filedialog,ttk
from pathlib import Path
from .msp_active_recovery_admin import execute

class ActiveRecoveryDesktop:
    def __init__(self,root,runner=execute):
        self.root=root;self.runner=runner;self.pending=False;self.closed=False
        self.events=queue.Queue()
        root.title('QryptPath MSP | Administration de la récupération')
        root.geometry('850x560')
        f=ttk.Frame(root,padding=18);f.pack(fill='both',expand=True)
        ttk.Label(f,text='Sauvegarde et restauration des portefeuilles',font=('TkDefaultFont',15,'bold')).grid(row=0,column=0,columnspan=3,sticky='w')
        ttk.Label(f,text='Laboratoire uniquement. Le service et tous les autres écrivains doivent être arrêtés.',wraplength=760).grid(row=1,column=0,columnspan=3,sticky='w',pady=10)
        self.operation=tk.StringVar(value='backup')
        self.mode=ttk.Combobox(f,textvariable=self.operation,values=('backup','restore'),state='readonly')
        self.mode.grid(row=2,column=1,sticky='ew')
        ttk.Label(f,text='Opération').grid(row=2,column=0,sticky='w')
        self.fields={};self.controls=[self.mode]
        for i,(name,label) in enumerate((('source','Dossier source'),('destination','Nouveau dossier destination'),('vault','Coffre DPAPI (vide si restauration)'),('recovery','Dossier enveloppe de récupération'),('recovery_key','Fichier clé de récupération séparé')),3):
            v=tk.StringVar();self.fields[name]=v
            ttk.Label(f,text=label).grid(row=i,column=0,sticky='w',pady=5)
            entry=ttk.Entry(f,textvariable=v);entry.grid(row=i,column=1,sticky='ew',padx=8)
            b=ttk.Button(f,text='Parcourir',command=lambda n=name:self.browse(n));b.grid(row=i,column=2)
            self.controls.extend((entry,b))
        self.offline=tk.BooleanVar(value=False);self.synthetic=tk.BooleanVar(value=False);self.private_acl=tk.BooleanVar(value=False)
        for i,(v,label) in enumerate(((self.offline,'Je confirme que le service est arrêté et tous les écrivains sont exclus.'),(self.synthetic,'Je confirme que seules des données synthétiques sont utilisées.'),(self.private_acl,'Je confirme que les ACL des dossiers privés ont été vérifiées.')),8):
            ch=ttk.Checkbutton(f,variable=v,text=label);ch.grid(row=i,column=0,columnspan=3,sticky='w',pady=4);self.controls.append(ch)
        self.run_button=ttk.Button(f,text='Exécuter',command=self.start);self.run_button.grid(row=11,column=1,sticky='e',pady=10)
        self.status=ttk.Label(f,text='Prêt',wraplength=760);self.status.grid(row=12,column=0,columnspan=3,sticky='w')
        f.columnconfigure(1,weight=1)
        self.root.protocol('WM_DELETE_WINDOW',self.close)
        self.timer=self.root.after(50,self.poll)
    def browse(self,name):
        if self.pending:return
        if name=='recovery_key':p=filedialog.askopenfilename(parent=self.root,title='Choisir le fichier clé')
        elif name=='destination':
            p=filedialog.askdirectory(parent=self.root,title='Choisir le dossier parent du nouveau dossier')
            if p:p=str(Path(p)/'QryptPath-recovery-new')
        else:p=filedialog.askdirectory(parent=self.root,title='Choisir le dossier')
        if p:self.fields[name].set(p)
    def sync(self):
        for control in self.controls:control.configure(state='disabled' if self.pending else 'normal')
        if not self.pending:self.mode.configure(state='readonly')
        self.run_button.configure(state='disabled' if self.pending else 'normal')
    def start(self):
        if self.pending or self.closed:return
        if not self.offline.get() or not self.synthetic.get() or not self.private_acl.get():
            self.status.configure(text='Refus : les trois confirmations sont obligatoires.');return
        values={n:v.get().strip() for n,v in self.fields.items()}
        if not all(values.values()):
            self.status.configure(text='Refus : renseigner tous les chemins.');return
        op=self.operation.get()
        if op not in ('backup','restore'):
            self.status.configure(text='Opération invalide.');return
        self.pending=True;self.sync()
        self.offline.set(False);self.synthetic.set(False);self.private_acl.set(False)
        self.status.configure(text='Opération en cours. Ne redémarrez pas le service.')
        def work():
            try:
                result=self.runner(op,values['source'],values['destination'],values['vault'],values['recovery'],values['recovery_key'],confirmed=True,synthetic=True,private_acl_confirmed=True)
                if result.get('complete') is not True:raise ValueError('incomplete')
                snapshots=result['snapshots'];events=result['audit_events']
                if type(snapshots) is not int or type(events) is not int:raise ValueError('invalid summary')
                self.events.put((True,snapshots,events))
            except Exception:self.events.put((False,0,0))
        try:
            threading.Thread(target=work,daemon=False).start()
        except Exception:
            self.pending=False;self.sync()
            self.status.configure(text='Opération non démarrée. Renouvelez les confirmations avant tout nouvel essai.')
    def poll(self):
        if self.closed:return
        try:ok,snapshots,events=self.events.get_nowait()
        except queue.Empty:pass
        else:
            self.pending=False;self.sync()
            self.status.configure(text=(f'Opération terminée : {snapshots} inventaires, {events} événements. Fraîcheur non vérifiée. Service non démarré.' if ok else 'Opération refusée. Vérifiez la destination isolée avant toute nouvelle tentative.'))
        self.timer=self.root.after(50,self.poll)
    def close(self):
        if self.pending:
            self.status.configure(text='Fermeture refusée pendant une opération.');return
        self.closed=True;self.root.after_cancel(self.timer)
        for v in self.fields.values():v.set('')
        self.root.destroy()

def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--synthetic-only',action='store_true',required=True)
    p.parse_args()
    root=tk.Tk();ActiveRecoveryDesktop(root);root.mainloop()

if __name__=='__main__':main()
