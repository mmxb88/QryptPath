"""Unified synthetic-only Windows MSP local desktop; no service installation."""
import tkinter as tk
from tkinter import ttk, filedialog
from .msp_first_run_desktop import FirstRunDesktop
from .msp_active_recovery_desktop import ActiveRecoveryDesktop
from .msp_local_receipt_client import LocalClient
from .msp_windows_client_desktop import Desktop

class LocalSuite:
    def __init__(self,root):
        self.root=root
        self.child=None
        self.view=None
        self.client=None
        root.title("QryptPath | Cryptographic Migration Intelligence")
        root.geometry("820x470")
        root.protocol("WM_DELETE_WINDOW",self.close)
        f=ttk.Frame(root,padding=24)
        f.pack(fill="both",expand=True)
        ttk.Label(f,text="QryptPath MSP",font=("TkDefaultFont",20,"bold")).pack(anchor="w")
        ttk.Label(f,text="Inventaire, planification cryptographique et récupération",font=("TkDefaultFont",12)).pack(anchor="w",pady=(4,14))
        ttk.Label(f,text="Profil local expérimental : données fictives, opérateur Windows de confiance. Aucun service, aucune isolation OS entre utilisateurs. Exclure tous les autres écrivains.",wraplength=740).pack(anchor="w",pady=(0,16))
        self.buttons=[]
        for title,action in (("Première configuration",self.first_run),("Ouvrir le portefeuille local",self.open_prompt),("Sauvegarde et restauration",self.recovery)):
            b=ttk.Button(f,text=title,command=action)
            b.pack(fill="x",pady=5)
            self.buttons.append(b)
        self.status=ttk.Label(f,text="Choisir une opération.",wraplength=740)
        self.status.pack(anchor="w",pady=14)
    def acquire(self):
        if self.child is not None:
            raise ValueError("one operation at a time")
        w=tk.Toplevel(self.root)
        self.child=w
        for b in self.buttons:b.configure(state="disabled")
        w.transient(self.root)
        w.bind("<Destroy>",self.destroyed,add="+")
        return w
    def destroyed(self,event):
        if event.widget is not self.child:return
        if self.client is not None:
            self.client.close()
            self.client=None
        self.child=None
        self.view=None
        for b in self.buttons:b.configure(state="normal")
        self.status.configure(text="Choisir une opération.")
    def first_run(self):
        if self.child is None:self.view=FirstRunDesktop(self.acquire())
    def recovery(self):
        if self.child is None:self.view=ActiveRecoveryDesktop(self.acquire())
    def open_prompt(self):
        if self.child is not None:return
        w=self.acquire()
        w.title("Ouvrir un portefeuille local")
        w.geometry("790x320")
        f=ttk.Frame(w,padding=16)
        f.pack(fill="both",expand=True)
        f.columnconfigure(1,weight=1)
        self.paths={}
        for i,(name,label) in enumerate((("state","Bases chiffrées"),("vault","Coffre DPAPI"))):
            v=tk.StringVar(master=w)
            self.paths[name]=v
            ttk.Label(f,text=label).grid(row=i,column=0,sticky="w")
            ttk.Entry(f,textvariable=v).grid(row=i,column=1,sticky="ew",padx=8,pady=6)
            def browse(var=v):
                value=filedialog.askdirectory(parent=w)
                if value:var.set(value)
            ttk.Button(f,text="Parcourir",command=browse).grid(row=i,column=2)
        self.flags=[tk.BooleanVar(master=w,value=False) for _ in range(3)]
        for i,(flag,label) in enumerate(zip(self.flags,("Service arrêté, autres écrivains exclus.","Données fictives uniquement.","ACL privées vérifiées.")),2):
            ttk.Checkbutton(f,text=label,variable=flag).grid(row=i,column=0,columnspan=3,sticky="w",pady=4)
        self.prompt_status=ttk.Label(f,text="Le mot de passe sera demandé dans le portefeuille.")
        self.prompt_status.grid(row=5,column=0,columnspan=3,sticky="w")
        self.open_button=ttk.Button(f,text="Ouvrir",command=self.open_local)
        self.open_button.grid(row=6,column=1,sticky="e",pady=10)
    def open_local(self):
        if not all(v.get() for v in self.flags):
            self.prompt_status.configure(text="Refus : trois confirmations obligatoires.")
            return
        try:
            c=LocalClient(self.paths["state"].get(),self.paths["vault"].get(),offline=True,synthetic=True,private_acl_confirmed=True)
        except Exception:
            self.prompt_status.configure(text="Ouverture refusée. Vérifiez les dossiers et les clés.")
            return
        self.child.destroy()
        self.client=c
        try:
            w=self.acquire()
            self.view=Desktop(w,c,local_profile=True)
            w.title("QryptPath MSP — portefeuille local de confiance (sans service)")
        except Exception:
            c.close()
            if self.child is not None:self.child.destroy()
            self.client=None
            self.status.configure(text="Ouverture graphique refusée.")
    def close(self):
        if self.child is not None:
            self.child.lift()
            self.status.configure(text="Fermez la fenêtre active avant de quitter.")
            return
        self.root.destroy()

def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--synthetic-only",action="store_true",required=True)
    diagnostic=p.add_mutually_exclusive_group()
    diagnostic.add_argument("--diagnostics",action="store_true",help="run isolated synthetic runtime diagnostic")
    diagnostic.add_argument("--audit-diagnostics",action="store_true",help="run extended isolated synthetic audit")
    args=p.parse_args()
    if args.diagnostics or args.audit_diagnostics:
        import json
        if args.audit_diagnostics:
            from .msp_a10_runtime_diagnostic import run
        else:
            from .msp_local_runtime_diagnostic import run
        try:result=run()
        except Exception:
            print("Runtime diagnostic refused")
            raise SystemExit(2)
        print(json.dumps(result,sort_keys=True))
        return
    root=tk.Tk()
    LocalSuite(root)
    root.mainloop()

if __name__=="__main__":main()
