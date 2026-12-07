"""Native first-run wizard for the synthetic local MSP profile."""
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog
from .msp_first_run import provision

class FirstRunDesktop:
    def __init__(self, root, runner=provision):
        self.root=root
        self.runner=runner
        self.pending=False
        self.closed=False
        self.events=queue.Queue()
        self.controls=[]
        root.title("QryptPath MSP | Première configuration")
        root.geometry("860x580")
        f=ttk.Frame(root,padding=18)
        f.pack(fill="both",expand=True)
        f.columnconfigure(1,weight=1)
        ttk.Label(f,text="Créer un espace de travail chiffré",font=("TkDefaultFont",15,"bold")).grid(row=0,column=0,columnspan=3,sticky="w")
        ttk.Label(f,text="Profil expérimental. Quatre dossiers privés, vides et séparés. La clé de secours est un secret binaire à conserver hors ligne; ne la laissez pas avec la sauvegarde.",wraplength=780).grid(row=1,column=0,columnspan=3,sticky="w",pady=10)
        self.fields={}
        for i,(name,label) in enumerate((("state","Bases chiffrées"),("vault","Coffre DPAPI"),("recovery","Enveloppe de secours"),("key_directory","Clé de secours hors ligne")),2):
            v=tk.StringVar()
            self.fields[name]=v
            ttk.Label(f,text=label).grid(row=i,column=0,sticky="w",pady=4)
            e=ttk.Entry(f,textvariable=v)
            e.grid(row=i,column=1,sticky="ew",padx=8)
            b=ttk.Button(f,text="Parcourir",command=lambda n=name:self.browse(n))
            b.grid(row=i,column=2)
            self.controls.extend((e,b))
        for i,(name,label) in enumerate((("administrator","Administrateur"),("password","Mot de passe"),("repeat","Confirmer le mot de passe")),6):
            v=tk.StringVar()
            self.fields[name]=v
            ttk.Label(f,text=label).grid(row=i,column=0,sticky="w",pady=4)
            e=ttk.Entry(f,textvariable=v,show="*" if name!="administrator" else "")
            e.grid(row=i,column=1,sticky="ew",padx=8)
            self.controls.append(e)
        self.confirmed=tk.BooleanVar(value=False)
        self.synthetic=tk.BooleanVar(value=False)
        self.private_acl=tk.BooleanVar(value=False)
        for i,(v,label) in enumerate(((self.confirmed,"Je confirme la création et la conservation séparée de la clé de secours."),(self.synthetic,"Je confirme l'utilisation de données fictives uniquement."),(self.private_acl,"Je confirme les permissions privées vérifiées pour les quatre dossiers.")),9):
            b=ttk.Checkbutton(f,variable=v,text=label)
            b.grid(row=i,column=0,columnspan=3,sticky="w",pady=3)
            self.controls.append(b)
        self.run_button=ttk.Button(f,text="Initialiser",command=self.start)
        self.run_button.grid(row=12,column=1,sticky="e",pady=10)
        self.status=ttk.Label(f,text="Prêt",wraplength=780)
        self.status.grid(row=13,column=0,columnspan=3,sticky="w")
        root.protocol("WM_DELETE_WINDOW",self.close)
        self.timer=root.after(50,self.poll)
    def browse(self,name):
        if self.pending or self.closed:return
        p=filedialog.askdirectory(parent=self.root,title="Choisir un dossier privé vide")
        if p:self.fields[name].set(p)
    def sync(self):
        for control in self.controls+[self.run_button]:
            control.configure(state="disabled" if self.pending else "normal")
    def start(self):
        if self.pending or self.closed:return
        if not all(v.get() for v in (self.confirmed,self.synthetic,self.private_acl)):
            self.status.configure(text="Refus : trois confirmations obligatoires.")
            return
        values={n:v.get() for n,v in self.fields.items()}
        if not all(values.values()) or values["password"]!=values["repeat"]:
            self.status.configure(text="Refus : renseigner les champs et confirmer le mot de passe.")
            return
        values.pop("repeat")
        self.fields["password"].set("")
        self.fields["repeat"].set("")
        self.pending=True
        self.sync()
        for v in (self.confirmed,self.synthetic,self.private_acl):v.set(False)
        self.status.configure(text="Initialisation en cours. Ne déplacez pas les dossiers.")
        def work():
            try:
                result=self.runner(**values,confirmed=True,synthetic=True,private_acl_confirmed=True)
                self.events.put(result.get("complete") is True and result.get("recovery_verified") is True and result.get("service_started") is False)
            except Exception:
                self.events.put(False)
            finally:
                values.clear()
        threading.Thread(target=work,daemon=False).start()
    def poll(self):
        if self.closed:return
        try:ok=self.events.get_nowait()
        except queue.Empty:pass
        else:
            self.pending=False
            self.sync()
            self.status.configure(text="Initialisation terminée. Clés et récupération vérifiées. Service non démarré." if ok else "Initialisation refusée. Conservez les dossiers partiels pour inspection; ne relancez pas sur ces mêmes dossiers.")
        self.timer=self.root.after(50,self.poll)
    def close(self):
        if self.pending:
            self.status.configure(text="Fermeture refusée pendant une opération.")
            return
        self.closed=True
        self.root.after_cancel(self.timer)
        for v in self.fields.values():v.set("")
        self.root.destroy()

def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--synthetic-only",action="store_true",required=True)
    p.parse_args()
    root=tk.Tk()
    FirstRunDesktop(root)
    root.mainloop()

if __name__=="__main__":main()
