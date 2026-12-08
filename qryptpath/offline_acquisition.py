"""Authorized local certificate acquisition for the offline planner.

Observed certificate objects are not application assets. A selected observation
can prefill a draft, but the operator must supply the migration assumptions.
"""
import copy
import json
import queue
import threading
from pathlib import Path
from .msp_discovery_session import observe
from .msp_certificate_review import review_queue
from .msp_discovery_draft import compatible
from .msp_report_publish import publish_report

LOCATIONS=("CurrentUser","LocalMachine")
STORES=("My","CA","Root")

class CertificateAcquisition:
    def __init__(self,collector=observe):
        self.collector=collector
        self.report=None

    def collect(self,location,store,*,authorized=False):
        self.report=None
        if authorized is not True:raise PermissionError("explicit collection consent required")
        if location not in LOCATIONS or store not in STORES:raise ValueError("unsupported scope")
        raw=self.collector(location,store,authorized=True)
        report=review_queue(raw)
        if (report["location"],report["store"])!=(location,store):raise ValueError("scope mismatch")
        self.report=report
        return copy.deepcopy(report)

    def clear(self):
        self.report=None

    def draft(self,fingerprint,role):
        if self.report is None:raise ValueError("fresh observation required")
        rows=[r for r in self.report["rows"] if r["sha256"]==fingerprint]
        if len(rows)!=1:raise ValueError("observation unavailable")
        row=rows[0]
        alg=compatible(row["algorithms"][0]["algorithm"],role)
        # Blank numeric fields force a conscious estimate in the editor.
        # No observation is automatically promoted or treated as an asset.
        return dict(id="cert-"+fingerprint,role=role,algorithm=alg,
                    duration_months="",confidentiality_months="",criticality="",
                    depends_on="",evidence="cert-"+fingerprint+"-key")

    def export(self,path,*,plaintext_confirmed=False):
        if plaintext_confirmed is not True:raise PermissionError("explicit export consent required")
        if self.report is None:raise ValueError("fresh observation required")
        path=Path(path)
        if path.suffix.lower()!=".json":raise ValueError("JSON required")
        payload=(json.dumps(self.report,sort_keys=True,ensure_ascii=False,indent=2)+"\n").encode("utf-8")
        publish_report(path,payload)


def build_acquisition(window,on_draft,*,collector=observe):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox

    class Acquisition:
        def __init__(self):
            self.model=CertificateAcquisition(collector)
            self.revoked=False
            self.generation=0
            self.pending=None
            self.timer=None
            window.title("QryptPath — Acquisition de certificats Windows")
            window.geometry("1050x660")
            window.minsize(810,520)
            outer=ttk.Frame(window,padding=14);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Découvrir les certificats locaux",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Lecture seule · Sans élévation, export de certificat ni accès aux clés privées. La couverture est limitée au magasin sélectionné.",wraplength=760).pack(anchor="w",pady=(4,8))
            bar=ttk.Frame(outer);bar.pack(fill="x")
            self.location=tk.StringVar(master=window,value="CurrentUser")
            self.store=tk.StringVar(master=window,value="My")
            ttk.Label(bar,text="Emplacement").pack(side="left")
            ttk.Combobox(bar,textvariable=self.location,values=LOCATIONS,state="readonly",width=16).pack(side="left",padx=4)
            ttk.Label(bar,text="Magasin").pack(side="left",padx=(6,0))
            ttk.Combobox(bar,textvariable=self.store,values=STORES,state="readonly",width=8).pack(side="left",padx=4)
            self.consent=tk.BooleanVar(master=window,value=False)
            ttk.Checkbutton(outer,text="Je suis autorisé à lire ce magasin local.",variable=self.consent).pack(anchor="w",pady=4)
            self.collect_button=ttk.Button(bar,text="Collecter",command=self.collect,style="Accent.TButton");self.collect_button.pack(side="left",padx=6)
            self.export_button=ttk.Button(bar,text="Exporter observations JSON…",command=self.export,state="disabled");self.export_button.pack(side="right")
            self.status=tk.StringVar(master=window,value="Sélectionnez un magasin : My (personnels), CA (intermédiaires) ou Root (racines).")
            ttk.Label(outer,textvariable=self.status,wraplength=760).pack(anchor="w",pady=5)
            panel=ttk.Frame(outer);panel.pack(fill="both",expand=True)
            panel.columnconfigure(0,weight=1);panel.rowconfigure(0,weight=1)
            self.tree=ttk.Treeview(panel,columns=("fingerprint","key","signature","state"),show="headings",selectmode="browse")
            for col,label,width in (("fingerprint","SHA-256",225),("key","Clé publique",140),("signature","Signature X.509",155),("state","État de la clé",210)):
                self.tree.heading(col,text=label);self.tree.column(col,width=width,minwidth=80)
            self.tree.grid(row=0,column=0,sticky="nsew")
            y=ttk.Scrollbar(panel,orient="vertical",command=self.tree.yview);y.grid(row=0,column=1,sticky="ns")
            x=ttk.Scrollbar(panel,orient="horizontal",command=self.tree.xview);x.grid(row=1,column=0,sticky="ew")
            self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
            bottom=ttk.Frame(outer);bottom.pack(fill="x",pady=8)
            self.role=tk.StringVar(master=window,value="unknown")
            ttk.Label(bottom,text="Rôle confirmé par l’opérateur").pack(side="left")
            ttk.Combobox(bottom,textvariable=self.role,values=("unknown","signature","key-establishment"),state="readonly",width=20).pack(side="left",padx=5)
            self.draft_button=ttk.Button(bottom,text="Préremplir une fiche…",command=self.draft,state="disabled");self.draft_button.pack(side="left")
            ttk.Button(bottom,text="Fermer",command=self.close).pack(side="right")
            ttk.Label(outer,text="Une observation ne prouve ni l’usage, ni la confiance, ni la taille de clé, ni la conformité. Renseignez durée, criticité et dépendances avant la planification.",wraplength=760).pack(anchor="w")
            for v in (self.location,self.store):v.trace_add("write",self.scope_changed)
            self.consent.trace_add("write",self.invalidate)
            window.protocol("WM_DELETE_WINDOW",self.close)

        def scope_changed(self,*_):
            if self.revoked:return
            self.consent.set(False)
            self.invalidate()

        def invalidate(self,*_):
            if self.revoked:return
            self.generation+=1
            self.model.clear()
            self.tree.delete(*self.tree.get_children())
            self.export_button.configure(state="disabled")
            self.draft_button.configure(state="disabled")
            self.status.set("Nouvelle collecte requise pour ce périmètre.")

        def collect(self):
            if self.revoked or self.pending is not None:return
            if not self.consent.get():
                self.status.set("Autorisation explicite requise.");return
            self.invalidate()
            g=self.generation
            location,store=self.location.get(),self.store.get()
            mailbox=queue.Queue(maxsize=1)
            worker_model=CertificateAcquisition(self.model.collector)
            def work():
                try:
                    worker_model.collect(location,store,authorized=True)
                    mailbox.put((True,worker_model))
                except Exception:
                    mailbox.put((False,None))
            self.pending=(g,mailbox)
            self.collect_button.configure(state="disabled")
            self.status.set("Lecture du magasin local en cours…")
            threading.Thread(target=work,daemon=True).start()
            self.timer=window.after(50,self.poll)

        def poll(self):
            self.timer=None
            if self.revoked or self.pending is None:return
            g,mailbox=self.pending
            try:ok,result=mailbox.get_nowait()
            except queue.Empty:
                self.timer=window.after(50,self.poll);return
            self.pending=None
            self.collect_button.configure(state="normal")
            if g!=self.generation or not self.consent.get():return
            if not ok:
                self.status.set("Collecte refusée ou indisponible : vérifiez Windows, les permissions et la politique PowerShell.");return
            self.model=result
            report=result.report
            labels={"quantum-vulnerable-algorithm-reported":"Classique déclaré","pqc-algorithm-reported":"PQC déclaré","unknown-review-required":"Inconnu"}
            for r in report["rows"]:
                key,sig=r["algorithms"]
                self.tree.insert("","end",iid=r["sha256"],values=(r["sha256"],key["algorithm"] or key["oid"],sig["algorithm"] or sig["oid"],labels[key["classification"]]))
            self.export_button.configure(state="normal")
            if report["total"]:self.draft_button.configure(state="normal")
            self.status.set(f"{report['total']} certificats observés dans {report['location']} / {report['store']}. Couverture inconnue ; aucune migration autorisée.")

        def draft(self):
            if self.revoked or not self.tree.selection():return
            try:fields=self.model.draft(self.tree.selection()[0],self.role.get())
            except ValueError:
                self.status.set("Rôle incompatible avec l’algorithme de clé publique observé.");return
            if on_draft(fields):
                self.close()

        def export(self):
            if self.revoked or self.model.report is None:return
            g=self.generation
            if not messagebox.askyesno("Export en clair","Les empreintes sont des métadonnées potentiellement sensibles. Confirmez un emplacement privé autorisé.",parent=window):return
            if self.revoked or g!=self.generation:return
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".json",filetypes=[("JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            try:self.model.export(p,plaintext_confirmed=True)
            except (OSError,ValueError):self.status.set("Export refusé : nouveau fichier requis.")
            else:self.status.set("Observations enregistrées ; il ne s’agit pas encore d’un inventaire de migration.")

        def revoke(self):
            self.revoked=True
            self.generation+=1
            if self.timer is not None:
                window.after_cancel(self.timer)
                self.timer=None
            self.pending=None
            self.model.clear()
            self.tree.delete(*self.tree.get_children())
            self.consent.set(False)

        def close(self):
            self.revoke()
            window.destroy()

    return Acquisition()
