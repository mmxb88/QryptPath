"""Explicit single-endpoint TLS observation and manual migration draft."""
import copy
import hashlib
import json
import queue
import re
import threading
from pathlib import Path
from .msp_tls_discovery import observe, validate_endpoint, migration_action
from .tls_evidence import CLASSICAL, HYBRID, NAME
from .msp_report_publish import publish_report

class TLSAcquisition:
    def __init__(self,collector=observe):
        self.collector=collector
        self.report=None

    def collect(self,host,port,*,authorized=False,cafile=None):
        self.report=None
        if authorized is not True:raise PermissionError("explicit endpoint consent required")
        host,port=validate_endpoint(host,port)
        kwargs={"authorized":True}
        if cafile is not None:kwargs["cafile"]=cafile
        r=self.collector(host,port,**kwargs)
        if (type(r) is not dict or r.get("schema")!="qryptpath-msp-tls-observation-1"
            or (r.get("host"),r.get("port"))!=(host,port)
            or r.get("handshake_completed") is not True or r.get("certificate_hostname_verified") is not True
            or r.get("pqc_status")!="unknown" or r.get("migration_authorized") is not False
            or r.get("coverage")!="one-successful-handshake-only"):
            raise ValueError("incomplete or mismatched observation")
        group=r.get("negotiated_key_exchange")
        version=r.get("protocol")
        fingerprint=r.get("certificate_sha256")
        if version not in ("TLSv1.2","TLSv1.3") or not isinstance(group,str) or not NAME.fullmatch(group) or not isinstance(fingerprint,str) or not re.fullmatch("[0-9a-f]{64}",fingerprint):
            raise ValueError("invalid TLS metadata")
        expected="unknown"
        if version=="TLSv1.3":
            if group in CLASSICAL:expected="classical-group-observed"
            elif group in HYBRID:expected="hybrid-pqc-group-observed"
        if r.get("key_exchange_classification")!=expected:raise ValueError("inconsistent group classification")
        for key in ("cipher_suite","server_handshake_signature","trust_profile","observed_at"):
            if type(r.get(key)) is not str or not 1<=len(r[key])<=128 or any(ord(c)<32 for c in r[key]):raise ValueError("invalid observation field")
        if r["trust_profile"]!=("operator-supplied-ca" if cafile is not None else "runtime-default-trust"):raise ValueError("trust scope mismatch")
        self.report=copy.deepcopy(r)
        return copy.deepcopy(r)

    def clear(self):self.report=None

    def draft(self):
        r=self.report
        if r is None:raise ValueError("fresh observation required")
        group=r["negotiated_key_exchange"]
        category=r["key_exchange_classification"]
        if category=="classical-group-observed":
            alg=group if group in ("X25519","X448") else "DH" if group.startswith("ffdhe") else "ECDH"
        elif category=="hybrid-pqc-group-observed":alg=group.upper()
        else:alg="UNKNOWN"
        evidence=hashlib.sha256(json.dumps(r,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()
        endpoint=hashlib.sha256(json.dumps([r["host"],r["port"]],separators=(",",":")).encode()).hexdigest()
        return dict(id="tls-"+endpoint,role="key-establishment",algorithm=alg,
                    duration_months="",confidentiality_months="",criticality="",depends_on="",evidence="tls-"+evidence+"-kex")

    def export(self,path,*,plaintext_confirmed=False):
        if plaintext_confirmed is not True:raise PermissionError("explicit export consent required")
        if self.report is None:raise ValueError("fresh observation required")
        if Path(path).suffix.lower()!=".json":raise ValueError("JSON required")
        publish_report(Path(path),(json.dumps(self.report,indent=2,sort_keys=True)+"\n").encode())

def build_tls_acquisition(window,on_draft,*,collector=observe):
    import tkinter as tk
    from tkinter import ttk,messagebox,filedialog
    class View:
        def __init__(self):
            self.model=TLSAcquisition(collector)
            self.revoked=False
            self.generation=0
            self.pending=None
            self.timer=None
            window.title("QryptPath — Observation TLS")
            window.geometry("970x620")
            window.minsize(760,480)
            outer=ttk.Frame(window,padding=16);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Observer un serveur TLS autorisé",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Une adresse et un port uniquement. Connexion TLS avec validation du certificat et du nom ; aucune requête HTTP, aucun identifiant transmis.",wraplength=720).pack(anchor="w",pady=6)
            bar=ttk.Frame(outer);bar.pack(fill="x")
            self.host=tk.StringVar(master=window)
            self.port=tk.StringVar(master=window,value="443")
            ttk.Label(bar,text="Hôte").pack(side="left")
            ttk.Entry(bar,textvariable=self.host,width=34).pack(side="left",padx=5)
            ttk.Label(bar,text="Port").pack(side="left")
            ttk.Entry(bar,textvariable=self.port,width=7).pack(side="left",padx=5)
            self.collect_button=ttk.Button(bar,text="Observer",command=self.collect,style="Accent.TButton");self.collect_button.pack(side="left")
            self.consent=tk.BooleanVar(master=window,value=False)
            ttk.Checkbutton(outer,text="Je suis autorisé à me connecter à cette adresse exacte.",variable=self.consent).pack(anchor="w",pady=5)
            self.status=tk.StringVar(master=window,value="Saisissez un nom DNS ou une adresse IP, sans URL.")
            ttk.Label(outer,textvariable=self.status,wraplength=720).pack(anchor="w",pady=4)
            pane=ttk.Frame(outer);pane.pack(fill="both",expand=True)
            pane.columnconfigure(0,weight=1);pane.rowconfigure(0,weight=1)
            self.tree=ttk.Treeview(pane,columns=("field","value"),show="headings")
            self.tree.heading("field",text="Observation");self.tree.column("field",width=240)
            self.tree.heading("value",text="Valeur observée");self.tree.column("value",width=600)
            self.tree.grid(row=0,column=0,sticky="nsew")
            y=ttk.Scrollbar(pane,orient="vertical",command=self.tree.yview);y.grid(row=0,column=1,sticky="ns")
            x=ttk.Scrollbar(pane,orient="horizontal",command=self.tree.xview);x.grid(row=1,column=0,sticky="ew")
            self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
            self.advice=tk.StringVar(master=window)
            ttk.Label(outer,textvariable=self.advice,wraplength=720).pack(anchor="w",pady=5)
            bottom=ttk.Frame(outer);bottom.pack(fill="x")
            self.draft_button=ttk.Button(bottom,text="Préremplir une fiche…",command=self.draft,state="disabled");self.draft_button.pack(side="left")
            self.export_button=ttk.Button(bottom,text="Exporter JSON…",command=self.export,state="disabled");self.export_button.pack(side="left",padx=5)
            ttk.Button(bottom,text="Fermer",command=self.close).pack(side="right")
            ttk.Label(outer,text="Une connexion réussie ne prouve pas toutes les capacités du serveur. Statut post-quantique global inconnu.",wraplength=720).pack(anchor="w",pady=5)
            for v in (self.host,self.port):v.trace_add("write",self.scope_changed)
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
            self.advice.set("")
            self.draft_button.configure(state="disabled")
            self.export_button.configure(state="disabled")
            self.status.set("Nouvelle observation requise.")

        def collect(self):
            if self.revoked or self.pending is not None:return
            self.invalidate()
            if not self.consent.get():self.status.set("Autorisation explicite requise.");return
            try:
                v=self.port.get()
                if not re.fullmatch("[0-9]{1,5}",v):raise ValueError("invalid port")
                host,port=validate_endpoint(self.host.get(),int(v))
            except ValueError:self.status.set("Adresse ou port invalide.");return
            g=self.generation
            mailbox=queue.Queue(maxsize=1)
            worker=TLSAcquisition(self.model.collector)
            def work():
                try:worker.collect(host,port,authorized=True);mailbox.put(worker)
                except Exception:mailbox.put(None)
            self.pending=(g,mailbox)
            self.collect_button.configure(state="disabled")
            self.status.set("Connexion TLS en cours…")
            threading.Thread(target=work,daemon=True).start()
            self.timer=window.after(50,self.poll)

        def poll(self):
            self.timer=None
            if self.revoked or self.pending is None:return
            g,mailbox=self.pending
            try:worker=mailbox.get_nowait()
            except queue.Empty:self.timer=window.after(50,self.poll);return
            self.pending=None
            self.collect_button.configure(state="normal")
            if g!=self.generation or not self.consent.get():return
            if worker is None:self.status.set("Observation refusée : connexion, certificat ou nom non validé. Aucun repli non sécurisé.");return
            self.model=worker
            r=worker.report
            for label,key in (("Serveur","host"),("Port","port"),("Date UTC","observed_at"),("Protocole","protocol"),("Suite TLS","cipher_suite"),("Groupe négocié","negotiated_key_exchange"),("Signature de la poignée de main","server_handshake_signature"),("Empreinte certificat","certificate_sha256"),("Confiance","trust_profile")):
                self.tree.insert("","end",values=(label,r[key]))
            self.advice.set(migration_action(r))
            self.status.set("Une connexion TLS validée. Couverture limitée ; statut PQC global inconnu.")
            self.draft_button.configure(state="normal");self.export_button.configure(state="normal")

        def draft(self):
            if self.revoked or self.model.report is None:return
            if on_draft(self.model.draft()):self.close()

        def export(self):
            if self.revoked or self.model.report is None:return
            g=self.generation
            if not messagebox.askyesno("Export en clair","Confirmez un emplacement privé autorisé pour les métadonnées TLS.",parent=window):return
            if self.revoked or g!=self.generation:return
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".json",filetypes=[("JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            try:self.model.export(p,plaintext_confirmed=True)
            except (OSError,ValueError):self.status.set("Export refusé : nouveau fichier requis.")
            else:self.status.set("Observation enregistrée.")

        def revoke(self):
            self.revoked=True;self.generation+=1
            if self.timer is not None:window.after_cancel(self.timer);self.timer=None
            self.pending=None;self.model.clear()
            self.tree.delete(*self.tree.get_children())
            self.host.set("");self.port.set("");self.consent.set(False);self.advice.set("")

        def close(self):
            self.revoke();window.destroy()
    return View()
