"""Bounded offline, single-tenant evidence register. No automatic asset admission."""
import base64
import copy
import hashlib
import json
import re
from pathlib import Path
from .core import identifier
from .__main__ import unique_pairs
from .offline_planner import read_selected_file
from .msp_report_publish import publish_report
from .offline_public_certificates import STATUS_SCHEMA as PUBLIC_CERT_STATUS_SCHEMA, parse_snapshot as public_certificates
from .offline_crypto_components import parse_snapshot as components
from .offline_process_mappings import parse_snapshot as mappings
from .msp_certificate_review import review_queue
from .offline_tls_acquisition import TLSAcquisition

SCHEMA="qryptpath-observation-register-1"
MAX_SOURCE=2_000_000
MAX_TOTAL=3_500_000
MAX_REGISTER=6_000_000
MAX_SOURCES=64
MAX_ROWS=10000
SHA=re.compile("[0-9a-f]{64}")

def encode(d):
    return json.dumps(d,sort_keys=True,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()

def tls_rows(d):
    # Validate the supplied report through the existing adapter with a
    # local data-only callback; never open a connection while importing.
    required={"schema","host","port","observed_at","protocol","cipher_suite","certificate_sha256",
              "trust_profile","certificate_hostname_verified","handshake_completed","cipher_classification",
              "negotiated_key_exchange","server_handshake_signature","key_exchange_classification",
              "certificate_signature_algorithm","pqc_status","migration_authorized","coverage","limitations"}
    if type(d) is not dict or set(d)!=required:raise ValueError("unsupported TLS observation fields")
    m=TLSAcquisition(lambda *a,**kw:d)
    ca=None if d["trust_profile"]=="runtime-default-trust" else "declared-ca"
    m.collect(d["host"],d["port"],authorized=True,cafile=ca)
    if d["certificate_signature_algorithm"]!="not-observed" or type(d["limitations"]) is not str or len(d["limitations"])>512:
        raise ValueError("invalid TLS limitations")
    return {"kind":"tls","identity":d["host"]+":"+str(d["port"]),
            "detail":{k:d[k] for k in ("protocol","cipher_suite","certificate_sha256","negotiated_key_exchange","key_exchange_classification","server_handshake_signature","trust_profile","observed_at")}}

def normalize(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_SOURCE:raise ValueError("invalid source size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict:raise ValueError("invalid source")
    schema=d.get("schema")
    if schema=="qryptpath-adcs-templates-1":
        from .offline_adcs import parse_snapshot
        r=parse_snapshot(raw)
        return [dict(kind="adcs-template",identity=x["template_id"],detail={k:v for k,v in x.items() if k!="template_id"}) for x in r["rows"]]
    if schema=="qryptpath-windows-pki-1":
        from .offline_pki import parse_snapshot
        r=parse_snapshot(raw)
        return [dict(kind="pki",identity=x["sha256"],detail=dict(location=r["location"],store=r["store"],**{k:v for k,v in x.items() if k!="sha256"})) for x in r["rows"]]
    if schema in ("qryptpath-public-certificates-1",PUBLIC_CERT_STATUS_SCHEMA):
        r=public_certificates(raw)
        return [dict(kind="certificate",identity=x["sha256"],detail={k:v for k,v in x.items() if k!="sha256"}) for x in r["rows"]]
    if schema in ("qryptpath-windows-certificates-2","qryptpath-certificate-review-1"):
        if schema=="qryptpath-windows-certificates-2":r=review_queue(raw)
        else:
            required={"schema","location","store","total","rows","source_sha256","coverage","evidence_verified","chain_verified","migration_authorized","limitation"}
            if set(d)!=required or type(d["rows"]) is not list or not isinstance(d["source_sha256"],str) or not SHA.fullmatch(d["source_sha256"]):raise ValueError("invalid Windows report")
            rows=[]
            for x in d["rows"]:
                if type(x) is not dict or type(x.get("algorithms")) is not list or len(x["algorithms"])!=2:raise ValueError("invalid certificate row")
                a,b=x["algorithms"]
                if not isinstance(a,dict) or not isinstance(b,dict):raise ValueError("invalid algorithms")
                rows.append(dict(sha256=x.get("sha256"),public_key_oid=a.get("oid"),signature_oid=b.get("oid")))
            r=review_queue(encode(dict(schema="qryptpath-windows-certificates-2",location=d["location"],store=d["store"],total=d["total"],rows=rows)))
            r["source_sha256"]=d["source_sha256"]
            if r!=d:raise ValueError("inconsistent Windows report")
        return [dict(kind="certificate",identity=x["sha256"],detail={"algorithms":x["algorithms"],"location":r["location"],"store":r["store"]}) for x in r["rows"]]
    if schema=="qryptpath-ssh-public-keys-1":
        from .offline_ssh_keys import parse_snapshot
        r=parse_snapshot(raw)
        return [dict(kind="ssh-key",identity=x["sha256"],detail={k:x[k] for k in ("key_type","algorithm","bits")}) for x in r["rows"]]
    if schema=="qryptpath-crypto-components-1":
        r=components(raw)
        return [dict(kind="component",identity=x["source"]+":"+x["name"]+":"+x["architecture"],detail={"version":x["version"]}) for x in r["rows"]]
    if schema=="qryptpath-windows-application-availability-1":
        if set(d)!={"schema","application","status"} or d["status"]!="not-running":
            raise ValueError("invalid application availability observation")
        return [dict(kind="application-unavailable",identity=identifier(d["application"]),detail=dict(status="not-running"))]
    if schema in ("qryptpath-process-crypto-mappings-1","qryptpath-windows-process-crypto-mappings-1"):
        r=mappings(raw)
        return [dict(kind="mapping",identity=r["application"]+":"+x["library"],detail={"deleted":x["deleted"],"platform":"windows" if schema.startswith("qryptpath-windows") else "linux"}) for x in r["rows"]]
    if schema=="qryptpath-msp-tls-observation-1":return [tls_rows(d)]
    if schema=="qryptpath-tls-list-observations-1":
        from .msp_tls_discovery import validate_endpoint
        from .offline_tls_batch import MAX_ENDPOINTS
        if set(d)!={"schema","requested","attempted","completed","complete","rows","migration_authorized","coverage"} or d["complete"] is not True or d["migration_authorized"] is not False or d["coverage"]!="explicit-list-only":raise ValueError("invalid batch")
        n=d["requested"]
        if type(n) is not int or not 1<=n<=MAX_ENDPOINTS or type(d["attempted"]) is not int or type(d["completed"]) is not int or d["attempted"]!=n or d["completed"]!=n or type(d["rows"]) is not list or len(d["rows"])!=n:raise ValueError("invalid batch count")
        seen=set();out=[]
        for x in d["rows"]:
            if type(x) is not dict or set(x)!={"host","port","status","observation","draft"}:raise ValueError("invalid batch row")
            ep=validate_endpoint(x["host"],x["port"])
            if ep!=(x["host"],x["port"]) or ep in seen:raise ValueError("invalid endpoint")
            seen.add(ep)
            if x["status"]=="refused" and x["observation"] is None and x["draft"] is None:
                out.append(dict(kind="tls-refused",identity=ep[0]+":"+str(ep[1]),detail={}))
            elif x["status"]=="observed":
                obs=x["observation"]
                row=tls_rows(obs)
                if (obs["host"],obs["port"])!=ep:raise ValueError("endpoint mismatch")
                m=TLSAcquisition(lambda *a,**kw:obs)
                m.collect(*ep,authorized=True,cafile=None if obs["trust_profile"]=="runtime-default-trust" else "declared-ca")
                if x["draft"]!=m.draft():raise ValueError("inconsistent batch draft")
                out.append(row)
            else:raise ValueError("invalid batch status")
        return out
    raise ValueError("unsupported observation source")

class ObservationRegister:
    def __init__(self,tenant):
        self.tenant=identifier(tenant)
        self._sources={}
        self._rows={}

    def clear(self):self._sources.clear();self._rows.clear()

    def add(self,machine,raw,*,authorized=False):
        if authorized is not True:raise PermissionError("explicit import consent required")
        machine=identifier(machine)
        rows=normalize(raw)
        digest=hashlib.sha256(raw).hexdigest()
        key=(machine,digest)
        if key in self._sources:return False
        if len(self._sources)>=MAX_SOURCES or sum(len(x) for x in self._sources.values())+len(raw)>MAX_TOTAL:raise ValueError("register source limit")
        new={}
        for x in rows:
            row=dict(machine=machine,**x)
            k=encode(row)
            new[k]=row
        if len(self._rows.keys()|new.keys())>MAX_ROWS:raise ValueError("register row limit")
        self._sources[key]=raw
        for k,row in new.items():
            if k not in self._rows:self._rows[k]=dict(row,sources=[])
            self._rows[k]["sources"].append(digest)
            self._rows[k]["sources"].sort()
        return True

    def merge(self,other,*,authorized=False):
        if authorized is not True:raise PermissionError("explicit merge consent required")
        if not isinstance(other,ObservationRegister) or other.tenant!=self.tenant:raise ValueError("register scope mismatch")
        staged=ObservationRegister.restore(self.serialize(),self.tenant,authorized=True)
        added=0
        for (machine,digest),raw in sorted(other._sources.items()):
            if hashlib.sha256(raw).hexdigest()!=digest:raise ValueError("source digest mismatch")
            added+=int(staged.add(machine,raw,authorized=True))
        self._sources=staged._sources
        self._rows=staged._rows
        return added

    def snapshot(self):
        return dict(tenant=self.tenant,sources=len(self._sources),rows=copy.deepcopy([self._rows[k] for k in sorted(self._rows)]),
                    evidence_verified=False,migration_authorized=False)

    def serialize(self):
        d=dict(schema=SCHEMA,tenant=self.tenant,sources=[dict(machine=k[0],sha256=k[1],data=base64.b64encode(self._sources[k]).decode("ascii")) for k in sorted(self._sources)])
        raw=encode(d)
        if len(raw)>MAX_REGISTER:raise ValueError("register size limit")
        return raw

    def save(self,path,*,plaintext_confirmed=False):
        if plaintext_confirmed is not True:raise PermissionError("explicit plaintext consent required")
        if Path(path).suffix.lower()!=".json":raise ValueError("JSON required")
        publish_report(Path(path),self.serialize())

    @classmethod
    def restore(cls,raw,tenant,*,authorized=False):
        if authorized is not True:raise PermissionError("explicit import consent required")
        if type(raw) is not bytes or not 1<=len(raw)<=MAX_REGISTER:raise ValueError("invalid register size")
        d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
        if type(d) is not dict or set(d)!={"schema","tenant","sources"} or d["schema"]!=SCHEMA or d["tenant"]!=tenant or type(d["sources"]) is not list or len(d["sources"])>MAX_SOURCES:raise ValueError("register scope mismatch")
        r=cls(tenant)
        for x in d["sources"]:
            if type(x) is not dict or set(x)!={"machine","sha256","data"} or type(x["data"]) is not str:raise ValueError("invalid source record")
            payload=base64.b64decode(x["data"],validate=True)
            if base64.b64encode(payload).decode("ascii")!=x["data"] or hashlib.sha256(payload).hexdigest()!=x["sha256"]:raise ValueError("source digest mismatch")
            if not r.add(x["machine"],payload,authorized=True):raise ValueError("duplicate source")
        return r


def build_register_view(window,on_draft=None,*,tenant):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox,simpledialog
    class View:
        def __init__(self):
            self.model=ObservationRegister(tenant)
            self.revoked=False;self.generation=0;self.dirty=False
            window.title("QryptPath — Registre des observations")
            window.geometry("1100x680");window.minsize(820,520)
            outer=ttk.Frame(window,padding=14);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Centre d’acquisition multi-machines",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Périmètre : "+tenant+" · Sources déclarées non authentifiées · Aucun actif créé automatiquement.",wraplength=800).pack(anchor="w",pady=5)
            bar=ttk.Frame(outer);bar.pack(fill="x",pady=5)
            self.machine=tk.StringVar(master=window)
            ttk.Label(bar,text="Alias machine").pack(side="left")
            ttk.Entry(bar,textvariable=self.machine,width=20).pack(side="left",padx=4)
            self.import_button=ttk.Button(bar,text="Ajouter une observation…",command=self.load);self.import_button.pack(side="left",padx=4)
            self.open_button=ttk.Button(bar,text="Ouvrir registre…",command=self.restore);self.open_button.pack(side="left",padx=4)
            self.save_button=ttk.Button(bar,text="Enregistrer chiffré…",command=self.save,state="disabled");self.save_button.pack(side="left",padx=4)
            mergebar=ttk.Frame(outer);mergebar.pack(fill="x",pady=3)
            self.merge_button=ttk.Button(mergebar,text="Fusionner un registre chiffré…",command=self.merge);self.merge_button.pack(side="left")
            self.cbom_button=ttk.Button(mergebar,text="Exporter CBOM CycloneDX…",command=self.export_cbom,state="disabled");self.cbom_button.pack(side="left",padx=5)
            self.consent=tk.BooleanVar(master=window,value=False)
            ttk.Checkbutton(outer,text="Je suis autorisé à importer ces observations dans ce périmètre.",variable=self.consent).pack(anchor="w")
            self.status=tk.StringVar(master=window,value="Ajoutez les instantanés JSON des collecteurs, machine par machine.")
            ttk.Label(outer,textvariable=self.status,wraplength=800).pack(anchor="w",pady=5)
            filters=ttk.Frame(outer);filters.pack(fill="x",pady=(0,4))
            self.review_filter=tk.StringVar(master=window,value="Toutes")
            self.review_choices={"Toutes":None,"Expirés":("validity","expired"),"À renouveler (90 j)":("validity","renewal-review"),
                                 "Pas encore valides":("validity","not-yet-valid"),"Validité inconnue":("validity","unknown"),
                                 "Algorithmes classiques":("risk","classical-review"),"PQC déclaré":("risk","pqc-reported-review"),
                                 "Algorithmes inconnus":("risk","unknown-review")}
            ttk.Label(filters,text="Filtre de revue").pack(side="left")
            choice=ttk.Combobox(filters,textvariable=self.review_filter,values=tuple(self.review_choices),state="readonly",width=24)
            choice.pack(side="left",padx=5);choice.bind("<<ComboboxSelected>>",lambda event:self.refresh())
            ttk.Button(filters,text="Actualiser la revue",command=self.refresh).pack(side="left",padx=5)
            self.correlation_mode=tk.BooleanVar(master=window,value=False)
            ttk.Checkbutton(filters,text="Regrouper par empreinte",variable=self.correlation_mode,command=self.refresh).pack(side="left",padx=5)
            self.analysis=None;self.correlation=None
            self.review_summary=tk.StringVar(master=window,value="")
            ttk.Label(outer,textvariable=self.review_summary,wraplength=850).pack(anchor="w",pady=(0,4))
            footer=ttk.Frame(outer);footer.pack(side="bottom",fill="x",pady=(4,0))
            self.close_button=ttk.Button(footer,text="Fermer",command=self.close);self.close_button.pack(side="right",padx=(8,0))
            self.warning_label=ttk.Label(footer,text="Le registre .qpr est chiffré ; les sources et exports JSON restent en clair. Protégez les fichiers et conservez la phrase secrète. Empreintes non authentifiées.",wraplength=630)
            self.warning_label.pack(side="left",fill="x",expand=True)
            detail_frame=ttk.Frame(outer);detail_frame.pack(side="bottom",fill="x",pady=4)
            self.details=tk.Text(detail_frame,height=4,wrap="word",state="disabled")
            detail_scroll=ttk.Scrollbar(detail_frame,orient="vertical",command=self.details.yview)
            self.details.configure(yscrollcommand=detail_scroll.set)
            detail_scroll.pack(side="right",fill="y");self.details.pack(side="left",fill="x",expand=True)
            pane=ttk.Frame(outer);pane.pack(fill="both",expand=True)
            pane.columnconfigure(0,weight=1);pane.rowconfigure(0,weight=1)
            self.tree=ttk.Treeview(pane,columns=("machine","kind","identity","sources","review"),show="headings",selectmode="browse")
            for key,label,width in (("machine","Machine",140),("kind","Type",125),("identity","Observation",310),("sources","Sources",70),("review","Revue",190)):
                self.tree.heading(key,text=label);self.tree.column(key,width=width,minwidth=60)
            self.tree.grid(row=0,column=0,sticky="nsew")
            y=ttk.Scrollbar(pane,orient="vertical",command=self.tree.yview);y.grid(row=0,column=1,sticky="ns")
            x=ttk.Scrollbar(pane,orient="horizontal",command=self.tree.xview);x.grid(row=1,column=0,sticky="ew")
            self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
            self.tree.bind("<<TreeviewSelect>>",self.detail)

            self.machine.trace_add("write",self.scope_changed)
            self.consent.trace_add("write",self.consent_changed)
            window.protocol("WM_DELETE_WINDOW",self.close)
        def scope_changed(self,*_):
            if self.revoked:return
            self.generation+=1;self.consent.set(False)
        def consent_changed(self,*_):
            if not self.revoked:self.generation+=1
        def set_detail(self,value):
            self.details.configure(state="normal");self.details.delete("1.0","end")
            if value:self.details.insert("1.0",value)
            self.details.configure(state="disabled")
        def refresh(self):
            if self.revoked:return
            self.tree.delete(*self.tree.get_children());self.set_detail("")
            r=self.model.snapshot()
            labels={"adcs-template":"Modèle AD CS","pki":"Certificat PKI","ssh-key":"Clé SSH","certificate":"Certificat","component":"Composant","mapping":"Bibliothèque","application-unavailable":"Application non observée","tls":"TLS observé","tls-refused":"TLS refusé"}
            from datetime import datetime,timezone
            from .offline_observation_review import review
            analysis=review(self.model,datetime.now(timezone.utc))
            self.analysis=analysis
            vc=analysis["validity_counts"];rc=analysis["risk_counts"]
            self.review_summary.set(f"Certificats observés : {vc['expired']} expirés · {vc['renewal-review']} à renouveler (90 j) · {vc['unknown']} validité inconnue | Revue classique : {rc['classical-review']} observations")
            validity_labels={"expired":"Expiré","not-yet-valid":"Pas encore valide","renewal-review":"Renouvellement ≤90 j","within-declared-validity":"Dans la période déclarée","unknown":"Validité inconnue"}
            risk_labels={"classical-review":"Classique à revoir","pqc-reported-review":"PQC déclaré","unknown-review":"Algorithme inconnu","not-assessed":"Non évalué"}
            if self.correlation_mode.get():
                from .offline_correlation import correlate
                self.correlation=correlate(self.model)
                result=self.correlation
                self.tree.heading("sources",text="Occurrences")
                group_labels={"x509-certificate":"Certificat X.509","ssh-public-key":"Clé publique SSH"}
                group_states={"conflicting-metadata":"Métadonnées contradictoires","matching-reported-fingerprint":"Empreinte commune","single-observation":"Observation unique"}
                for i,g in enumerate(result["groups"]):
                    self.tree.insert("","end",iid="group-"+str(i),values=(", ".join(g["machines"]),group_labels[g["family"]],g["fingerprint"],g["observations"],group_states[g["status"]]))
                self.review_summary.set(f"{result['unique_reported_fingerprints']} empreintes distinctes · {result['correlated_groups']} groupes rapprochés · {result['conflicts']} groupes incohérents")
                self.save_button.configure(state="normal" if r["sources"] else "disabled");self.cbom_button.configure(state="normal" if r["sources"] else "disabled")
                self.status.set("Vue par empreinte déclarée ; filtres de revue non appliqués. Le registre complet reste intact.")
                return
            self.correlation=None
            self.tree.heading("sources",text="Sources")
            selected=self.review_choices.get(self.review_filter.get())
            for i,row in enumerate(r["rows"]):
                a=analysis["rows"][i]
                if selected and (a[selected[0]]!=selected[1] or selected[0]=="validity" and row["kind"] not in ("certificate","pki")):continue
                description=validity_labels[a["validity"]] if row["kind"] in ("certificate","pki") else risk_labels[a["risk"]]
                self.tree.insert("","end",iid=str(i),values=(row["machine"],labels[row["kind"]],row["identity"],len(row["sources"]),description))
            self.save_button.configure(state="normal" if r["sources"] else "disabled");self.cbom_button.configure(state="normal" if r["sources"] else "disabled")
            self.status.set(f"{r['sources']} sources · {len(r['rows'])} observations distinctes · {len({x['machine'] for x in r['rows']})} machines avec observations.")
        def detail(self,event=None):
            if self.revoked or not self.tree.selection():return
            item=self.tree.selection()[0]
            if item.startswith("group-"):
                if self.correlation is not None:
                    self.set_detail(json.dumps(self.correlation["groups"][int(item[6:])],ensure_ascii=False,indent=2))
                return
            rows=self.model.snapshot()["rows"]
            index=int(item)
            if index<len(rows):self.set_detail(json.dumps(dict(rows[index],review=self.analysis["rows"][index],review_as_of=self.analysis["as_of"]),ensure_ascii=False,indent=2))
        def load(self):
            if self.revoked or not self.consent.get():return
            try:machine=identifier(self.machine.get())
            except ValueError:self.status.set("Alias machine invalide.");return
            g=self.generation
            p=filedialog.askopenfilename(parent=window,filetypes=[("JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            try:added=self.model.add(machine,read_selected_file(p,limit=MAX_SOURCE),authorized=True)
            except (OSError,ValueError,TypeError,RecursionError):
                self.status.set("Source refusée : format, taille ou métadonnées incohérentes.");return
            if added:self.dirty=True;self.refresh()
            else:self.status.set("Cette source exacte existe déjà pour cet alias.")
        def discard_ok(self):
            return not self.revoked and (not self.dirty or messagebox.askyesno("Registre non enregistré","Abandonner les modifications non enregistrées ?",parent=window)) and not self.revoked
        def restore(self):
            if self.revoked or not self.consent.get():return
            g=self.generation
            if not self.discard_ok() or g!=self.generation:return
            p=filedialog.askopenfilename(parent=window,filetypes=[("Registre chiffré QPR","*.qpr"),("Ancien registre JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            path=Path(p)
            try:
                if path.suffix.lower()==".qpr":
                    from .offline_register_crypto import open_register
                    password=simpledialog.askstring("Registre chiffré","Phrase secrète du registre :",show="*",parent=window)
                    if password is None or self.revoked or g!=self.generation:return
                    try:r=open_register(read_selected_file(path,limit=MAX_REGISTER),tenant,password,authorized=True)
                    finally:password=None
                    migrated=False
                elif path.suffix.lower()==".json":
                    if not messagebox.askyesno("Ancien registre non chiffré","Importer ce registre en clair ? Enregistrez ensuite une nouvelle copie chiffrée.",parent=window):return
                    if self.revoked or g!=self.generation:return
                    r=ObservationRegister.restore(read_selected_file(path,limit=MAX_REGISTER),tenant,authorized=True)
                    migrated=True
                else:raise ValueError("unsupported extension")
            except (OSError,ValueError,TypeError,RecursionError,ImportError):
                self.status.set("Registre refusé : phrase secrète, périmètre, intégrité ou format invalide.");return
            if self.revoked or g!=self.generation:r.clear();return
            self.model=r;self.dirty=migrated;self.refresh()
            if migrated:self.status.set("Ancien registre importé ; enregistrez une copie chiffrée. L’original reste en clair.")
        def merge(self):
            if self.revoked or not self.consent.get():return
            g=self.generation
            p=filedialog.askopenfilename(parent=window,filetypes=[("Registre chiffré QPR","*.qpr")])
            if not p or self.revoked or g!=self.generation:return
            if Path(p).suffix.lower()!=".qpr":
                self.status.set("Fusion refusée : fichier .qpr requis.");return
            password=simpledialog.askstring("Fusion de registre","Phrase secrète du registre source :",show="*",parent=window)
            if password is None or self.revoked or g!=self.generation:return
            try:
                from .offline_register_crypto import open_register
                other=open_register(read_selected_file(p,limit=MAX_REGISTER),tenant,password,authorized=True)
                try:added=self.model.merge(other,authorized=True)
                finally:other.clear()
            except (OSError,ValueError,TypeError,RecursionError,ImportError):
                self.status.set("Fusion refusée : aucun changement. Vérifiez périmètre, phrase secrète et limites.");return
            finally:password=None
            if added:self.dirty=True;self.refresh()
            self.status.set(f"{added} nouvelles sources fusionnées. Les doublons exacts sont ignorés.")
        def export_cbom(self):
            if self.revoked or not self.model.snapshot()["sources"]:return
            g=self.generation
            if not messagebox.askyesno("CBOM en clair","Le CBOM contient toutes les observations, les alias et les empreintes. Confirmez un emplacement privé autorisé.",parent=window):return
            if self.revoked or g!=self.generation:return
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".json",filetypes=[("CycloneDX JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            try:
                from .offline_cbom import export_cbom
                export_cbom(self.model,p,plaintext_confirmed=True)
            except (OSError,ValueError,TypeError,ImportError):self.status.set("Export CBOM refusé : nouveau fichier JSON requis.");return
            self.status.set("CBOM complet exporté en clair. Aucune conformité ou dépendance non vérifiée affirmée.")
        def save(self):
            if self.revoked or not self.model.snapshot()["sources"]:return
            g=self.generation
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".qpr",filetypes=[("Registre chiffré QPR","*.qpr")])
            if not p or self.revoked or g!=self.generation:return
            if Path(p).suffix.lower()!=".qpr" or Path(p).exists():
                self.status.set("Enregistrement refusé : nouveau fichier .qpr requis.");return
            password=simpledialog.askstring("Nouveau registre","Phrase secrète (16 caractères minimum, sans récupération) :",show="*",parent=window)
            if password is None or self.revoked or g!=self.generation:return
            confirm=simpledialog.askstring("Confirmer","Confirmez la phrase secrète :",show="*",parent=window)
            if confirm is None or self.revoked or g!=self.generation:return
            if password!=confirm:
                self.status.set("Les phrases secrètes ne correspondent pas.");return
            try:
                from .offline_register_crypto import save_register
                save_register(p,self.model,password)
            except (OSError,ValueError,ImportError):
                self.status.set("Enregistrement refusé : phrase secrète valide et nouveau fichier .qpr requis.");return
            finally:password=confirm=None
            self.dirty=False;self.status.set("Registre chiffré enregistré. Conservez la phrase secrète en lieu sûr.")
        def revoke(self):
            self.revoked=True;self.generation+=1;self.dirty=False
            self.model.clear();self.tree.delete(*self.tree.get_children());self.set_detail("")
            self.analysis=None;self.correlation=None;self.correlation_mode.set(False);self.review_summary.set("");self.review_filter.set("Toutes")
            self.machine.set("");self.consent.set(False)
        def close(self):
            if self.discard_ok():self.revoke();window.destroy()
    return View()
