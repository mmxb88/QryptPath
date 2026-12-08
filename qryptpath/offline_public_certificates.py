"""Bounded public X.509 bundle acquisition and metadata-only interchange.

No recursive filesystem scan, private key parsing, network or trust assertion.
Use an explicitly selected public certificate file on an authorized machine.
"""
import argparse
import base64
import copy
import hashlib
import json
import re
from pathlib import Path
from .cert_evidence import parse_certificate_metadata
from .msp_discovery_draft import compatible
from .msp_report_publish import publish_report
from .offline_planner import read_selected_file
from .__main__ import unique_pairs

MAX_INPUT=2_000_000
MAX_ROWS=1024
SCHEMA="qryptpath-public-certificates-1"
PEM=re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----")

def collect_file(path,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit authorization required")
    path=Path(path)
    if path.suffix.lower() not in (".pem",".crt",".cer",".der"):raise ValueError("public certificate file required")
    raw=read_selected_file(path,limit=MAX_INPUT)
    # Accept only complete certificate blocks and whitespace. Never parse a
    # private key, mixed key/certificate PEM, PKCS#12 or arbitrary ASN.1 file.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    if b"-----BEGIN" in raw:
        certs=[]
        cursor=0
        for match in PEM.finditer(raw):
            if raw[cursor:match.start()].strip() or len(certs)>=MAX_ROWS:raise ValueError("unsupported PEM content")
            body=b"".join(match.group(1).splitlines())
            der=base64.b64decode(body,validate=True)
            if base64.b64encode(der)!=body:raise ValueError("noncanonical certificate encoding")
            certs.append(x509.load_der_x509_certificate(der))
            cursor=match.end()
        if not certs or raw[cursor:].strip():raise ValueError("certificate-only PEM required")
    else:
        certs=[x509.load_der_x509_certificate(raw)]
    from cryptography.hazmat.primitives import serialization
    if b"-----BEGIN" not in raw and certs[0].public_bytes(serialization.Encoding.DER)!=raw:
        raise ValueError("exact DER certificate required")
    rows={}
    for cert in certs:
        fp=cert.fingerprint(hashes.SHA256()).hex()
        key_oid=cert.public_key_algorithm_oid.dotted_string
        sig_oid=cert.signature_algorithm_oid.dotted_string
        parse_certificate_metadata(dict(public_key_oid=key_oid,signature_oid=sig_oid))
        row=dict(sha256=fp,public_key_oid=key_oid,signature_oid=sig_oid)
        if fp in rows and rows[fp]!=row:raise ValueError("inconsistent certificate metadata")
        rows[fp]=row
    return dict(schema=SCHEMA,total=len(rows),rows=[rows[k] for k in sorted(rows)])

def parse_snapshot(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_INPUT:raise ValueError("invalid snapshot size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","total","rows"} or d["schema"]!=SCHEMA:raise ValueError("invalid certificate snapshot")
    if type(d["total"]) is not int or not 1<=d["total"]<=MAX_ROWS or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid count")
    by={}
    for r in d["rows"]:
        if type(r) is not dict or set(r)!={"sha256","public_key_oid","signature_oid"}:raise ValueError("invalid row")
        fp=r["sha256"]
        if type(fp) is not str or not re.fullmatch("[0-9a-f]{64}",fp) or fp in by:raise ValueError("invalid fingerprint")
        meta=parse_certificate_metadata({k:r[k] for k in ("public_key_oid","signature_oid")})
        by[fp]=dict(sha256=fp,algorithms=meta["algorithms"])
    return dict(total=d["total"],rows=[by[k] for k in sorted(by)],coverage="selected-public-certificate-files-only",
                evidence_verified=False,chain_verified=False,migration_authorized=False,
                source_sha256=hashlib.sha256(raw).hexdigest())

class PublicCertificateAcquisition:
    def __init__(self):
        self.report=None

    def load(self,path,*,authorized=False):
        self.report=None
        if authorized is not True:raise PermissionError("explicit authorization required")
        p=Path(path)
        raw=read_selected_file(p,limit=MAX_INPUT) if p.suffix.lower()==".json" else json.dumps(collect_file(p,authorized=True),sort_keys=True,separators=(",",":")).encode()
        self.report=parse_snapshot(raw)
        return copy.deepcopy(self.report)

    def clear(self):self.report=None

    def draft(self,fp,role):
        if self.report is None:raise ValueError("fresh observation required")
        matches=[r for r in self.report["rows"] if r["sha256"]==fp]
        if len(matches)!=1:raise ValueError("observation unavailable")
        alg=compatible(matches[0]["algorithms"][0]["algorithm"],role)
        return dict(id="cert-"+fp,role=role,algorithm=alg,duration_months="",confidentiality_months="",
                    criticality="",depends_on="",evidence="cert-"+fp+"-key")

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("certificate",type=Path)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--output",required=True,type=Path)
    args=p.parse_args(argv)
    try:
        if args.output.suffix.lower()!=".json":raise ValueError("JSON output required")
        if args.output.exists():raise FileExistsError("new output required")
        d=collect_file(args.certificate,authorized=args.authorized)
        raw=(json.dumps(d,sort_keys=True,indent=2)+"\n").encode()
        parse_snapshot(raw)
        publish_report(args.output,raw)
        print("Public certificate metadata rows:",d["total"])
        return 0
    except (OSError,ValueError,TypeError,ImportError,RecursionError):
        print("Collection refused: verify public certificate file, consent, dependencies and new output path.")
        return 2



def build_public_acquisition(window,on_draft,*,collector=None):
    import tkinter as tk
    from tkinter import ttk,filedialog
    class View:
        def __init__(self):
            self.revoked=False
            self.generation=0
            self.model=PublicCertificateAcquisition()
            self.path=None
            window.title("QryptPath — Certificats publics / Linux")
            window.geometry("1000x640")
            window.minsize(780,500)
            outer=ttk.Frame(window,padding=14);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Importer des certificats publics",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Fichier PEM, CRT, CER, DER ou observations JSON collectées sur Linux. Aucun parcours de disque, aucune clé privée ni validation de confiance.",wraplength=740).pack(anchor="w",pady=6)
            bar=ttk.Frame(outer);bar.pack(fill="x")
            self.choose_button=ttk.Button(bar,text="Sélectionner un fichier…",command=self.choose);self.choose_button.pack(side="left")
            self.collect_button=ttk.Button(bar,text="Analyser les certificats",command=self.collect,state="disabled",style="Accent.TButton");self.collect_button.pack(side="left",padx=6)
            self.filename=tk.StringVar(master=window,value="Aucun fichier sélectionné")
            ttk.Label(outer,textvariable=self.filename,wraplength=740).pack(anchor="w",pady=4)
            self.consent=tk.BooleanVar(master=window,value=False)
            ttk.Checkbutton(outer,text="Je suis autorisé à traiter ce fichier public ou ces observations.",variable=self.consent).pack(anchor="w",pady=4)
            self.status=tk.StringVar(master=window,value="Sélectionnez un fichier de certificats publics uniquement.")
            ttk.Label(outer,textvariable=self.status,wraplength=740).pack(anchor="w",pady=5)
            pane=ttk.Frame(outer);pane.pack(fill="both",expand=True)
            pane.columnconfigure(0,weight=1);pane.rowconfigure(0,weight=1)
            self.tree=ttk.Treeview(pane,columns=("fingerprint","key","signature","state"),show="headings",selectmode="browse")
            for col,label,width in (("fingerprint","SHA-256",250),("key","Clé publique",150),("signature","Signature X.509",170),("state","Classification",200)):
                self.tree.heading(col,text=label);self.tree.column(col,width=width,minwidth=80)
            self.tree.grid(row=0,column=0,sticky="nsew")
            y=ttk.Scrollbar(pane,orient="vertical",command=self.tree.yview);y.grid(row=0,column=1,sticky="ns")
            x=ttk.Scrollbar(pane,orient="horizontal",command=self.tree.xview);x.grid(row=1,column=0,sticky="ew")
            self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
            bottom=ttk.Frame(outer);bottom.pack(fill="x",pady=8)
            self.role=tk.StringVar(master=window,value="unknown")
            ttk.Label(bottom,text="Rôle confirmé").pack(side="left")
            ttk.Combobox(bottom,textvariable=self.role,values=("unknown","signature","key-establishment"),state="readonly",width=20).pack(side="left",padx=4)
            self.draft_button=ttk.Button(bottom,text="Préremplir une fiche…",command=self.draft,state="disabled");self.draft_button.pack(side="left",padx=4)
            ttk.Button(bottom,text="Fermer",command=self.close).pack(side="right")
            ttk.Label(outer,text="Un certificat observé n’est pas nécessairement utilisé. Les métadonnées importées ne sont pas authentifiées. Aucun calendrier ni conformité déduits.",wraplength=740).pack(anchor="w")
            self.consent.trace_add("write",self.invalidate)
            window.protocol("WM_DELETE_WINDOW",self.close)

        def invalidate(self,*_):
            if self.revoked:return
            self.generation+=1
            self.model.clear()
            self.tree.delete(*self.tree.get_children())
            self.draft_button.configure(state="disabled")
            self.collect_button.configure(state="normal" if self.path is not None and self.consent.get() else "disabled")

        def choose(self):
            if self.revoked:return
            g=self.generation
            p=filedialog.askopenfilename(parent=window,filetypes=[("Certificats / observations","*.pem *.crt *.cer *.der *.json")])
            if not p or self.revoked or g!=self.generation:return
            self.path=Path(p);self.consent.set(False)
            self.filename.set(self.path.name)
            self.invalidate()
            self.status.set("Confirmez l’autorisation de traitement.")

        def collect(self):
            if self.revoked or self.path is None or not self.consent.get():return
            self.invalidate()
            try:r=self.model.load(self.path,authorized=True)
            except (OSError,ValueError,TypeError,ImportError,RecursionError):
                self.status.set("Fichier refusé : certificat public ou instantané JSON valide requis.");return
            labels={"quantum-vulnerable-algorithm-reported":"Classique déclaré","pqc-algorithm-reported":"PQC déclaré","unknown-review-required":"Inconnu"}
            for row in r["rows"]:
                key,sig=row["algorithms"]
                self.tree.insert("","end",iid=row["sha256"],values=(row["sha256"],key["algorithm"] or key["oid"],sig["algorithm"] or sig["oid"],labels[key["classification"]]))
            if r["total"]:self.draft_button.configure(state="normal")
            self.status.set(f"{r['total']} certificats distincts observés ; provenance non vérifiée.")

        def draft(self):
            if self.revoked or not self.tree.selection():return
            try:fields=self.model.draft(self.tree.selection()[0],self.role.get())
            except ValueError:self.status.set("Rôle incompatible ou observation indisponible.");return
            if on_draft(fields):self.close()

        def revoke(self):
            self.revoked=True;self.generation+=1
            self.model.clear();self.path=None
            self.tree.delete(*self.tree.get_children())
            self.filename.set("");self.consent.set(False)

        def close(self):
            self.revoke();window.destroy()
    return View()

if __name__=="__main__":raise SystemExit(main())
