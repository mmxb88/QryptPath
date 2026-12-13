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
STATUS_SCHEMA="qryptpath-public-certificates-2"
LEGACY_SERIAL="nonpositive-serial-fingerprint-only"
PEM=re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----")

def _known_legacy_serial(der):
    """Strict outer/TBS shape only. No signature, trust, or semantic validation."""
    from .pki_native_chain_02 import _tlv
    start, end = _tlv(der, 0, len(der), 0x30)
    tbs, tbs_end = _tlv(der, start, end, 0x30)
    alg, alg_end = _tlv(der, tbs_end, end, 0x30)
    _tlv(der, alg, alg_end, 0x06)  # outer signature AlgorithmIdentifier
    signature, sig_end = _tlv(der, alg_end, end, 0x03)
    if sig_end != end or end != len(der) or sig_end - signature < 2 or der[signature] != 0:
        raise ValueError("exactly one X.509 DER envelope required")
    if der[tbs] == 0xA0:
        version, tbs = _tlv(der, tbs, tbs_end, 0xA0)
        v, ve = _tlv(der, version, tbs, 0x02)
        if ve != tbs or ve - v != 1 or der[v] not in (1, 2):
            raise ValueError("invalid X.509 version")
    first, cursor = _tlv(der, tbs, tbs_end, 0x02)
    serial = der[first:cursor]
    if len(serial) > 1 and ((serial[0] == 0 and serial[1] < 128)
                         or (serial[0] == 255 and serial[1] >= 128)):
        raise ValueError("noncanonical certificate serial")
    if serial != b"\x00" and not serial[0] & 128:
        return False  # handled by cryptography, no fallback after a parser error
    for index in range(5):  # signature, issuer, validity, subject, SPKI
        # An empty subject Name is valid; it has the exact DER bytes 30 00.
        if index == 3 and cursor + 2 <= tbs_end and der[cursor:cursor + 2] == b"\x30\x00":
            cursor += 2
        else:
            field, cursor = _tlv(der, cursor, tbs_end, 0x30)
            if index == 0:
                _tlv(der, field, cursor, 0x06)
            elif index == 2:
                for _ in range(2):
                    if field >= cursor or der[field] not in (0x17, 0x18):
                        raise ValueError("invalid X.509 time envelope")
                    _, field = _tlv(der, field, cursor, der[field])
                if field != cursor:
                    raise ValueError("invalid X.509 validity envelope")
            elif index == 4:
                spki_alg, spki_end = _tlv(der, field, cursor, 0x30)
                _tlv(der, spki_alg, spki_end, 0x06)
                key_bits, key_end = _tlv(der, spki_end, cursor, 0x03)
                if key_end != cursor or key_end-key_bits < 2 or der[key_bits] > 7:
                    raise ValueError("invalid X.509 key envelope")
    for tag in (0x81, 0x82, 0xA3):
        if cursor < tbs_end and der[cursor] == tag:
            _, cursor = _tlv(der, cursor, tbs_end, tag)
    if cursor != tbs_end:
        raise ValueError("unrecognized X.509 envelope")
    return True

def collect_file(path,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit authorization required")
    path=Path(path)
    if path.suffix.lower() not in (".pem",".crt",".cer",".der"):raise ValueError("public certificate file required")
    raw=read_selected_file(path,limit=MAX_INPUT)
    # Accept only complete certificate blocks and whitespace. Never parse a
    # private key, mixed key/certificate PEM, PKCS#12 or arbitrary ASN.1 file.
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    inputs=[]
    if b"-----BEGIN" in raw:
        cursor=0
        for match in PEM.finditer(raw):
            if raw[cursor:match.start()].strip() or len(inputs)>=MAX_ROWS:raise ValueError("unsupported PEM content")
            body=b"".join(match.group(1).splitlines())
            der=base64.b64decode(body,validate=True)
            if base64.b64encode(der)!=body:raise ValueError("noncanonical certificate encoding")
            inputs.append(der)
            cursor=match.end()
        if not inputs or raw[cursor:].strip():raise ValueError("certificate-only PEM required")
    else:
        inputs=[raw]
    rows={}
    legacy=False
    for der in inputs:
        fp=hashlib.sha256(der).hexdigest()
        if _known_legacy_serial(der):
            legacy=True
            row=dict(sha256=fp,public_key_oid=None,signature_oid=None,status=LEGACY_SERIAL)
        else:
            cert=x509.load_der_x509_certificate(der)
            if cert.public_bytes(serialization.Encoding.DER)!=der:
                raise ValueError("exact DER certificate required")
            key_oid=cert.public_key_algorithm_oid.dotted_string
            sig_oid=cert.signature_algorithm_oid.dotted_string
            parse_certificate_metadata(dict(public_key_oid=key_oid,signature_oid=sig_oid))
            row=dict(sha256=fp,public_key_oid=key_oid,signature_oid=sig_oid)
        if fp in rows and rows[fp]!=row:raise ValueError("inconsistent certificate metadata")
        rows[fp]=row
    if legacy:
        for row in rows.values():row.setdefault("status","metadata-read")
    return dict(schema=STATUS_SCHEMA if legacy else SCHEMA,total=len(rows),rows=[rows[k] for k in sorted(rows)])

def parse_snapshot(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_INPUT:raise ValueError("invalid snapshot size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","total","rows"} or d["schema"] not in (SCHEMA,STATUS_SCHEMA):raise ValueError("invalid certificate snapshot")
    if type(d["total"]) is not int or not 1<=d["total"]<=MAX_ROWS or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid count")
    versioned=d["schema"]==STATUS_SCHEMA
    by={}
    for r in d["rows"]:
        fields={"sha256","public_key_oid","signature_oid"}
        if versioned:fields.add("status")
        if type(r) is not dict or set(r)!=fields:raise ValueError("invalid row")
        fp=r["sha256"]
        if type(fp) is not str or not re.fullmatch("[0-9a-f]{64}",fp) or fp in by:raise ValueError("invalid fingerprint")
        if versioned and r["status"]==LEGACY_SERIAL:
            if r["public_key_oid"] is not None or r["signature_oid"] is not None:raise ValueError("unavailable metadata must remain unknown")
            by[fp]=dict(sha256=fp,algorithms=[],status=LEGACY_SERIAL)
        else:
            if versioned and r["status"]!="metadata-read":raise ValueError("invalid metadata status")
            meta=parse_certificate_metadata({k:r[k] for k in ("public_key_oid","signature_oid")})
            by[fp]=dict(sha256=fp,algorithms=meta["algorithms"])
    result=dict(total=d["total"],rows=[by[k] for k in sorted(by)],coverage="selected-public-certificate-files-only",
                evidence_verified=False,chain_verified=False,migration_authorized=False,
                source_sha256=hashlib.sha256(raw).hexdigest())
    if versioned:
        n=sum(r.get("status")==LEGACY_SERIAL for r in by.values())
        result["metadata_coverage"]=dict(metadata_read=len(by)-n,metadata_unknown=n)
    return result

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
        if len(matches)!=1 or not matches[0]["algorithms"]:raise ValueError("algorithm observation unavailable")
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
        print("Public certificate observations:",d["total"],"metadata unknown:",sum(r.get("status")==LEGACY_SERIAL for r in d["rows"]))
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
                if not row["algorithms"]:
                    self.tree.insert("","end",iid=row["sha256"],values=(row["sha256"],"Inconnu","Inconnue","Série historique non positive"))
                    continue
                key,sig=row["algorithms"]
                self.tree.insert("","end",iid=row["sha256"],values=(row["sha256"],key["algorithm"] or key["oid"],sig["algorithm"] or sig["oid"],labels[key["classification"]]))
            if any(row["algorithms"] for row in r["rows"]):self.draft_button.configure(state="normal")
            unknown=r.get("metadata_coverage",{}).get("metadata_unknown",0)
            self.status.set(f"{r['total']} empreintes, dont {unknown} sans métadonnées ; provenance non vérifiée.")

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
