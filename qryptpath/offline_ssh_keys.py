"""Explicit public OpenSSH key inventory; no SSH execution or network traffic.

Only bare public-key records, not private keys, authorized_keys options,
known_hosts records or certificates. Metadata does not establish key usage.
"""
import argparse
import base64
import hashlib
import json
import re
from pathlib import Path
from .__main__ import unique_pairs
from .offline_planner import read_selected_file
from .msp_report_publish import publish_report

SCHEMA="qryptpath-ssh-public-keys-1"
LIMIT=1_000_000
MAX_ROWS=1024
TYPES={"ssh-rsa":("RSA",None),"ssh-dss":("DSA",1024),
       "ssh-ed25519":("ED25519",256),"ecdsa-sha2-nistp256":("ECDSA",256),
       "ecdsa-sha2-nistp384":("ECDSA",384),"ecdsa-sha2-nistp521":("ECDSA",521)}

def metadata_row(key_type,blob):
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key,Encoding,PublicFormat
    from cryptography.hazmat.primitives.asymmetric import rsa,dsa,ec,ed25519
    if key_type not in TYPES or not 1<=len(blob)<=16384:raise ValueError("unsupported public key")
    key=load_ssh_public_key(key_type.encode("ascii")+b" "+base64.b64encode(blob))
    canonical=key.public_bytes(Encoding.OpenSSH,PublicFormat.OpenSSH).split()
    if canonical!=[key_type.encode("ascii"),base64.b64encode(blob)]:raise ValueError("noncanonical key")
    algorithm,_=TYPES[key_type]
    if isinstance(key,rsa.RSAPublicKey):actual,bits="RSA",key.key_size
    elif isinstance(key,dsa.DSAPublicKey):actual,bits="DSA",key.key_size
    elif isinstance(key,ec.EllipticCurvePublicKey):actual,bits="ECDSA",key.key_size
    elif isinstance(key,ed25519.Ed25519PublicKey):actual,bits="ED25519",256
    else:raise ValueError("unsupported key")
    if actual!=algorithm:raise ValueError("key type mismatch")
    return validate_row(dict(sha256=hashlib.sha256(blob).hexdigest(),key_type=key_type,algorithm=algorithm,bits=bits))

def validate_row(r):
    if type(r) is not dict or set(r)!={"sha256","key_type","algorithm","bits"}:raise ValueError("invalid key row")
    if type(r["sha256"]) is not str or not re.fullmatch("[0-9a-f]{64}",r["sha256"]):raise ValueError("invalid fingerprint")
    if type(r["key_type"]) is not str or r["key_type"] not in TYPES:raise ValueError("unsupported key type")
    algorithm,bits=TYPES[r["key_type"]]
    n=r["bits"]
    if r["algorithm"]!=algorithm or type(n) is not int or (algorithm=="RSA" and not 512<=n<=16384) or (bits is not None and n!=bits):
        raise ValueError("invalid key metadata")
    return dict(r)

def collect_file(path,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit consent required")
    from cryptography.exceptions import UnsupportedAlgorithm
    path=Path(path)
    if path.suffix.lower()!=".pub":raise ValueError("public .pub file required")
    raw=read_selected_file(path,limit=LIMIT)
    if b"PRIVATE KEY" in raw:raise ValueError("private key marker refused")
    rows={}
    count=0
    for line in raw.splitlines():
        if not line.strip():continue
        count+=1
        if count>MAX_ROWS or len(line)>32768:raise ValueError("key limit")
        fields=line.split(None,2)
        if len(fields)<2:raise ValueError("public key record required")
        key_type=fields[0].decode("ascii")
        if key_type not in TYPES:raise ValueError("unsupported public key")
        blob=base64.b64decode(fields[1],validate=True)
        if base64.b64encode(blob)!=fields[1]:raise ValueError("noncanonical key encoding")
        try:r=metadata_row(key_type,blob)
        except UnsupportedAlgorithm as exc:raise ValueError("unsupported public key") from exc
        if r["sha256"] in rows and rows[r["sha256"]]!=r:raise ValueError("inconsistent fingerprint")
        rows[r["sha256"]]=r
    if not rows:raise ValueError("no public key")
    return dict(schema=SCHEMA,total=len(rows),rows=[rows[k] for k in sorted(rows)])

def parse_snapshot(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=LIMIT:raise ValueError("invalid snapshot size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","total","rows"} or d["schema"]!=SCHEMA:raise ValueError("invalid snapshot")
    if type(d["total"]) is not int or not 1<=d["total"]<=MAX_ROWS or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid count")
    rows={}
    for x in d["rows"]:
        r=validate_row(x)
        if r["sha256"] in rows:raise ValueError("duplicate key")
        rows[r["sha256"]]=r
    return dict(schema=SCHEMA,total=len(rows),rows=[rows[k] for k in sorted(rows)],
                source_sha256=hashlib.sha256(raw).hexdigest(),evidence_verified=False,
                usage_verified=False,migration_authorized=False,coverage="selected-public-key-records-only")

def encode(d):
    return (json.dumps(d,sort_keys=True,indent=2)+"\n").encode()

def draft(row):
    r=validate_row(row)
    return dict(id="ssh-"+r["sha256"],role="signature",algorithm=r["algorithm"],duration_months="",
                confidentiality_months="",criticality="",depends_on="",evidence="ssh-"+r["sha256"]+"-key")

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("public_key_file",type=Path)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args(argv)
    try:
        if a.output.suffix.lower()!=".json" or a.output.exists():raise ValueError("new JSON output required")
        raw=encode(collect_file(a.public_key_file,authorized=a.authorized))
        parse_snapshot(raw)
        publish_report(a.output,raw)
        print("Distinct public SSH keys:",parse_snapshot(raw)["total"])
        return 0
    except (OSError,ValueError,TypeError,ImportError,RecursionError):
        print("Collection refused: selected bare public .pub records, consent and new output required.")
        return 2



def build_ssh_view(window,on_draft,*,collector=None):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    class View:
        def __init__(self):
            self.revoked=False;self.generation=0;self.report=None
            window.title("QryptPath — Inventaire des clés publiques SSH")
            window.geometry("1000x610");window.minsize(760,480)
            outer=ttk.Frame(window,padding=14);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Inventaire des clés publiques SSH",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Importez un fichier .pub contenant des clés publiques sans options, ou un instantané JSON. Aucun accès réseau. Aucun usage réel ou droit d’accès déduit.",wraplength=740).pack(anchor="w",pady=6)
            self.consent=tk.BooleanVar(master=window,value=False)
            ttk.Checkbutton(outer,text="Je suis autorisé à traiter ce fichier.",variable=self.consent).pack(anchor="w",pady=4)
            bar=ttk.Frame(outer);bar.pack(fill="x")
            self.import_button=ttk.Button(bar,text="Importer .pub / JSON…",command=self.load);self.import_button.pack(side="left")
            self.export_button=ttk.Button(bar,text="Exporter JSON…",command=self.export,state="disabled");self.export_button.pack(side="right")
            self.status=tk.StringVar(master=window,value="Sélectionnez des clés publiques uniquement.")
            ttk.Label(outer,textvariable=self.status,wraplength=740).pack(anchor="w",pady=5)
            pane=ttk.Frame(outer);pane.pack(fill="both",expand=True)
            pane.columnconfigure(0,weight=1);pane.rowconfigure(0,weight=1)
            self.tree=ttk.Treeview(pane,columns=("fingerprint","type","bits"),show="headings",selectmode="browse")
            for key,label,width in (("fingerprint","Empreinte SHA-256 (hex.)",440),("type","Type de clé",240),("bits","Bits",80)):
                self.tree.heading(key,text=label);self.tree.column(key,width=width,minwidth=70)
            self.tree.grid(row=0,column=0,sticky="nsew")
            y=ttk.Scrollbar(pane,orient="vertical",command=self.tree.yview);y.grid(row=0,column=1,sticky="ns")
            x=ttk.Scrollbar(pane,orient="horizontal",command=self.tree.xview);x.grid(row=1,column=0,sticky="ew")
            self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
            bottom=ttk.Frame(outer);bottom.pack(fill="x",pady=6)
            self.draft_button=ttk.Button(bottom,text="Préremplir une fiche…",command=self.draft,state="disabled");self.draft_button.pack(side="left")
            ttk.Button(bottom,text="Fermer",command=self.close).pack(side="right")
            ttk.Label(outer,text="Les clés publiques classiques nécessitent une revue post-quantique. Leur taille ne suffit pas à déterminer leur sécurité. Aucun algorithme négocié ni signature de session n’est observé.",wraplength=740).pack(anchor="w")
            self.consent.trace_add("write",self.invalidate)
            window.protocol("WM_DELETE_WINDOW",self.close)
        def invalidate(self,*_):
            if self.revoked:return
            self.generation+=1;self.report=None
            self.tree.delete(*self.tree.get_children())
            self.export_button.configure(state="disabled");self.draft_button.configure(state="disabled")
        def load(self):
            if self.revoked or not self.consent.get():return
            g=self.generation
            p=filedialog.askopenfilename(parent=window,filetypes=[("Clés publiques / JSON","*.pub *.json")])
            if not p or self.revoked or g!=self.generation:return
            self.invalidate()
            try:
                path=Path(p)
                raw=read_selected_file(path,limit=LIMIT) if path.suffix.lower()==".json" else encode(collect_file(path,authorized=True))
                self.report=parse_snapshot(raw)
            except (OSError,ValueError,TypeError,ImportError,RecursionError):
                self.status.set("Import refusé : clés publiques valides ou instantané compatible requis.");return
            for r in self.report["rows"]:self.tree.insert("","end",iid=r["sha256"],values=(r["sha256"],r["key_type"],r["bits"]))
            self.export_button.configure(state="normal");self.draft_button.configure(state="normal")
            self.status.set(f"{self.report['total']} clés publiques distinctes ; utilisation et provenance non vérifiées.")
        def draft(self):
            if self.revoked or self.report is None or not self.tree.selection():return
            fp=self.tree.selection()[0]
            r=next((x for x in self.report["rows"] if x["sha256"]==fp),None)
            if r is not None and on_draft(draft(r)):self.close()
        def export(self):
            if self.revoked or self.report is None:return
            g=self.generation
            if not messagebox.askyesno("Export en clair","Confirmez un dossier privé autorisé.",parent=window):return
            if self.revoked or g!=self.generation:return
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".json",filetypes=[("JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            try:
                if Path(p).suffix.lower()!=".json":raise ValueError("JSON required")
                publish_report(Path(p),encode({k:self.report[k] for k in ("schema","total","rows")}))
            except (OSError,ValueError):self.status.set("Export refusé : nouveau fichier JSON requis.")
            else:self.status.set("Métadonnées exportées.")
        def revoke(self):
            self.invalidate();self.revoked=True;self.consent.set(False)
        def close(self):
            self.revoke();window.destroy()
    return View()

if __name__=="__main__":raise SystemExit(main())
