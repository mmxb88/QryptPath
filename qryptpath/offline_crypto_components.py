"""Read-only inventory of installed crypto-related packages in explicitly selected environments.

Presence is not proof of loaded code, application usage, vulnerability or PQC support.
No subprocess, package installation, network, application import or recursive scanning.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from importlib import metadata
from .offline_planner import read_selected_file
from .msp_report_publish import publish_report
from .__main__ import unique_pairs

SCHEMA="qryptpath-crypto-components-1"
MAX_ROWS=512
MAX_BYTES=6_000_000
NAME=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}")
VERSION=re.compile(r"[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}")
RPM_VERSION=re.compile(r"(?:0|[1-9][0-9]{0,9}):[A-Za-z0-9][A-Za-z0-9.+~^_]*-[A-Za-z0-9][A-Za-z0-9.+~^_]*",re.ASCII)
RPM_NAMES=re.compile(r"(?:openssl(?:-libs|-fips-provider)?|compat-openssl[0-9]+(?:-libs)?|gnutls|libgcrypt|libsodium|nettle|nss(?:-softokn(?:-freebl)?|-util)?|liboqs|botan[0-9]*(?:-libs)?|mbedtls|wolfssl|openssh(?:-clients|-server)?|python3-cryptography|krb5-libs)",re.ASCII)
PYTHON_NAMES=frozenset(("cryptography","pyopenssl","pycryptodome","pycryptodomex","pynacl","pyjwt","bcrypt","argon2-cffi","argon2-cffi-bindings","liboqs-python","pqcrypto","m2crypto","paramiko"))
DEBIAN_NAMES=re.compile(r"(?:openssl|libssl[0-9][a-z0-9.+-]*|gnutls-bin|libgnutls[0-9][a-z0-9.+-]*|libcrypto[0-9][a-z0-9.+-]*|libgcrypt[0-9][a-z0-9.+-]*|libsodium[0-9][a-z0-9.+-]*|libnettle[0-9][a-z0-9.+-]*|libhogweed[0-9][a-z0-9.+-]*|libnss3|liboqs[0-9a-z.+-]*|openssh-client|openssh-server|python3-cryptography)")

def normalized_name(s):
    return re.sub(r"[-_.]+","-",s).lower()

def row(source,name,version,architecture):
    if source not in ("python-distribution","debian-dpkg","rpm-query"):raise ValueError("unsupported source")
    for value,pattern in ((name,NAME),(version,RPM_VERSION if source=="rpm-query" else VERSION),(architecture,NAME)):
        if type(value) is not str or len(value)>128 or not pattern.fullmatch(value):raise ValueError("invalid component metadata")
    if source=="python-distribution" and (name not in PYTHON_NAMES or architecture!="unknown"):raise ValueError("unsupported Python distribution")
    if source=="debian-dpkg" and not DEBIAN_NAMES.fullmatch(name):raise ValueError("unsupported Debian package")
    if source=="rpm-query" and not RPM_NAMES.fullmatch(name):raise ValueError("unsupported RPM package")
    return dict(source=source,name=name,version=version,architecture=architecture)

def snapshot(rows):
    found={}
    for r in rows:
        r=row(**r)
        key=(r["source"],r["name"],r["architecture"])
        if key in found and found[key]!=r:raise ValueError("ambiguous installed version")
        found[key]=r
        if len(found)>MAX_ROWS:raise ValueError("component limit")
    return dict(schema=SCHEMA,total=len(found),rows=[found[k] for k in sorted(found)])

def python_inventory(*,authorized=False):
    if authorized is not True:raise PermissionError("explicit consent required")
    rows=[]
    for dist in metadata.distributions():
        name=dist.metadata.get("Name")
        if not isinstance(name,str):continue
        name=normalized_name(name)
        if name in PYTHON_NAMES:rows.append(row("python-distribution",name,dist.version,"unknown"))
    return snapshot(rows)

def debian_inventory(raw,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit consent required")
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_BYTES:raise ValueError("invalid package database size")
    rows=[]
    for para in raw.decode("utf-8").replace("\r\n","\n").split("\n\n"):
        fields={}
        for line in para.splitlines():
            if not line or line.startswith((" ","\t")):continue
            if ":" not in line:raise ValueError("invalid package record")
            key,value=line.split(":",1)
            if key in ("Package","Status","Version","Architecture"):
                if key in fields:raise ValueError("duplicate package field")
                fields[key]=value.strip()
        name=fields.get("Package","")
        if fields.get("Status")!="install ok installed" or not DEBIAN_NAMES.fullmatch(name):continue
        rows.append(row("debian-dpkg",name,fields.get("Version"),fields.get("Architecture")))
    return snapshot(rows)

def rpm_inventory(raw,*,authorized=False):
    """Import explicitly supplied rpm -qa query metadata; never run rpm."""
    if authorized is not True:raise PermissionError("explicit consent required")
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_BYTES:raise ValueError("invalid RPM inventory size")
    # Require complete three-column records, not a truncated final line.
    if not raw.endswith(b"\n"):raise ValueError("unterminated RPM inventory")
    rows=[]
    for line in raw.decode("utf-8").splitlines():
        parts=line.split("\t")
        if len(parts)!=3:raise ValueError("invalid RPM inventory record")
        name,version,arch=parts
        if any(not 1<=len(v)<=128 for v in parts) or not NAME.fullmatch(name) or not RPM_VERSION.fullmatch(version) or not NAME.fullmatch(arch):
            raise ValueError("invalid RPM inventory metadata")
        if RPM_NAMES.fullmatch(name):rows.append(row("rpm-query",name,version,arch))
    # Parallel installed versions are possible in RPM. The v1 schema refuses
    # ambiguous versions rather than choosing a winner or inventing identity.
    return snapshot(rows)

def read_rpm(path,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit consent required")
    return rpm_inventory(read_selected_file(path,limit=MAX_BYTES),authorized=True)

def parse_snapshot(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=1_000_000:raise ValueError("invalid snapshot size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","total","rows"} or d["schema"]!=SCHEMA:raise ValueError("invalid snapshot")
    if type(d["total"]) is not int or not 0<=d["total"]<=MAX_ROWS or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid count")
    if any(type(r) is not dict or set(r)!={"source","name","version","architecture"} for r in d["rows"]):raise ValueError("invalid row")
    result=snapshot(d["rows"])
    if result["total"]!=d["total"]:raise ValueError("duplicate component")
    return dict(result,source_sha256=hashlib.sha256(raw).hexdigest(),coverage="selected-package-metadata-only",evidence_verified=False,usage_verified=False,vulnerability_assessed=False,migration_authorized=False)

def read_dpkg(path,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit consent required")
    # The shared reader caps at 6 MB. A larger database must be exported
    # through an approved package-manager inventory, not silently truncated.
    return debian_inventory(read_selected_file(path,limit=MAX_BYTES),authorized=True)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--python",action="store_true",help="inspect current Python environment distribution metadata")
    g.add_argument("--dpkg-status",type=Path,help="explicitly selected Debian package status file")
    g.add_argument("--rpm-tsv",type=Path,help="explicitly selected rpm query inventory TSV")
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args(argv)
    try:
        if a.output.suffix.lower()!=".json" or a.output.exists():raise ValueError("new JSON output required")
        d=python_inventory(authorized=a.authorized) if a.python else read_rpm(a.rpm_tsv,authorized=a.authorized) if a.rpm_tsv is not None else read_dpkg(a.dpkg_status,authorized=a.authorized)
        raw=(json.dumps(d,sort_keys=True,indent=2)+"\n").encode()
        parse_snapshot(raw)
        publish_report(a.output,raw)
        print("Crypto-related installed components:",d["total"])
        return 0
    except (OSError,ValueError,TypeError,RecursionError):
        print("Collection refused: verify authorization, input format, size and new output path.")
        return 2



def build_component_acquisition(window,on_draft=None,*,collector=None):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    class View:
        def __init__(self):
            self.revoked=False;self.generation=0;self.report=None
            window.title("QryptPath — Bibliothèques cryptographiques")
            window.geometry("1000x620");window.minsize(780,480)
            outer=ttk.Frame(window,padding=14);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Composants cryptographiques installés",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Métadonnées des paquets Python, Debian/Ubuntu ou RPM. Aucun chargement des bibliothèques détectées, aucune conclusion sur leur usage.",wraplength=740).pack(anchor="w",pady=6)
            bar=ttk.Frame(outer);bar.pack(fill="x")
            self.consent=tk.BooleanVar(master=window,value=False)
            ttk.Checkbutton(outer,text="Je suis autorisé à traiter ces métadonnées.",variable=self.consent).pack(anchor="w",pady=5)
            self.local_button=ttk.Button(bar,text="Environnement Python",command=self.local);self.local_button.pack(side="left")
            self.import_button=ttk.Button(bar,text="Importer JSON / dpkg / RPM…",command=self.load);self.import_button.pack(side="left",padx=5)
            self.export_button=ttk.Button(bar,text="Exporter JSON…",command=self.export,state="disabled");self.export_button.pack(side="right")
            self.status=tk.StringVar(master=window,value="Sélectionnez une source autorisée.")
            ttk.Label(outer,textvariable=self.status,wraplength=740).pack(anchor="w",pady=5)
            pane=ttk.Frame(outer);pane.pack(fill="both",expand=True)
            pane.columnconfigure(0,weight=1);pane.rowconfigure(0,weight=1)
            self.tree=ttk.Treeview(pane,columns=("source","name","version","architecture"),show="headings")
            for key,label,width in (("source","Source",180),("name","Composant",220),("version","Version installée",220),("architecture","Architecture",125)):
                self.tree.heading(key,text=label);self.tree.column(key,width=width,minwidth=75)
            self.tree.grid(row=0,column=0,sticky="nsew")
            y=ttk.Scrollbar(pane,orient="vertical",command=self.tree.yview);y.grid(row=0,column=1,sticky="ns")
            self.tree.configure(yscrollcommand=y.set)
            ttk.Label(outer,text="Présence déclarée uniquement. Pas de diagnostic CVE, de preuve d’usage applicatif ou de garantie PQC. L’environnement Python embarqué peut être incomplet.",wraplength=740).pack(anchor="w",pady=6)
            ttk.Button(outer,text="Fermer",command=self.close).pack(anchor="e")
            self.consent.trace_add("write",self.invalidate)
            window.protocol("WM_DELETE_WINDOW",self.close)

        def invalidate(self,*_):
            if self.revoked:return
            self.generation+=1;self.report=None
            self.tree.delete(*self.tree.get_children())
            self.export_button.configure(state="disabled")
        def admit(self,raw):
            self.report=parse_snapshot(raw)
            for r in self.report["rows"]:
                self.tree.insert("","end",values=(r["source"],r["name"],r["version"],r["architecture"]))
            self.export_button.configure(state="normal")
            self.status.set(f"{self.report['total']} composants déclarés installés ; couverture partielle.")
        def local(self):
            if self.revoked or not self.consent.get():return
            self.invalidate()
            try:self.admit(json.dumps(python_inventory(authorized=True)).encode())
            except (OSError,ValueError,TypeError,RecursionError):self.status.set("Collecte refusée.")
        def load(self):
            if self.revoked or not self.consent.get():return
            g=self.generation
            p=filedialog.askopenfilename(parent=window,filetypes=[("JSON","*.json"),("Base dpkg","status"),("Inventaire RPM","*.tsv"),("Tous les fichiers","*")])
            if not p or self.revoked or g!=self.generation:return
            self.invalidate()
            try:
                path=Path(p)
                raw=read_selected_file(path,limit=1_000_000) if path.suffix.lower()==".json" else json.dumps(read_rpm(path,authorized=True) if path.suffix.lower()==".tsv" else read_dpkg(path,authorized=True)).encode()
                self.admit(raw)
            except (OSError,ValueError,TypeError,RecursionError):self.status.set("Import refusé : instantané JSON, base dpkg ou inventaire RPM TSV valide requis.")
        def export(self):
            if self.revoked or self.report is None:return
            g=self.generation
            if not messagebox.askyesno("Export en clair","Confirmez un emplacement privé autorisé.",parent=window):return
            if self.revoked or g!=self.generation:return
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".json",filetypes=[("JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            try:
                if Path(p).suffix.lower()!=".json":raise ValueError("JSON required")
                d={k:self.report[k] for k in ("schema","total","rows")}
                publish_report(Path(p),(json.dumps(d,sort_keys=True,indent=2)+"\n").encode())
            except (OSError,ValueError):self.status.set("Export refusé : nouveau fichier JSON requis.")
            else:self.status.set("Observations enregistrées.")
        def revoke(self):
            self.invalidate();self.revoked=True;self.consent.set(False)
        def close(self):
            self.revoke();window.destroy()
    return View()

if __name__=="__main__":raise SystemExit(main())
