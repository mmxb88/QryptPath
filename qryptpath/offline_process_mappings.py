"""Selected same-user Linux process mapping metadata, never process memory.

A mapped shared object is not proof of a cryptographic operation, version,
application-level dependency, vulnerability, or PQC capability.
"""
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from .core import identifier
from .__main__ import unique_pairs
from .msp_report_publish import publish_report

SCHEMA="qryptpath-process-crypto-mappings-1"
LIMIT=2_000_000
MAX_ROWS=256
LIBRARY=re.compile(r"(?:lib(?:ssl|crypto|gnutls|gcrypt|sodium|nettle|hogweed|nss3|oqs|mbedtls|mbedcrypto|mbedx509|wolfssl)\.so(?:\.[0-9A-Za-z_-]+)*|lib(?:ssl|crypto)[0-9]+\.so(?:\.[0-9A-Za-z_-]+)*)",re.ASCII)

def parse_maps(raw):
    if type(raw) is not bytes or not 0<len(raw)<=LIMIT:raise ValueError("invalid mapping size")
    result=set()
    for line in raw.splitlines():
        fields=line.split(None,5)
        if len(fields)<5:raise ValueError("invalid mapping row")
        if len(fields)!=6 or not fields[5].startswith(b"/") or fields[4]==b"0":continue
        path=fields[5]
        deleted=path.endswith(b" (deleted)")
        if deleted:path=path[:-10]
        name=path.rsplit(b"/",1)[-1]
        try:name=name.decode("ascii")
        except UnicodeError:continue
        if len(name)<=128 and LIBRARY.fullmatch(name):
            result.add((name,deleted))
            if len(result)>MAX_ROWS:raise ValueError("mapping limit")
    return [dict(library=name,deleted=deleted) for name,deleted in sorted(result)]

def collect(pid,alias,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit process authorization required")
    identifier(alias)
    if sys.platform!="linux" or type(pid) is not int or not 1<=pid<=2147483647:raise ValueError("Linux PID required")
    # Pin proc directory; read only status, stat and maps. No ptrace, mem,
    # environ, cmdline, executable inspection, or elevated privileges.
    fd=os.open("/proc/"+str(pid),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        def read(name,limit):
            f=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(f,"rb") as stream:raw=stream.read(limit+1)
            if not raw or len(raw)>limit:raise ValueError("process metadata unavailable or oversized")
            return raw
        def identity():
            status=read("status",65536)
            uid=[line.split()[1:] for line in status.splitlines() if line.startswith(b"Uid:")]
            if len(uid)!=1 or len(uid[0])!=4 or any(int(x)!=os.geteuid() for x in uid[0]):
                raise PermissionError("same-user process required")
            raw=read("stat",8192)
            tail=raw[raw.rfind(b")")+2:].split()
            if len(tail)<20:raise ValueError("invalid process stat")
            return tail[19]
        before=identity()
        first=read("maps",LIMIT)
        second=read("maps",LIMIT)
        if identity()!=before or first!=second:raise ValueError("process mappings changed; retry manually")
        rows=parse_maps(first)
    finally:os.close(fd)
    return dict(schema=SCHEMA,application=alias,total=len(rows),rows=rows)

def parse_snapshot(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=LIMIT:raise ValueError("invalid snapshot size")
    d=json.loads(raw.decode("utf-8-sig"),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!={"schema","application","total","rows"} or d["schema"]!=SCHEMA:raise ValueError("invalid mapping snapshot")
    identifier(d["application"])
    if type(d["total"]) is not int or not 0<=d["total"]<=MAX_ROWS or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid count")
    keys=set()
    for r in d["rows"]:
        if type(r) is not dict or set(r)!={"library","deleted"} or type(r["library"]) is not str or len(r["library"])>128 or not LIBRARY.fullmatch(r["library"]) or type(r["deleted"]) is not bool:raise ValueError("invalid mapping row")
        key=(r["library"],r["deleted"])
        if key in keys:raise ValueError("duplicate mapping row")
        keys.add(key)
    return dict(d,source_sha256=hashlib.sha256(raw).hexdigest(),evidence_verified=False,crypto_operation_verified=False,version_verified=False,migration_authorized=False,coverage="selected-process-mapping-names-only")

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--pid",type=int,required=True)
    p.add_argument("--alias",required=True)
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args(argv)
    try:
        if a.output.suffix.lower()!=".json" or os.path.lexists(a.output):raise ValueError("new JSON output required")
        d=collect(a.pid,a.alias,authorized=a.authorized)
        raw=(json.dumps(d,sort_keys=True,indent=2)+"\n").encode()
        parse_snapshot(raw)
        publish_report(a.output,raw)
        print("Mapped crypto-related library names:",d["total"])
        return 0
    except (OSError,ValueError,TypeError,RecursionError):
        print("Collection refused: verify selected same-user Linux process, consent and stable mappings.")
        return 2



def build_mapping_view(window,on_draft=None,*,collector=None):
    import tkinter as tk
    from tkinter import ttk,filedialog
    from .offline_planner import read_selected_file
    class View:
        def __init__(self):
            self.revoked=False;self.generation=0;self.report=None
            window.title("QryptPath — Cartographie applicative")
            window.geometry("940x600");window.minsize(760,480)
            outer=ttk.Frame(window,padding=14);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Bibliothèques mappées par un processus",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Import d’une observation Linux autorisée. Une bibliothèque mappée n’est pas une preuve d’opération cryptographique, de version ou de conformité.",wraplength=700).pack(anchor="w",pady=6)
            self.consent=tk.BooleanVar(master=window,value=False)
            ttk.Checkbutton(outer,text="Je suis autorisé à traiter cet instantané.",variable=self.consent).pack(anchor="w")
            self.import_button=ttk.Button(outer,text="Importer observation JSON…",command=self.load);self.import_button.pack(anchor="w",pady=6)
            self.status=tk.StringVar(master=window,value="Sélectionnez une observation issue du collecteur Linux.")
            ttk.Label(outer,textvariable=self.status,wraplength=700).pack(anchor="w",pady=4)
            pane=ttk.Frame(outer);pane.pack(fill="both",expand=True)
            pane.columnconfigure(0,weight=1);pane.rowconfigure(0,weight=1)
            self.tree=ttk.Treeview(pane,columns=("app","lib","state"),show="headings")
            for key,label,width in (("app","Alias applicatif",180),("lib","Nom de bibliothèque",300),("state","État du fichier mappé",180)):
                self.tree.heading(key,text=label);self.tree.column(key,width=width,minwidth=75)
            self.tree.grid(row=0,column=0,sticky="nsew")
            y=ttk.Scrollbar(pane,orient="vertical",command=self.tree.yview);y.grid(row=0,column=1,sticky="ns")
            self.tree.configure(yscrollcommand=y.set)
            ttk.Label(outer,text="Les adresses mémoire, PID, chemins complets et secrets ne sont pas exportés. Aucun actif de migration n’est créé automatiquement.",wraplength=700).pack(anchor="w",pady=6)
            ttk.Button(outer,text="Fermer",command=self.close).pack(anchor="e")
            self.consent.trace_add("write",self.invalidate)
            window.protocol("WM_DELETE_WINDOW",self.close)
        def invalidate(self,*_):
            if self.revoked:return
            self.generation+=1;self.report=None
            self.tree.delete(*self.tree.get_children())
            self.status.set("Nouvelle importation requise.")
        def load(self):
            if self.revoked or not self.consent.get():return
            g=self.generation
            p=filedialog.askopenfilename(parent=window,filetypes=[("JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            self.invalidate()
            try:self.report=parse_snapshot(read_selected_file(p,limit=LIMIT))
            except (OSError,ValueError,TypeError,RecursionError):
                self.status.set("Instantané de cartographie refusé.");return
            r=self.report
            for row in r["rows"]:
                self.tree.insert("","end",values=(r["application"],row["library"],"Supprimé" if row["deleted"] else "Mappé"))
            self.status.set(f"{r['total']} noms de bibliothèques observés. Provenance non vérifiée ; couverture partielle.")
        def revoke(self):
            self.invalidate();self.revoked=True;self.consent.set(False)
        def close(self):
            self.revoke();window.destroy()
    return View()

if __name__=="__main__":raise SystemExit(main())
