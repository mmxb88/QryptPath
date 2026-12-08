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
from .offline_windows_mappings import SCHEMA as WINDOWS_SCHEMA, LIBRARY as WINDOWS_LIBRARY, collect_windows

SCHEMA="qryptpath-process-crypto-mappings-1"
LIMIT=2_000_000
MAX_ROWS=256
LIBRARY=re.compile(r"(?:lib(?:ssl|crypto|gnutls|gcrypt|sodium|nettle|hogweed|nss3|oqs|mbedtls|mbedcrypto|mbedx509|wolfssl|softokn3|freebl3|freeblpriv3|smime3|ssl3|sunec|botan(?:-[0-9]+)?)\.so(?:\.[0-9A-Za-z_-]+)*|lib(?:ssl|crypto)[0-9]+\.so(?:\.[0-9A-Za-z_-]+)*)",re.ASCII)

def parse_maps(raw):
    if type(raw) is not bytes or not 0<len(raw)<=LIMIT:raise ValueError("invalid mapping size")
    result=set()
    for line in raw.splitlines():
        fields=line.split(None,5)
        if (len(fields)<5 or not re.fullmatch(rb"[0-9a-f]+-[0-9a-f]+",fields[0])
                or not re.fullmatch(rb"[r-][w-][x-][ps]",fields[1])
                or not re.fullmatch(rb"[0-9a-f]+",fields[2])
                or not re.fullmatch(rb"[0-9a-f]+:[0-9a-f]+",fields[3])
                or not re.fullmatch(rb"[0-9]+",fields[4])):
            raise ValueError("invalid mapping row")
        start,end=(int(x,16) for x in fields[0].split(b"-"))
        if start>=end:raise ValueError("invalid mapping range")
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
    if type(d) is not dict or set(d)!={"schema","application","total","rows"} or d["schema"] not in (SCHEMA,WINDOWS_SCHEMA):raise ValueError("invalid mapping snapshot")
    identifier(d["application"])
    if type(d["total"]) is not int or not 0<=d["total"]<=MAX_ROWS or type(d["rows"]) is not list or len(d["rows"])!=d["total"]:raise ValueError("invalid count")
    keys=set()
    windows=d["schema"]==WINDOWS_SCHEMA
    for r in d["rows"]:
        if type(r) is not dict or set(r)!={"library","deleted"} or type(r["library"]) is not str or len(r["library"])>128:raise ValueError("invalid mapping row")
        if windows:
            if not WINDOWS_LIBRARY.fullmatch(r["library"]) or r["deleted"] is not None:raise ValueError("invalid Windows mapping row")
        elif not LIBRARY.fullmatch(r["library"]) or type(r["deleted"]) is not bool:raise ValueError("invalid Linux mapping row")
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
        d=(collect_windows if sys.platform=="win32" else collect)(a.pid,a.alias,authorized=a.authorized)
        raw=(json.dumps(d,sort_keys=True,indent=2)+"\n").encode()
        parse_snapshot(raw)
        publish_report(a.output,raw)
        print("Mapped crypto-related library names:",d["total"])
        return 0
    except (OSError,ValueError,TypeError,RecursionError):
        print("Collection refused: verify selected same-user Windows/Linux process, consent and stable mappings.")
        return 2



def build_mapping_view(window,on_draft=None,*,collector=None):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    from .offline_planner import read_selected_file
    class View:
        def __init__(self):
            self.revoked=False;self.generation=0;self.report=None
            window.title("QryptPath — Cartographie applicative")
            window.geometry("940x600");window.minsize(760,480)
            outer=ttk.Frame(window,padding=14);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Bibliothèques mappées par un processus",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Observation locale Windows/Linux ou import d’un instantané autorisé. Une bibliothèque mappée n’est pas une preuve d’opération cryptographique, de version ou de conformité.",wraplength=700).pack(anchor="w",pady=6)
            self.consent=tk.BooleanVar(master=window,value=False)
            ttk.Checkbutton(outer,text="Je suis autorisé à traiter cet instantané.",variable=self.consent).pack(anchor="w")
            bar=ttk.Frame(outer);bar.pack(fill="x",pady=6)
            self.import_button=ttk.Button(bar,text="Importer observation JSON…",command=self.load);self.import_button.pack(side="left")
            self.export_button=ttk.Button(bar,text="Exporter JSON…",command=self.export,state="disabled");self.export_button.pack(side="right")
            local=ttk.Frame(outer);local.pack(fill="x",pady=3)
            self.pid=tk.StringVar(master=window)
            self.alias=tk.StringVar(master=window)
            ttk.Label(local,text="PID").pack(side="left")
            ttk.Entry(local,textvariable=self.pid,width=10).pack(side="left",padx=4)
            ttk.Label(local,text="Alias").pack(side="left",padx=4)
            ttk.Entry(local,textvariable=self.alias,width=20).pack(side="left")
            self.collect_button=ttk.Button(local,text="Observer ce processus",command=self.local,state="normal" if sys.platform in ("win32","linux") else "disabled")
            self.collect_button.pack(side="left",padx=5)
            self.status=tk.StringVar(master=window,value="Sélectionnez un processus du même utilisateur ou un instantané.")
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
            for v in (self.pid,self.alias):v.trace_add("write",self.scope_changed)
            window.protocol("WM_DELETE_WINDOW",self.close)
        def invalidate(self,*_):
            if self.revoked:return
            self.generation+=1;self.report=None
            self.tree.delete(*self.tree.get_children())
            self.export_button.configure(state="disabled")
            self.status.set("Nouvelle observation requise.")
        def scope_changed(self,*_):
            if self.revoked:return
            self.consent.set(False)
            self.invalidate()
        def load(self):
            if self.revoked or not self.consent.get():return
            g=self.generation
            p=filedialog.askopenfilename(parent=window,filetypes=[("JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            self.invalidate()
            try:self.report=parse_snapshot(read_selected_file(p,limit=LIMIT))
            except (OSError,ValueError,TypeError,RecursionError):
                self.status.set("Instantané de cartographie refusé.");return
            self.show()
        def show(self):
            r=self.report
            for row in r["rows"]:
                state="Suppression non observée" if row["deleted"] is None else "Supprimé" if row["deleted"] else "Mappé"
                self.tree.insert("","end",values=(r["application"],row["library"],state))
            self.export_button.configure(state="normal")
            self.status.set(f"{r['total']} noms de bibliothèques observés. Provenance non vérifiée ; couverture partielle.")
        def local(self):
            if self.revoked or not self.consent.get():return
            self.invalidate()
            try:
                p=self.pid.get()
                if not re.fullmatch("[0-9]{1,10}",p):raise ValueError("invalid PID")
                fn=collector if collector is not None else (collect_windows if sys.platform=="win32" else collect)
                d=fn(int(p),self.alias.get(),authorized=True)
                self.report=parse_snapshot(json.dumps(d,sort_keys=True).encode())
            except (OSError,ValueError,TypeError,RecursionError):
                self.status.set("Observation refusée : PID, droits ou stabilité du processus.");return
            self.show()
        def export(self):
            if self.revoked or self.report is None:return
            g=self.generation
            if not messagebox.askyesno("Export en clair","Confirmez un emplacement privé autorisé.",parent=window):return
            if self.revoked or g!=self.generation:return
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".json",filetypes=[("JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            try:
                if Path(p).suffix.lower()!=".json":raise ValueError("JSON required")
                d={k:self.report[k] for k in ("schema","application","total","rows")}
                publish_report(Path(p),(json.dumps(d,sort_keys=True,indent=2)+"\n").encode())
            except (OSError,ValueError):self.status.set("Export refusé : nouveau fichier JSON requis.")
            else:self.status.set("Observation enregistrée.")
        def revoke(self):
            self.invalidate();self.revoked=True;self.consent.set(False);self.pid.set("");self.alias.set("")
        def close(self):
            self.revoke();window.destroy()
    return View()

if __name__=="__main__":raise SystemExit(main())
