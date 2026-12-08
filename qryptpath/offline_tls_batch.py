"""Explicit TLS endpoint list acquisition. No range expansion, probing or retries."""
import csv
import copy
import io
import json
import queue
import threading
from pathlib import Path
from .msp_tls_discovery import observe,validate_endpoint
from .offline_tls_acquisition import TLSAcquisition
from .offline_planner import read_selected_file
from .msp_report_publish import publish_report

MAX_ENDPOINTS=32
MAX_LIST_BYTES=65536

def parse_endpoints(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_LIST_BYTES:raise ValueError("invalid list size")
    text=raw.decode("utf-8-sig")
    matches=[]
    for sep in (",",";"):
        try:
            rows=list(csv.reader(io.StringIO(text,newline=""),delimiter=sep,strict=True))
        except csv.Error:continue
        if rows and rows[0]==["host","port"]:matches.append(rows[1:])
    if len(matches)!=1 or not 1<=len(matches[0])<=MAX_ENDPOINTS:raise ValueError("host,port header and 1–32 endpoints required")
    endpoints=[]
    for row in matches[0]:
        if len(row)!=2 or not row[1].isascii() or not row[1].isdigit() or len(row[1])>5:raise ValueError("invalid endpoint row")
        endpoints.append(validate_endpoint(row[0],int(row[1])))
    if len(set(endpoints))!=len(endpoints):raise ValueError("duplicate endpoint")
    return tuple(endpoints)

def acquire_list(endpoints,*,authorized=False,collector=observe,stop=None,progress=None):
    if authorized is not True:raise PermissionError("explicit list consent required")
    if type(endpoints) is not tuple or not 1<=len(endpoints)<=MAX_ENDPOINTS:raise ValueError("explicit bounded list required")
    if any(type(e) is not tuple or len(e)!=2 or validate_endpoint(*e)!=e for e in endpoints) or len(set(endpoints))!=len(endpoints):raise ValueError("invalid list")
    rows=[]
    attempted=0
    for host,port in endpoints:
        if stop is not None and stop.is_set():break
        attempted+=1
        model=TLSAcquisition(collector)
        try:
            observation=model.collect(host,port,authorized=True)
            item=dict(host=host,port=port,status="observed",observation=observation,draft=model.draft())
        except (OSError,ValueError,TypeError):
            item=dict(host=host,port=port,status="refused",observation=None,draft=None)
        if stop is not None and stop.is_set():break
        rows.append(item)
        if progress is not None:progress(len(rows),len(endpoints))
    return dict(schema="qryptpath-tls-list-observations-1",requested=len(endpoints),attempted=attempted,completed=len(rows),
                complete=len(rows)==len(endpoints),rows=rows,migration_authorized=False,coverage="explicit-list-only")

def build_batch_acquisition(window,on_draft,*,collector=observe,on_reviewed=None):
    import tkinter as tk
    from tkinter import ttk,messagebox,filedialog
    class View:
        def __init__(self):
            self.revoked=False
            self.generation=0
            self.endpoints=()
            self.report=None
            self.pending=None
            self.timer=None
            window.title("QryptPath — Acquisition TLS par liste")
            window.geometry("1020x650")
            window.minsize(780,500)
            outer=ttk.Frame(window,padding=14);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Acquisition TLS par liste autorisée",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="CSV UTF-8 : host,port (virgule ou point-virgule), 1 à 32 serveurs explicitement nommés. Une observation par serveur, sans balayage, sans repli non sécurisé.",wraplength=740).pack(anchor="w",pady=6)
            bar=ttk.Frame(outer);bar.pack(fill="x")
            self.import_button=ttk.Button(bar,text="Importer liste CSV…",command=self.load);self.import_button.pack(side="left")
            self.start_button=ttk.Button(bar,text="Observer la liste",command=self.start,state="disabled",style="Accent.TButton");self.start_button.pack(side="left",padx=5)
            self.stop_button=ttk.Button(bar,text="Arrêter",command=self.cancel,state="disabled");self.stop_button.pack(side="left")
            self.consent=tk.BooleanVar(master=window,value=False)
            ttk.Checkbutton(outer,text="Je suis autorisé à observer chaque adresse et port de cette liste.",variable=self.consent).pack(anchor="w",pady=5)
            self.status=tk.StringVar(master=window,value="Importez et examinez la liste avant d’autoriser la collecte.")
            ttk.Label(outer,textvariable=self.status,wraplength=740).pack(anchor="w",pady=4)
            pane=ttk.Frame(outer);pane.pack(fill="both",expand=True)
            pane.columnconfigure(0,weight=1);pane.rowconfigure(0,weight=1)
            self.tree=ttk.Treeview(pane,columns=("host","port","status","protocol","group","cipher"),show="headings",selectmode="browse")
            for key,label,width in (("host","Hôte",210),("port","Port",65),("status","État",105),("protocol","Protocole",95),("group","Échange de clés",150),("cipher","Suite TLS",210)):
                self.tree.heading(key,text=label);self.tree.column(key,width=width,minwidth=55)
            self.tree.grid(row=0,column=0,sticky="nsew")
            y=ttk.Scrollbar(pane,orient="vertical",command=self.tree.yview);y.grid(row=0,column=1,sticky="ns")
            x=ttk.Scrollbar(pane,orient="horizontal",command=self.tree.xview);x.grid(row=1,column=0,sticky="ew")
            self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
            self.reviewed=set()
            self.duration=tk.StringVar(master=window)
            self.criticality=tk.StringVar(master=window)
            self.confidentiality=tk.StringVar(master=window)
            self.dependencies=tk.StringVar(master=window)
            review=ttk.LabelFrame(outer,text="Hypothèses de l’actif sélectionné (à confirmer)",padding=5)
            review.pack(fill="x",pady=4)
            for i,(label,var,width) in enumerate((("Durée (mois)",self.duration,6),("Criticité 1–5",self.criticality,5),("Confidentialité (mois)",self.confidentiality,6),("Dépendances (|)",self.dependencies,18))):
                ttk.Label(review,text=label).grid(row=0,column=i,sticky="w",padx=3)
                ttk.Entry(review,textvariable=var,width=width).grid(row=1,column=i,sticky="ew",padx=3)
            self.apply_button=ttk.Button(review,text="Valider dans l’inventaire",command=self.apply_review,state="disabled")
            self.apply_button.grid(row=1,column=4,padx=5)
            self.tree.bind("<<TreeviewSelect>>",self.selection_changed,add="+")
            bottom=ttk.Frame(outer);bottom.pack(fill="x",pady=8)
            self.draft_button=ttk.Button(bottom,text="Préremplir la fiche sélectionnée…",command=self.draft,state="disabled");self.draft_button.pack(side="left")
            self.export_button=ttk.Button(bottom,text="Exporter observations JSON…",command=self.export,state="disabled");self.export_button.pack(side="left",padx=5)
            ttk.Button(bottom,text="Fermer",command=self.close).pack(side="right")
            ttk.Label(outer,text="Résultats distincts des actifs de migration. Aucun usage, durée, criticité ou conformité n’est déduit automatiquement. Les résultats refusés restent visibles.",wraplength=740).pack(anchor="w")
            self.consent.trace_add("write",self.consent_changed)
            window.protocol("WM_DELETE_WINDOW",self.close)

        def clear_results(self):
            self.generation+=1
            self.report=None
            self.reviewed.clear()
            self.clear_form()
            self.tree.delete(*self.tree.get_children())
            for i,(host,port) in enumerate(self.endpoints):
                self.tree.insert("","end",iid=str(i),values=(host,port,"À observer","—","—","—"))
            self.draft_button.configure(state="disabled")
            self.export_button.configure(state="disabled")

        def clear_form(self):
            for v in (self.duration,self.criticality,self.confidentiality,self.dependencies):v.set("")
            self.apply_button.configure(state="disabled")

        def selection_changed(self,event=None):
            self.clear_form()
            if self.revoked or self.report is None or not self.tree.selection():return
            i=int(self.tree.selection()[0])
            if on_reviewed is not None and i not in self.reviewed and self.report["rows"][i]["draft"] is not None:
                self.apply_button.configure(state="normal")

        def apply_review(self):
            if self.revoked or self.report is None or on_reviewed is None or not self.tree.selection():return
            i=int(self.tree.selection()[0])
            row=self.report["rows"][i]
            if i in self.reviewed or row["draft"] is None:return
            try:
                def number(v,lo,hi,optional=False):
                    s=v.get()
                    if optional and s=="":return None
                    if not s.isascii() or not s.isdigit() or len(s)>4 or not lo<=int(s)<=hi:raise ValueError("invalid review field")
                    return int(s)
                fields=copy.deepcopy(row["draft"])
                fields.update(duration_months=number(self.duration,0,1200),criticality=number(self.criticality,1,5),
                              confidentiality_months=number(self.confidentiality,0,1200,True),
                              depends_on=self.dependencies.get().split("|") if self.dependencies.get() else [])
                if not on_reviewed(fields):return
            except (ValueError,TypeError):
                self.status.set("Revue refusée : vérifiez les hypothèses et dépendances.");return
            self.reviewed.add(i)
            self.tree.set(str(i),"status","Validé")
            self.clear_form()
            self.status.set(f"{len(self.reviewed)} actif(s) validé(s) depuis cette liste ; aucune migration exécutée.")

        def consent_changed(self,*_):
            if self.revoked:return
            if not self.consent.get():
                self.clear_results()
                if self.pending is not None:self.pending[1].set()
            self.start_button.configure(state="normal" if self.endpoints and self.consent.get() and self.pending is None else "disabled")

        def load(self):
            if self.revoked or self.pending is not None:return
            g=self.generation
            p=filedialog.askopenfilename(parent=window,filetypes=[("CSV","*.csv")])
            if not p or self.revoked or g!=self.generation:return
            self.endpoints=()
            self.consent.set(False)
            self.clear_results()
            try:self.endpoints=parse_endpoints(read_selected_file(p,limit=MAX_LIST_BYTES))
            except (OSError,ValueError,TypeError):
                self.status.set("Liste refusée : en-têtes host,port, adresses explicites uniques, 32 lignes au maximum.");return
            self.clear_results()
            self.status.set(f"{len(self.endpoints)} serveurs importés. Vérifiez les adresses avant de confirmer.")

        def start(self):
            if self.revoked or self.pending is not None or not self.consent.get() or not self.endpoints:return
            self.clear_results()
            g=self.generation
            endpoints=self.endpoints
            stop=threading.Event()
            mailbox=queue.Queue(maxsize=MAX_ENDPOINTS+1)
            def work():
                try:
                    r=acquire_list(endpoints,authorized=True,collector=collector,stop=stop,
                                   progress=lambda n,total:mailbox.put(("progress",n,total)))
                    mailbox.put(("done",r))
                except Exception:mailbox.put(("error",))
            self.pending=(g,stop,mailbox)
            self.import_button.configure(state="disabled");self.start_button.configure(state="disabled");self.stop_button.configure(state="normal")
            self.status.set("Observations séquentielles en cours…")
            threading.Thread(target=work,daemon=True).start()
            self.timer=window.after(50,self.poll)

        def cancel(self):
            if self.pending is None:return
            self.pending[1].set()
            self.consent.set(False)
            self.status.set("Arrêt demandé ; résultat en cours écarté.")

        def poll(self):
            self.timer=None
            if self.revoked or self.pending is None:return
            g,stop,mailbox=self.pending
            try:
                while True:
                    item=mailbox.get_nowait()
                    if item[0]=="progress":
                        if g==self.generation:self.status.set(f"Observations terminées : {item[1]} / {item[2]}")
                        continue
                    self.pending=None
                    self.import_button.configure(state="normal");self.stop_button.configure(state="disabled")
                    self.consent_changed()
                    if g!=self.generation or not self.consent.get() or stop.is_set():return
                    if item[0]!="done" or not item[1]["complete"]:
                        self.status.set("Acquisition interrompue ou refusée.");return
                    self.report=item[1]
                    for i,row in enumerate(self.report["rows"]):
                        r=row["observation"] or {}
                        self.tree.item(str(i),values=(row["host"],row["port"],"Observé" if r else "Refusé",r.get("protocol","—"),r.get("negotiated_key_exchange","—"),r.get("cipher_suite","—")))
                    n=sum(r["status"]=="observed" for r in self.report["rows"])
                    self.status.set(f"{n} / {len(self.endpoints)} observations réussies. Les échecs ne prouvent pas une absence de chiffrement.")
                    self.export_button.configure(state="normal")
                    if n:self.draft_button.configure(state="normal")
                    self.selection_changed()
                    return
            except queue.Empty:self.timer=window.after(50,self.poll)

        def draft(self):
            if self.revoked or self.report is None or not self.tree.selection():return
            row=self.report["rows"][int(self.tree.selection()[0])]
            if row["draft"] is None:self.status.set("Aucune observation valide pour cet hôte.");return
            if on_draft(copy.deepcopy(row["draft"])):self.close()

        def export(self):
            if self.revoked or self.report is None:return
            g=self.generation
            if not messagebox.askyesno("Export en clair","Les adresses et métadonnées sont sensibles. Confirmez un dossier privé autorisé.",parent=window):return
            if self.revoked or g!=self.generation:return
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".json",filetypes=[("JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            try:
                if Path(p).suffix.lower()!=".json":raise ValueError("JSON required")
                publish_report(Path(p),(json.dumps(self.report,sort_keys=True,indent=2)+"\n").encode())
            except (ValueError,OSError):self.status.set("Export refusé : nouveau fichier JSON requis.")
            else:self.status.set("Observations enregistrées. Protégez leur accès.")

        def revoke(self):
            self.revoked=True
            if self.pending is not None:self.pending[1].set()
            self.pending=None
            if self.timer is not None:window.after_cancel(self.timer);self.timer=None
            self.endpoints=();self.clear_results();self.consent.set(False)

        def close(self):
            self.revoke();window.destroy()
    return View()
