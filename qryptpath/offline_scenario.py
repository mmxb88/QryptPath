"""Compare one hypothetical migration duration against the same inventory.

The source inventory is not modified. Neither result verifies evidence,
predicts quantum capability, or authorizes production changes.
"""
import copy
import hashlib
import json
from .core import integer, identifier
from .msp_pilot import assess, read_inventory, MAX_BYTES
from .msp_dashboard import dashboard

def compare_duration(raw, fmt, tenant, horizon, asset_id, duration, *, csv_delimiter=","):
    identifier(asset_id)
    integer(duration,0,1200)
    original=read_inventory(raw,fmt,tenant,csv_delimiter=csv_delimiter)
    before=assess(raw,fmt,horizon,tenant,csv_delimiter=csv_delimiter)
    dashboard(before,before["analysis"]["tenant"])
    changed=copy.deepcopy(original)
    targets=[a for a in changed["assets"] if a["id"]==asset_id]
    if len(targets)!=1:raise ValueError("asset not found")
    old=targets[0]["duration_months"]
    targets[0]["duration_months"]=duration
    alternative=(json.dumps(changed,sort_keys=True,ensure_ascii=False,separators=(",",":"))+"\n").encode("utf-8")
    if len(alternative)>MAX_BYTES:raise ValueError("alternative inventory too large")
    after=assess(alternative,"json",horizon)
    dashboard(after,before["analysis"]["tenant"])
    b={r["id"]:r for r in before["analysis"]["assets"]}
    a={r["id"]:r for r in after["analysis"]["assets"]}
    if set(a)!=set(b) or any(a[k]["classification"]!=b[k]["classification"] for k in b):
        raise ValueError("scenario scope mismatch")
    rows=[]
    for k in before["review_order"]:
        x,y=b[k],a[k]
        rows.append(dict(id=k,classification=x["classification"],before_finish=x["earliest_finish_months"],
                         after_finish=y["earliest_finish_months"],delta_months=y["earliest_finish_months"]-x["earliest_finish_months"],
                         before_margin=x["margin_months"],after_margin=y["margin_months"]))
    return dict(tenant=before["analysis"]["tenant"],horizon_months=list(horizon),
                source_sha256=hashlib.sha256(raw).hexdigest(),alternative_sha256=after["source_sha256"],
                hypothetical_change=dict(asset_id=asset_id,before_duration=old,after_duration=duration),
                before_critical_path=before["critical_path_months"],after_critical_path=after["critical_path_months"],
                rows=rows,evidence_verified=False,migration_authorized=False,
                schedule="dependency-only lower bound; not a deployment plan",
                assurance="hypothetical single-duration change; no security improvement asserted")

def build_comparator(window, session):
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    from pathlib import Path
    from .msp_report_publish import publish_report
    class Comparator:
        def __init__(self):
            self.result=None
            self.revoked=False
            self.generation=0
            self.snapshot=session.comparison_assets()
            window.title("QryptPath — Comparaison de scénarios")
            window.geometry("1040x620")
            window.minsize(800,510)
            outer=ttk.Frame(window,padding=18);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Comparer une hypothèse de migration",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Même inventaire, mêmes horizons, une seule durée modifiée. Aucun changement réel.",wraplength=900).pack(anchor="w",pady=8)
            form=ttk.Frame(outer);form.pack(fill="x")
            ttk.Label(form,text="Actif").pack(side="left")
            self.asset=tk.StringVar(master=window)
            selector=ttk.Combobox(form,textvariable=self.asset,values=tuple(self.snapshot),state="readonly",width=25)
            selector.pack(side="left",padx=6)
            ttk.Label(form,text="Nouvelle durée (mois)").pack(side="left",padx=4)
            self.duration=tk.StringVar(master=window)
            ttk.Entry(form,textvariable=self.duration,width=8).pack(side="left")
            self.run_button=ttk.Button(form,text="Comparer",command=self.calculate);self.run_button.pack(side="left",padx=8)
            self.export_button=ttk.Button(form,text="Exporter JSON…",command=self.export,state="disabled");self.export_button.pack(side="left")
            self.summary=tk.StringVar(master=window,value="Choisissez un actif et une durée hypothétique.")
            ttk.Label(outer,textvariable=self.summary,font=("TkDefaultFont",12,"bold"),wraplength=900).pack(anchor="w",pady=12)
            panel=ttk.Frame(outer);panel.pack(fill="both",expand=True)
            panel.columnconfigure(0,weight=1);panel.rowconfigure(0,weight=1)
            cols=("asset","before","after","delta","margin_before","margin_after")
            self.tree=ttk.Treeview(panel,columns=cols,show="headings")
            for c,label,width in zip(cols,("Actif","Avant (mois)","Après (mois)","Écart (mois)","Marge avant","Marge après"),(180,110,110,110,160,160)):
                self.tree.heading(c,text=label);self.tree.column(c,width=width,minwidth=65)
            y=ttk.Scrollbar(panel,orient="vertical",command=self.tree.yview);x=ttk.Scrollbar(panel,orient="horizontal",command=self.tree.xview)
            self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
            self.tree.grid(row=0,column=0,sticky="nsew");y.grid(row=0,column=1,sticky="ns");x.grid(row=1,column=0,sticky="ew")
            self.status=tk.StringVar(master=window,value="Les marges sont conditionnelles. Aucun résultat ne démontre une réduction réelle du risque.")
            ttk.Label(outer,textvariable=self.status,wraplength=900).pack(anchor="w",pady=8)
            ttk.Button(outer,text="Fermer",command=self.close).pack(anchor="e")
            self.asset.trace_add("write",self.select_asset)
            self.duration.trace_add("write",self.invalidate)
            if self.snapshot:self.asset.set(next(iter(self.snapshot)))
            window.protocol("WM_DELETE_WINDOW",self.close)

        def revoke(self):
            self.revoked=True
            self.generation+=1
            self.result=None
            self.snapshot.clear()
            self.asset.set('')
            self.duration.set('')

        def close(self):
            self.revoke()
            window.destroy()

        def invalidate(self,*_):
            if self.revoked:return
            self.generation+=1
            self.result=None
            self.tree.delete(*self.tree.get_children())
            self.summary.set("Comparaison requise.")
            self.export_button.configure(state="disabled")

        def select_asset(self,*_):
            if self.revoked:return
            self.duration.set(str(self.snapshot.get(self.asset.get(),"")))
            self.invalidate()

        def calculate(self):
            if self.revoked:return
            self.invalidate()
            v=self.duration.get()
            if not v.isascii() or not v.isdecimal() or len(v)>4:
                self.status.set("Durée entière de 0 à 1200 mois requise.");return
            try:r=session.compare(self.asset.get(),int(v))
            except (ValueError,TypeError):
                self.status.set("Comparaison refusée. Vérifiez l’actif, la durée et l’analyse initiale.");return
            def margin(x):return " / ".join(map(str,x)) if x is not None else "—"
            for a in r["rows"]:
                self.tree.insert("","end",values=(a["id"],a["before_finish"],a["after_finish"],a["delta_months"],margin(a["before_margin"]),margin(a["after_margin"])))
            self.result=r
            self.summary.set(f"Chemin de dépendances : {r['before_critical_path']} → {r['after_critical_path']} mois")
            self.export_button.configure(state="normal")
            self.status.set("Comparaison hypothétique uniquement. L’inventaire original reste inchangé.")

        def export(self):
            if self.revoked or self.result is None:return
            g=self.generation
            if not messagebox.askyesno("Export en clair","Confirmez un dossier privé autorisé pour le rapport de comparaison en clair.",parent=window) or self.revoked or g!=self.generation:return
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".json",filetypes=[("JSON","*.json")])
            if self.revoked or not p or g!=self.generation or self.result is None:return
            try:
                if Path(p).suffix.lower()!=".json":raise ValueError("JSON required")
                # Recheck source session and compare results before publishing.
                if session.compare(self.asset.get(),int(self.duration.get()))!=self.result:raise ValueError("stale comparison")
                publish_report(p,(json.dumps(self.result,indent=2,sort_keys=True,ensure_ascii=False)+"\n").encode())
            except (ValueError,OSError):self.status.set("Export refusé : résultat valide et nouveau fichier requis.")
            else:self.status.set("Comparaison enregistrée. Protégez son accès.")
    return Comparator()
