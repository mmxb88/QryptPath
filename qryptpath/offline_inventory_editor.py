"""In-memory inventory editing, using the same validated planning model.

Nothing is automatically persisted. Saving creates a new plaintext JSON file.
"""
import copy
import csv
import json
from pathlib import Path
from .core import identifier, plan, MAX_ASSETS
from .msp_pilot import read_inventory, MAX_BYTES
from .msp_report_publish import publish_report
from .offline_planner import read_selected_file, csv_separator, input_guidance

ROLES=("key-establishment","signature","symmetric","unknown")
FIELDS=("id","role","algorithm","duration_months","confidentiality_months","criticality","depends_on","evidence")

class InventoryEditor:
    def __init__(self,tenant="inventory"):
        identifier(tenant)
        self._doc={"tenant":tenant,"assets":[]}

    def snapshot(self):
        return copy.deepcopy(self._doc)

    def _admit(self,doc):
        plan(doc,[60,180])
        self._doc=copy.deepcopy(doc)

    def load(self,path,tenant=None,*,authorized=False):
        if authorized is not True:
            raise PermissionError("explicit authorization required")
        path=Path(path)
        fmt=path.suffix.lower().lstrip(".")
        raw=read_selected_file(path)
        delimiter=csv_separator(raw) if fmt=="csv" else ","
        self._admit(read_inventory(raw,fmt,tenant,csv_delimiter=delimiter))

    def set_tenant(self,tenant):
        doc=self.snapshot()
        doc["tenant"]=tenant
        self._admit(doc)

    def put(self,row,previous=None):
        doc=self.snapshot()
        rows=doc["assets"]
        if previous is None:
            if len(rows)>=MAX_ASSETS:raise ValueError("invalid inventory size")
            rows.append(copy.deepcopy(row))
        else:
            indices=[i for i,a in enumerate(rows) if a["id"]==previous]
            if len(indices)!=1:raise ValueError("asset not found")
            # Stable identifiers: never silently rewrite another asset's dependencies.
            if row.get("id")!=previous:raise ValueError("asset identifier cannot be renamed")
            rows[indices[0]]=copy.deepcopy(row)
        self._admit(doc)

    def remove(self,key):
        doc=self.snapshot()
        remaining=[a for a in doc["assets"] if a["id"]!=key]
        if len(remaining)==len(doc["assets"]):raise ValueError("asset not found")
        if any(key in a["depends_on"] for a in remaining):
            raise ValueError("asset is referenced")
        doc["assets"]=remaining
        self._admit(doc)

    def save(self,path,*,plaintext_confirmed=False):
        if plaintext_confirmed is not True:raise PermissionError("explicit plaintext export confirmation required")
        path=Path(path)
        if path.suffix.lower()!=".json":raise ValueError("JSON required")
        doc=self.snapshot()
        if not doc["assets"]:raise ValueError("empty inventory refused")
        plan(doc,[60,180])
        raw=(json.dumps(doc,indent=2,ensure_ascii=False,sort_keys=True)+"\n").encode("utf-8")
        if len(raw)>MAX_BYTES:raise ValueError("inventory too large")
        publish_report(path,raw)

def build_editor(window,on_saved=None):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    from .offline_planner import TEMPLATE
    class Editor:
        def __init__(self):
            self.model=InventoryEditor()
            self.revoked=False
            self.acquisition=None
            self.acquisition_window=None
            self.dirty=False
            self.selected=None
            self.saved_path=None
            self.form_baseline=None
            window.title("QryptPath — Éditeur d’inventaire")
            window.geometry("1000x650")
            window.minsize(850,590)
            window.protocol("WM_DELETE_WINDOW",self.close)
            outer=ttk.Frame(window,padding=16)
            outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Inventaire cryptographique",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Travail en mémoire · Enregistrement explicite dans un nouveau fichier JSON en clair.").pack(anchor="w",pady=(2,8))
            top=ttk.Frame(outer);top.pack(fill="x")
            ttk.Button(top,text="Importer…",command=self.load).pack(side="left")
            ttk.Button(top,text="Exemple fictif",command=self.example).pack(side="left",padx=5)
            acquisition=ttk.Frame(outer);acquisition.pack(fill="x",pady=(4,0))
            self.discover_button=ttk.Button(acquisition,text="Découvrir Windows…",command=self.open_acquisition)
            self.discover_button.pack(side="left",padx=5)
            self.tls_button=ttk.Button(acquisition,text="Observer TLS…",command=self.open_tls)
            self.tls_button.pack(side="left",padx=5)
            self.batch_button=ttk.Button(acquisition,text="Liste TLS…",command=self.open_batch)
            self.batch_button.pack(side="left",padx=5)
            self.public_cert_button=ttk.Button(acquisition,text="Certificats / Linux…",command=self.open_public_certificates)
            self.public_cert_button.pack(side="left",padx=5)
            self.components_button=ttk.Button(acquisition,text="Composants…",command=self.open_components)
            self.components_button.pack(side="left",padx=5)
            scope=ttk.Frame(outer);scope.pack(fill="x",pady=(4,0))
            self.mapping_button=ttk.Button(top,text="Cartographie applicative…",command=self.open_mappings)
            self.mapping_button.pack(side="right")
            self.register_button=ttk.Button(top,text="Registre des observations…",command=self.open_register)
            self.register_button.pack(side="right",padx=5)
            self.ssh_button=ttk.Button(top,text="Clés SSH…",command=self.open_ssh)
            self.ssh_button.pack(side="right",padx=5)
            ttk.Label(scope,text="Périmètre").pack(side="left",padx=(0,4))
            self.tenant=tk.StringVar(master=window,value="inventory")
            ttk.Entry(scope,textvariable=self.tenant,width=22).pack(side="left")
            ttk.Button(scope,text="Appliquer",command=self.set_tenant).pack(side="left",padx=4)
            pane=ttk.Frame(outer);pane.pack(fill="both",expand=True,pady=10)
            pane.columnconfigure(0,weight=1);pane.rowconfigure(0,weight=1)
            table=ttk.Frame(pane);table.grid(row=0,column=0,sticky="nsew")
            table.columnconfigure(0,weight=1);table.rowconfigure(0,weight=1)
            self.tree=ttk.Treeview(table,columns=("id","role","algorithm"),show="headings",selectmode="browse")
            for field,label,width in (("id","Actif",125),("role","Rôle",145),("algorithm","Algorithme",105)):
                self.tree.heading(field,text=label);self.tree.column(field,width=width,minwidth=60)
            self.tree.grid(row=0,column=0,sticky="nsew")
            scroll=ttk.Scrollbar(table,orient="vertical",command=self.tree.yview);scroll.grid(row=0,column=1,sticky="ns");self.tree.configure(yscrollcommand=scroll.set)
            self.tree.bind("<<TreeviewSelect>>",self.select)
            form=ttk.LabelFrame(pane,text="Fiche de l’actif",padding=10);form.grid(row=0,column=1,sticky="ns",padx=(12,0))
            self.vars={k:tk.StringVar(master=window) for k in FIELDS}
            labels=("Identifiant","Rôle","Algorithme déclaré","Migration (mois)","Confidentialité (mois, facultatif)","Criticité (1–5)","Dépendances (séparées par |)","Référence de preuve")
            for i,(key,label) in enumerate(zip(FIELDS,labels)):
                ttk.Label(form,text=label).grid(row=i,column=0,sticky="w",pady=3)
                if key=="role":
                    widget=ttk.Combobox(form,textvariable=self.vars[key],values=ROLES,state="readonly",width=25)
                else:widget=ttk.Entry(form,textvariable=self.vars[key],width=28)
                widget.grid(row=i,column=1,sticky="ew",padx=(6,0))
                if key=="id":self.id_entry=widget
            actions=ttk.Frame(form);actions.grid(row=len(FIELDS),column=0,columnspan=2,sticky="ew",pady=10)
            ttk.Button(actions,text="Nouveau",command=self.new).pack(side="left")
            self.apply_button=ttk.Button(actions,text="Valider l’actif",command=self.apply);self.apply_button.pack(side="left",padx=4)
            self.remove_button=ttk.Button(actions,text="Retirer",command=self.remove);self.remove_button.pack(side="left")
            bottom=ttk.Frame(outer);bottom.pack(fill="x")
            self.save_button=ttk.Button(bottom,text="Enregistrer sous…",command=self.save);self.save_button.pack(side="left")
            ttk.Button(bottom,text="Fermer",command=self.close).pack(side="left",padx=8)
            self.status=tk.StringVar(master=window,value="Créez un actif ou importez un inventaire autorisé.")
            ttk.Label(outer,textvariable=self.status,wraplength=850).pack(anchor="w",pady=(8,0))
            self.new()

        def revoke(self):
            self.revoked=True
            if self.acquisition_window is not None:
                self.acquisition.revoke()
                self.acquisition_window.destroy()
                self.acquisition_window=None
                self.acquisition=None
            self.model=InventoryEditor()
            self.dirty=False
            self.selected=None
            self.saved_path=None
            self.form_baseline=None
            for v in self.vars.values():v.set("")
            self.tenant.set("")

        def open_tls(self,collector=None):
            self.open_acquisition(collector,tls=True)

        def open_batch(self,collector=None):
            self.open_acquisition(collector,batch=True)

        def open_public_certificates(self):
            self.open_acquisition(public_certificates=True)

        def open_components(self):
            self.open_acquisition(components=True)

        def open_mappings(self):
            self.open_acquisition(mappings=True)

        def open_register(self):
            if self.tenant.get()!=self.model.snapshot()["tenant"]:
                self.status.set("Appliquez le périmètre avant d’ouvrir le registre.");return
            self.open_acquisition(register=True)

        def open_ssh(self):
            self.open_acquisition(ssh=True)

        def open_acquisition(self,collector=None,*,tls=False,batch=False,public_certificates=False,components=False,mappings=False,register=False,ssh=False):
            if self.revoked:return
            if self.acquisition_window is not None:
                self.acquisition_window.lift();return
            if not self.discard_form_ok():return
            if ssh:
                from .offline_ssh_keys import build_ssh_view as build_acquisition
            elif register:
                from .offline_observation_register import build_register_view as build_acquisition
            elif mappings:
                from .offline_process_mappings import build_mapping_view as build_acquisition
            elif components:
                from .offline_crypto_components import build_component_acquisition as build_acquisition
            elif public_certificates:
                from .offline_public_certificates import build_public_acquisition as build_acquisition
            elif batch:
                from .offline_tls_batch import build_batch_acquisition as build_acquisition
            elif tls:
                from .offline_tls_acquisition import build_tls_acquisition as build_acquisition
            else:
                from .offline_acquisition import build_acquisition
            w=tk.Toplevel(window)
            self.acquisition_window=w
            w.transient(window)
            def destroyed(event):
                if event.widget is w:
                    self.acquisition_window=None
                    self.acquisition=None
                    if not self.revoked and window.winfo_exists():window.grab_set()
            w.bind("<Destroy>",destroyed,add="+")
            def draft(fields):
                if self.revoked or self.acquisition_window is not w:return False
                if any(a["id"]==fields["id"] for a in self.model.snapshot()["assets"]):
                    self.status.set("Observation déjà référencée sous cet identifiant ; aucune fiche remplacée.")
                    self.acquisition.status.set("Cet identifiant existe déjà dans l’inventaire.")
                    return False
                self.new(force=True)
                for k,v in self.vars.items():v.set(fields[k])
                self.status.set("Observation préremplie : confirmez le rôle, renseignez durée, criticité et dépendances, puis validez l’actif.")
                return True
            def reviewed(fields):
                if self.revoked or self.acquisition_window is not w:return False
                if self.tenant.get()!=self.model.snapshot()["tenant"]:
                    self.acquisition.status.set("Appliquez le périmètre dans l’éditeur avant de valider.");return False
                try:self.model.put(fields)
                except (ValueError,TypeError):
                    self.acquisition.status.set("Actif refusé : identifiant existant ou dépendances invalides.");return False
                self.dirty=True
                self.refresh()
                self.status.set("Actif issu d’une observation TLS validé manuellement. Enregistrement non effectué.")
                return True
            options={} if collector is None else {"collector":collector}
            if batch:options["on_reviewed"]=reviewed
            if register:options["tenant"]=self.model.snapshot()["tenant"]
            try:self.acquisition=build_acquisition(w,draft,**options)
            except Exception:
                w.destroy();self.status.set("Acquisition indisponible.");return
            w.grab_set()

        def status_error(self,exc):
            message={"asset is referenced":"Retrait refusé : cet actif est encore référencé.",
                     "asset identifier cannot be renamed":"Identifiant stable : créez un nouvel actif puis modifiez ses dépendances.",
                     "asset not found":"Sélectionnez un actif existant."}.get(str(exc),input_guidance(exc))
            self.status.set(message)

        def form_changed(self):
            return self.form_baseline is not None and self.form_baseline != {k:v.get() for k,v in self.vars.items()}

        def discard_form_ok(self):
            if self.revoked:return False
            return (not self.form_changed() or messagebox.askyesno("Fiche non validée","Abandonner les modifications non validées de la fiche actuelle ?",parent=window)) and not self.revoked

        def discard_ok(self):
            if self.revoked:return False
            return (not (self.dirty or self.form_changed() or self.tenant.get()!=self.model.snapshot()["tenant"]) or messagebox.askyesno("Modifications non enregistrées","Abandonner les modifications en mémoire et les champs non validés ?",parent=window)) and not self.revoked

        def refresh(self):
            self.tree.delete(*self.tree.get_children())
            for a in self.model.snapshot()["assets"]:
                self.tree.insert("","end",iid=a["id"],values=(a["id"],a["role"],a["algorithm"]))
            self.new(force=True)

        def new(self,force=False):
            if self.revoked:return
            if not force and not self.discard_form_ok():return
            self.selected=None
            self.id_entry.configure(state="normal")
            for k,v in self.vars.items():v.set({"role":"unknown","algorithm":"unknown","duration_months":"0","criticality":"3","evidence":"unverified"}.get(k,""))
            for i in self.tree.selection():self.tree.selection_remove(i)
            self.form_baseline={k:v.get() for k,v in self.vars.items()}

        def select(self,event=None):
            if self.revoked:return
            ids=self.tree.selection()
            if not ids:return
            if ids[0]==self.selected:return
            if not self.discard_form_ok():
                if self.revoked:return
                if self.selected is not None:self.tree.selection_set(self.selected)
                else:self.tree.selection_remove(*ids)
                return
            a=next((a for a in self.model.snapshot()["assets"] if a["id"]==ids[0]),None)
            if a is None:return
            self.selected=a["id"]
            for k,v in self.vars.items():
                value=a[k]
                v.set("|".join(value) if k=="depends_on" else "" if value is None else str(value))
            self.id_entry.configure(state="readonly")
            self.form_baseline={k:v.get() for k,v in self.vars.items()}

        def set_tenant(self):
            if self.revoked:return
            try:self.model.set_tenant(self.tenant.get())
            except (ValueError,TypeError) as exc:self.status_error(exc);return
            self.dirty=True;self.status.set("Périmètre validé. Enregistrement non effectué.")

        def apply(self):
            if self.revoked:return
            values={k:v.get() for k,v in self.vars.items()}
            try:
                for k in ("duration_months","criticality","confidentiality_months"):
                    v=values[k]
                    if k=="confidentiality_months" and not v:values[k]=None
                    elif v.isascii() and v.isdecimal() and len(v)<=4:values[k]=int(v)
                    else:raise ValueError("expected integer in [1, 5]" if k=="criticality" else "expected integer in [0, 1200]")
                values["depends_on"]=values["depends_on"].split("|") if values["depends_on"] else []
                self.model.put(values,self.selected)
            except (ValueError,TypeError) as exc:self.status_error(exc);return
            self.dirty=True;self.refresh();self.status.set("Actif validé. Enregistrement non effectué.")

        def remove(self):
            if self.selected is None:return
            if not self.discard_form_ok():return
            if not messagebox.askyesno("Retirer un actif","Retirer l’actif de cet inventaire en mémoire ?",parent=window) or self.revoked:return
            try:self.model.remove(self.selected)
            except ValueError as exc:self.status_error(exc);return
            self.dirty=True;self.refresh();self.status.set("Actif retiré. Enregistrement non effectué.")

        def example(self):
            if not self.discard_ok():return
            self.model._admit(read_inventory(TEMPLATE.encode(),"csv","demo-only"))
            self.tenant.set("demo-only");self.dirty=True;self.refresh()
            self.status.set("Exemple fictif chargé.")

        def load(self):
            if not self.discard_ok():return
            p=filedialog.askopenfilename(parent=window,filetypes=[("Inventaires","*.csv *.json")])
            if not p or self.revoked:return
            if not messagebox.askyesno("Autorisation","Confirmez-vous le droit de traiter cet inventaire dans cet environnement ?",parent=window) or self.revoked:return
            try:self.model.load(p,self.tenant.get() if Path(p).suffix.lower()==".csv" else None,authorized=True)
            except (OSError,ValueError,TypeError,RecursionError,csv.Error) as exc:self.status_error(exc);return
            self.tenant.set(self.model.snapshot()["tenant"]);self.dirty=False;self.refresh()
            self.status.set("Inventaire importé. Le fichier original n’est jamais modifié.")

        def save(self):
            if self.revoked:return
            if self.form_changed():
                self.status.set("Validez ou abandonnez les modifications de la fiche avant l’enregistrement.");return
            if self.tenant.get()!=self.model.snapshot()["tenant"]:
                self.status.set("Appliquez d’abord le périmètre.");return
            if not messagebox.askyesno("Inventaire en clair","Enregistrer les actifs validés dans un nouveau fichier privé autorisé ? ",parent=window) or self.revoked:return
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".json",filetypes=[("JSON","*.json")])
            if not p or self.revoked:return
            try:self.model.save(p,plaintext_confirmed=True)
            except (OSError,ValueError) as exc:self.status_error(exc);return
            self.saved_path=p;self.dirty=False
            self.status.set("Nouvel inventaire enregistré. Protégez son accès.")
            if on_saved is not None:on_saved(p)

        def close(self):
            if self.acquisition_window is not None:
                self.acquisition_window.lift();return
            if self.discard_ok():
                self.revoke()
                window.destroy()
    return Editor()
