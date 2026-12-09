"""Local resource scenario editor; no automatic staffing assumptions."""
import json
from pathlib import Path
from .core import identifier,integer
from .offline_resource_plan import MAX_TEAMS,MAX_SLOTS
from .msp_report_publish import publish_report

def build_resource_view(window,session):
    import tkinter as tk
    from tkinter import ttk,filedialog,messagebox
    class View:
        def __init__(self):
            self.revoked=False;self.generation=0;self.result=None
            self.assets=sorted(session.comparison_assets())
            self.capacities={};self.assignments={}
            window.title("QryptPath — Capacité des équipes")
            window.geometry("1050x650");window.minsize(800,500)
            outer=ttk.Frame(window,padding=12);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Planification selon les ressources",font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            ttk.Label(outer,text="Définissez les équipes et affectez chaque actif. Un travail occupe un créneau pendant sa durée. Hypothèses constantes, sans calendrier réel ni garantie d’optimalité.",wraplength=760).pack(anchor="w",pady=5)
            bar=ttk.Frame(outer);bar.pack(fill="x",pady=4)
            self.team=tk.StringVar(master=window);self.capacity=tk.StringVar(master=window)
            ttk.Label(bar,text="Équipe").pack(side="left")
            ttk.Entry(bar,textvariable=self.team,width=18).pack(side="left",padx=4)
            ttk.Label(bar,text="Créneaux simultanés").pack(side="left")
            ttk.Entry(bar,textvariable=self.capacity,width=5).pack(side="left",padx=4)
            ttk.Button(bar,text="Ajouter / modifier",command=self.set_team).pack(side="left")
            self.team_summary=tk.StringVar(master=window,value="Aucune équipe définie.")
            ttk.Label(outer,textvariable=self.team_summary,wraplength=760).pack(anchor="w")
            bar=ttk.Frame(outer);bar.pack(fill="x",pady=4)
            self.target=tk.StringVar(master=window)
            self.selector=ttk.Combobox(bar,textvariable=self.target,state="readonly",width=20)
            self.selector.pack(side="left")
            ttk.Button(bar,text="Affecter la sélection",command=self.assign_selected).pack(side="left",padx=4)
            ttk.Button(bar,text="Affecter tous les actifs",command=self.assign_all).pack(side="left")
            self.run_button=ttk.Button(bar,text="Calculer",command=self.calculate);self.run_button.pack(side="right")
            self.export_button=ttk.Button(bar,text="Exporter JSON…",command=self.export,state="disabled");self.export_button.pack(side="right",padx=5)
            self.summary=tk.StringVar(master=window,value="Affectez tous les actifs avant le calcul.")
            ttk.Label(outer,textvariable=self.summary,wraplength=760).pack(anchor="w",pady=5)
            pane=ttk.Frame(outer);pane.pack(fill="both",expand=True)
            pane.columnconfigure(0,weight=1);pane.rowconfigure(0,weight=1)
            cols=("asset","team","start","finish","delay","margin")
            self.tree=ttk.Treeview(pane,columns=cols,show="headings",selectmode="extended")
            for key,label,width in zip(cols,("Actif","Équipe","Début (mois)","Fin (mois)","Retard (mois)","Exposition"),(185,145,90,90,100,150)):
                self.tree.heading(key,text=label);self.tree.column(key,width=width,minwidth=65)
            self.tree.grid(row=0,column=0,sticky="nsew")
            y=ttk.Scrollbar(pane,orient="vertical",command=self.tree.yview);y.grid(row=0,column=1,sticky="ns")
            self.tree.configure(yscrollcommand=y.set)
            self.status=tk.StringVar(master=window)
            ttk.Label(outer,textvariable=self.status,wraplength=760).pack(anchor="w",pady=4)
            ttk.Button(outer,text="Fermer",command=self.close).pack(anchor="e")
            window.protocol("WM_DELETE_WINDOW",self.close)
            self.refresh()
        def refresh(self):
            if self.revoked:return
            self.tree.delete(*self.tree.get_children())
            results={r["id"]:r for r in self.result["rows"]} if self.result else {}
            for k in self.assets:
                r=results.get(k)
                margin="—" if not r or r["scenario_margin_months"] is None else " / ".join(map(str,r["scenario_margin_months"]))
                self.tree.insert("","end",iid=k,values=(k,self.assignments.get(k,"—"),r["start_month"] if r else "—",r["finish_month"] if r else "—",r["capacity_delay_months"] if r else "—",margin))
        def invalidate(self):
            self.generation+=1;self.result=None
            self.export_button.configure(state="disabled")
            self.summary.set(f"{len(self.assignments)}/{len(self.assets)} actifs affectés. Nouveau calcul requis.")
            self.refresh()
        def set_team(self):
            if self.revoked:return
            try:
                k=identifier(self.team.get());v=self.capacity.get()
                if not v.isascii() or not v.isdecimal() or len(v)>3:raise ValueError()
                n=integer(int(v),1,MAX_SLOTS)
                if k not in self.capacities and len(self.capacities)>=MAX_TEAMS:raise ValueError()
            except ValueError:self.status.set("Équipe ou capacité invalide (1 à 100).");return
            self.capacities[k]=n
            self.selector.configure(values=tuple(sorted(self.capacities)));self.target.set(k)
            self.team_summary.set(f"{len(self.capacities)} équipes définies · "+ " ; ".join(f"{k}: {v}" for k,v in sorted(self.capacities.items())[:8]))
            self.invalidate()
        def assign(self,keys):
            if self.revoked:return
            k=self.target.get()
            if k not in self.capacities or not keys:return
            for a in keys:self.assignments[a]=k
            self.invalidate()
        def assign_selected(self):self.assign(self.tree.selection())
        def assign_all(self):
            if not self.revoked and self.target.get() in self.capacities:
                self.assign(self.assets)
        def calculate(self):
            if self.revoked:return
            self.invalidate()
            try:self.result=session.resources(dict(self.capacities),dict(self.assignments))
            except (ValueError,TypeError,KeyError):self.status.set("Calcul refusé : vérifiez les équipes et toutes les affectations.");return
            r=self.result
            self.summary.set(f"Borne : {r['dependency_only_months']} mois · Plan sous contraintes : {r['scheduled_months']} mois · Écart : +{r['additional_months']} mois")
            self.refresh();self.export_button.configure(state="normal")
            self.status.set("Calendrier hypothétique ; aucune migration autorisée.")
        def export(self):
            if self.revoked or self.result is None:return
            g=self.generation
            if not messagebox.askyesno("Export en clair","Confirmez un dossier privé autorisé.",parent=window):return
            if self.revoked or g!=self.generation:return
            p=filedialog.asksaveasfilename(parent=window,defaultextension=".json",filetypes=[("JSON","*.json")])
            if not p or self.revoked or g!=self.generation:return
            try:
                if Path(p).suffix.lower()!=".json" or session.resources(self.capacities,self.assignments)!=self.result:raise ValueError()
                publish_report(p,(json.dumps(self.result,sort_keys=True,indent=2)+"\n").encode())
            except (ValueError,OSError,TypeError):self.status.set("Export refusé : résultat actuel et nouveau fichier requis.")
            else:self.status.set("Plan enregistré en clair.")
        def revoke(self):
            if self.revoked:return
            self.revoked=True;self.generation+=1;self.result=None
            self.assets.clear();self.assignments.clear();self.capacities.clear()
            self.tree.delete(*self.tree.get_children())
            for var in (self.team,self.capacity,self.target,self.summary,self.team_summary,self.status):var.set("")
            self.selector.configure(values=());self.export_button.configure(state="disabled")
        def close(self):self.revoke();window.destroy()
    return View()
