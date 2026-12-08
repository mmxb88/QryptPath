"""Dependency-only schedule view, derived from validated assessment reports."""
from .msp_dashboard import dashboard

def timeline(report):
    d=dashboard(report,report["analysis"]["tenant"])
    by={r["id"]:r for r in report["analysis"]["assets"]}
    rows=[]
    for a in d["rows"]:
        r=by[a["id"]]
        start=r["earliest_finish_months"]-r["duration_months"]
        rows.append(dict(id=a["id"],start=start,finish=a["finish"],duration=r["duration_months"],
                         dependencies=list(a["dependencies"]),classification=a["classification"]))
    rows.sort(key=lambda r:(r["start"],r["finish"],r["id"]))
    # Reverse topological traversal computes latest finishes with the same
    # unlimited-resource model. A zero float is not a resource commitment.
    children={k:[] for k in by}
    for k,r in by.items():
        for dep in r["depends_on"]:children[dep].append(k)
    latest={}
    # The engine returns dependency-topological order; reconstruct it rather
    # than relying on user-controlled row order.
    from .core import plan
    doc={"tenant":d["tenant"],"assets":[]}
    for r in by.values():
        m=r["margin_months"]
        c=None if m is None else m[0]+d["horizon"][1]-r["earliest_finish_months"]
        doc["assets"].append(dict(id=r["id"],role=r["role"],algorithm=r["algorithm"],duration_months=r["duration_months"],
                                  confidentiality_months=c,criticality=r["criticality"],depends_on=r["depends_on"],evidence=r["evidence"]))
    order=plan(doc,d["horizon"])["assets"]
    for r in reversed(order):
        k=r["id"]
        latest[k]=min((latest[c]-by[c]["duration_months"] for c in children[k]),default=d["critical_path"])
    for r in rows:
        r["float_months"]=latest[r["id"]]-r["finish"]
        if r["float_months"]<0:raise ValueError("invalid schedule float")
    return dict(tenant=d["tenant"],critical_path=d["critical_path"],rows=rows)

def build_timeline(window, data):
    import tkinter as tk
    from tkinter import ttk
    class Timeline:
        PAGE=60
        def __init__(self):
            self.data=data
            self.revoked=False
            self.page=0
            self.visible=[]
            window.title("QryptPath — Chronologie des migrations")
            window.geometry("1120x710")
            window.minsize(800,510)
            outer=ttk.Frame(window,padding=16);outer.pack(fill="both",expand=True)
            ttk.Label(outer,text="Chronologie des dépendances",font=("TkDefaultFont",18,"bold")).pack(anchor="w")
            self.heading=tk.StringVar(master=window,value=f"{data['tenant']} · Borne de fin : {data['critical_path']} mois")
            ttk.Label(outer,textvariable=self.heading).pack(anchor="w",pady=(4,6))
            ttk.Label(outer,text="Ressources illimitées supposées. Aucun calendrier de déploiement réel. Rouge : marge de planification nulle.",wraplength=760).pack(anchor="w")
            bar=ttk.Frame(outer);bar.pack(fill="x",pady=8)
            self.query=tk.StringVar(master=window)
            ttk.Label(bar,text="Actif ou dépendance").pack(side="left")
            ttk.Entry(bar,textvariable=self.query,width=22).pack(side="left",padx=5)
            self.critical=tk.BooleanVar(master=window)
            ttk.Checkbutton(bar,text="Marge nulle uniquement",variable=self.critical).pack(side="left")
            self.previous=ttk.Button(bar,text="Précédent",command=lambda:self.move(-1));self.previous.pack(side="right")
            self.next=ttk.Button(bar,text="Suivant",command=lambda:self.move(1));self.next.pack(side="right",padx=4)
            self.page_label=tk.StringVar(master=window)
            ttk.Label(bar,textvariable=self.page_label).pack(side="right",padx=8)
            pane=ttk.Frame(outer);pane.pack(fill="both",expand=True)
            pane.columnconfigure(0,weight=1);pane.rowconfigure(0,weight=1)
            self.canvas=tk.Canvas(pane,bg="white",highlightthickness=0)
            self.canvas.grid(row=0,column=0,sticky="nsew")
            y=ttk.Scrollbar(pane,orient="vertical",command=self.canvas.yview);y.grid(row=0,column=1,sticky="ns")
            x=ttk.Scrollbar(pane,orient="horizontal",command=self.canvas.xview);x.grid(row=1,column=0,sticky="ew")
            self.canvas.configure(xscrollcommand=x.set,yscrollcommand=y.set)
            self.canvas.bind("<Configure>",self.draw,add="+")
            self.canvas.bind("<Button-1>",self.click,add="+")
            self.detail=tk.StringVar(master=window,value="Sélectionnez un actif pour afficher ses dépendances.")
            ttk.Label(outer,textvariable=self.detail,wraplength=760).pack(anchor="w",pady=8)
            ttk.Button(outer,text="Fermer",command=self.close).pack(anchor="e")
            self.query.trace_add("write",self.refresh)
            self.critical.trace_add("write",self.refresh)
            window.protocol("WM_DELETE_WINDOW",self.close)
            self.refresh()

        def refresh(self,*_):
            if self.revoked:return
            q=self.query.get().strip().casefold()
            self.visible=[r for r in self.data["rows"] if (not self.critical.get() or r["float_months"]==0) and
                          (not q or any(q in k.casefold() for k in (r["id"],*r["dependencies"])))]
            self.page=0
            self.detail.set("Sélectionnez un actif pour afficher ses dépendances.")
            self.draw()

        def move(self,step):
            if self.revoked:return
            self.page=max(0,min(self.page+step,max(0,(len(self.visible)-1)//self.PAGE)))
            self.detail.set("Sélectionnez un actif pour afficher ses dépendances.")
            self.draw()

        def draw(self,event=None):
            if self.revoked:return
            c=self.canvas;c.delete("all")
            width=max(900,c.winfo_width())
            left=200;right=width-65
            maximum=max(1,self.data["critical_path"])
            def px(month):return left+(right-left)*month/maximum
            rows=self.visible[self.page*self.PAGE:(self.page+1)*self.PAGE]
            self.page_label.set(f"{len(self.visible)} actifs · Page {self.page+1}/{max(1,(len(self.visible)+self.PAGE-1)//self.PAGE)}")
            self.previous.configure(state="normal" if self.page else "disabled")
            self.next.configure(state="normal" if (self.page+1)*self.PAGE<len(self.visible) else "disabled")
            ticks=sorted({self.data["critical_path"]*i//5 for i in range(6)})
            for month in ticks:
                x=px(month)
                c.create_line(x,30,x,42+len(rows)*32,fill="#e2e8f0")
                c.create_text(x,16,text=str(month),fill="#334155")
            for i,r in enumerate(rows):
                y=46+i*32
                tag=f"asset-{i}"
                label=r["id"] if len(r["id"])<=24 else r["id"][:21]+"…"
                c.create_text(8,y,anchor="w",text=label,fill="#172d40",tags=(tag,))
                color="#9b2424" if r["float_months"]==0 else "#257580"
                x1,x2=px(r["start"]),px(r["finish"])
                if r["duration"]==0:
                    c.create_polygon(x1,y-6,x1+6,y,x1,y+6,x1-6,y,fill=color,tags=(tag,))
                else:
                    c.create_rectangle(x1,y-9,x2,y+9,fill=color,outline="",tags=(tag,))
                c.create_text(x2+7,y,text=str(r["finish"]),anchor="w",fill="#172d40",tags=(tag,))
            c.configure(scrollregion=(0,0,width,max(90,65+len(rows)*32)))
            c.yview_moveto(0)

        def click(self,event):
            if self.revoked:return
            current=self.canvas.find_withtag("current")
            if not current:return
            for tag in self.canvas.gettags(current[0]):
                if tag.startswith("asset-") and tag[6:].isdigit():
                    index=self.page*self.PAGE+int(tag[6:])
                    if index<len(self.visible):self.select(self.visible[index])
                    return

        def select(self,row):
            if self.revoked:return
            deps=", ".join(row["dependencies"][:12]) or "aucune"
            if len(row["dependencies"])>12:deps+=f" (+{len(row['dependencies'])-12})"
            self.detail.set(f"{row['id']} · Début {row['start']} · Fin {row['finish']} · Marge {row['float_months']} mois · Dépendances : {deps}")

        def revoke(self):
            self.revoked=True
            self.data=None
            self.visible=[]
            self.query.set("")
            self.detail.set("")
            self.heading.set("")
            self.canvas.delete("all")

        def close(self):
            self.revoke()
            window.destroy()
    return Timeline()
