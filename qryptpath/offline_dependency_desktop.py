"""Read-only one-hop exploration of declared active inventory dependencies."""
from collections import defaultdict


class DependencyIndex:
    def __init__(self, rows):
        self.assets = {row["id"]: row for row in rows}
        self.reverse = defaultdict(list)
        self.upstream = {}
        if len(self.assets) != len(rows):
            raise ValueError("duplicate asset")
        for key, row in self.assets.items():
            self.upstream[key] = tuple(sorted(row["dependencies"]))
            for upstream in self.upstream[key]:
                if upstream not in self.assets:
                    raise ValueError("missing dependency")
                self.reverse[upstream].append(key)
        self.ordered = sorted(self.assets)

    def matching(self, query):
        query = query.strip().casefold()
        return [key for key in self.ordered if query in key.casefold()
                or query in self.assets[key]["algorithm"].casefold()]

    def neighbors(self, key):
        return self.upstream[key], tuple(sorted(self.reverse.get(key, ())))


def build_dependency_view(window, data, selected=None):
    import tkinter as tk
    from tkinter import ttk

    model = DependencyIndex(data["rows"])
    window.title("Graphe des dépendances")
    window.geometry("940x520")
    body = ttk.Frame(window, padding=12)
    body.pack(fill="both", expand=True)
    ttk.Label(body, text=f"Périmètre actif : {data['tenant']}").pack(anchor="w")
    ttk.Label(body, text="Relations déclarées dans l’inventaire, pas des observations réseau ni des preuves de confiance.",
              wraplength=850).pack(anchor="w")
    search = tk.StringVar(master=window)
    ttk.Label(body, text="Rechercher un identifiant ou un algorithme").pack(anchor="w", pady=(10, 0))
    entry = ttk.Entry(body, textvariable=search)
    entry.pack(fill="x")
    lanes = ttk.Frame(body)
    lanes.pack(fill="both", expand=True, pady=8)
    widgets = []
    values = [[], [], []]
    focused = tk.StringVar(master=window)
    ttk.Label(body, textvariable=focused, wraplength=850).pack(anchor="w")
    titles = ("Amont : cet actif en dépend", "Actifs : sélectionner", "Aval : dépend de cet actif")
    headings = []
    current = None

    def render(key):
        nonlocal current
        current = key
        for lane, rows in zip((0, 2), model.neighbors(key)):
            fill(lane, rows)
        row = model.assets[key]
        focused.set(f"{key} | {row['algorithm']} | {row['label']}")

    def fill(lane, rows):
        values[lane] = rows
        lst = widgets[lane]
        lst.delete(0, tk.END)
        for value in rows:
            lst.insert(tk.END, value)
        headings[lane].configure(text=f"{titles[lane]} ({len(rows)})")

    def search_active(*_):
        fill(1, model.matching(search.get()))
        if current in values[1]:
            widgets[1].selection_set(values[1].index(current))
            widgets[1].see(values[1].index(current))

    def navigate(lane):
        selection = widgets[lane].curselection()
        if selection:
            render(values[lane][selection[0]])
            search.set("")

    def select_focus(event):
        selection = event.widget.curselection()
        if selection:
            render(values[1][selection[0]])

    for lane in range(3):
        f = ttk.Frame(lanes)
        lanes.columnconfigure(lane, weight=1, uniform="dependency")
        lanes.rowconfigure(0, weight=1)
        f.grid(row=0, column=lane, sticky="nsew", padx=4)
        heading = ttk.Label(f)
        heading.pack(anchor="w")
        headings.append(heading)
        scroller = ttk.Scrollbar(f)
        scroller.pack(side="right", fill="y")
        lst = tk.Listbox(f, exportselection=False, yscrollcommand=scroller.set, activestyle="underline")
        lst.pack(side="left", fill="both", expand=True)
        scroller.configure(command=lst.yview)
        widgets.append(lst)
        if lane == 1:
            lst.bind("<<ListboxSelect>>", select_focus)
        else:
            lst.bind("<Double-Button-1>", lambda event, n=lane: navigate(n))
            lst.bind("<Return>", lambda event, n=lane: navigate(n))
    ttk.Label(body, text="Double-cliquez ou appuyez sur Entrée pour suivre une relation.").pack(anchor="w")
    search_trace = search.trace_add("write", search_active)

    def discard(event):
        if event.widget is window:
            search.trace_remove("write", search_trace)
            search.set("")
            focused.set("")
            for lane in range(3):
                values[lane] = []
            model.assets.clear()
            model.upstream.clear()
            model.reverse.clear()
            model.ordered.clear()

    window.bind("<Destroy>", discard, add="+")
    if model.ordered:
        render(selected if selected in model.assets else model.ordered[0])
    search_active()
    entry.focus_set()
