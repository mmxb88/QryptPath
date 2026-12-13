"""Review an existing SSH evidence file on Windows. Never runs an SSH client."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import time

from .msp_report_publish import publish_report
from .pki_lab_desktop_02 import local_fixed_path

MAX_BYTES = 1024 * 1024
MAX_AGE = 86_400
EXPORT_LEASE = 300


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_records(raw):
    def distinct(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON member")
            result[key] = value
        return result

    if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("bounded file required")
    rows = json.loads(raw.decode("utf-8"), object_pairs_hook=distinct)
    if type(rows) is not list or not 1 <= len(rows) <= 256:
        raise ValueError("nonempty bounded SSH evidence batch required")
    return rows


def scoped_review(session, records, asset, *, as_of):
    _, assets = session.tls_lab_scope()
    if asset not in assets or any(type(r) is not dict or r.get("asset") != asset for r in records):
        raise ValueError("selected inventory asset mismatch")
    result = session.review_ssh(records, as_of=as_of, max_age_seconds=MAX_AGE, authorized=True)
    if any(r["freshness"] != "current-by-policy" for r in result["evidence"]):
        raise ValueError("stale SSH evidence")
    return result


def open_dialog(root, session, tenant, assets, generation, active_generation):
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    from .offline_cbom import build_cbom, prop
    from .offline_planner import read_selected_file
    from .offline_observation_register import ObservationRegister

    window = tk.Toplevel(root)
    window.title("Preuves SSH hors ligne")
    window.transient(root)
    form = ttk.Frame(window, padding=12)
    form.pack(fill="both", expand=True)
    form.columnconfigure(1, weight=1)
    path, asset = tk.StringVar(window), tk.StringVar(window)
    consent = tk.BooleanVar(window, False)
    status = tk.StringVar(window)
    latest = None

    def current():
        try:
            return window.winfo_exists() and active_generation() == generation and session.tls_lab_scope() == (tenant, assets)
        except (ValueError, tk.TclError):
            return False

    def clear(*_):
        nonlocal latest
        latest = None
        consent.set(False)
        export.configure(state="disabled")
        tree.delete(*tree.get_children())
        evidence.delete(*evidence.get_children())
        status.set("Choisissez un actif et un JSON SSH v1 local.")

    def choose():
        filename = filedialog.askopenfilename(parent=window, filetypes=(("JSON", "*.json"),))
        if filename and current():
            path.set(filename)

    def inspect():
        nonlocal latest
        allowed = consent.get()
        clear()
        if not allowed or not current():
            status.set("Consentement explicite et inventaire actif requis.")
            return
        try:
            source = local_fixed_path(path.get())
            if source.suffix.lower() != ".json":
                raise ValueError("JSON required")
            raw = read_selected_file(source, limit=MAX_BYTES)
            rows = parse_records(raw)
            report = scoped_review(session, rows, asset.get(), as_of=_now())
        except (OSError, ValueError, PermissionError, RecursionError, OverflowError, RuntimeError):
            status.set("Import refusé : vérifiez le JSON, le périmètre et les horodatages UTC (24 h maximum).")
            return
        if not current():
            return
        latest = (rows, asset.get(), sha256(raw).hexdigest(), report["inventory_sha256"], time.monotonic())
        for c in report["linked_contexts"]:
            flags = ", ".join(c["flags"])
            tree.insert("", "end", values=(c["context"], c["status"], c["negotiated_kex_reported"] or "inconnu", flags))
        for e in report["evidence"]:
            algorithms = ", ".join(a["algorithm"] for a in e["algorithms"])
            evidence.insert("", "end", values=(e["context"], e["source"], e["observed_at"], algorithms))
        status.set(f"{len(report['evidence'])} preuves déclarées. Provenance non vérifiée ; aucune authentification déduite.")
        export.configure(state="normal")

    def pending(saved):
        return saved is not None and latest is saved and current() and 0 <= time.monotonic()-saved[4] <= EXPORT_LEASE

    def save():
        saved = latest
        if not pending(saved):
            clear()
            return
        if not messagebox.askyesno("CBOM SSH en clair",
            "Exporter les métadonnées SSH déclarées vers un nouveau fichier JSON privé en clair ?", parent=window):
            return
        if not pending(saved):
            return
        filename = filedialog.asksaveasfilename(parent=window, defaultextension=".json", filetypes=(("JSON", "*.json"),))
        if not filename or not pending(saved):
            return
        rows, selected, file_sha, inventory_sha, _ = saved
        try:
            target = local_fixed_path(filename)
            if target.suffix.lower() != ".json":
                raise ValueError("JSON required")
            now = _now()
            checked = scoped_review(session, rows, selected, as_of=now)
            if checked["inventory_sha256"] != inventory_sha:
                raise ValueError("inventory changed")
            bom = build_cbom(ObservationRegister(tenant), ssh_records=rows, ssh_as_of=now, ssh_max_age_seconds=MAX_AGE)
            bom["metadata"]["properties"].extend([prop("ssh-input-file-sha256", file_sha),
                                                   prop("ssh-inventory-sha256", inventory_sha)])
            publish_report(target,(json.dumps(bom,ensure_ascii=True,sort_keys=True,indent=2)+"\n").encode("ascii"))
        except (OSError, ValueError, RecursionError, OverflowError, RuntimeError):
            status.set("Export refusé : preuve, périmètre ou destination non valide.")
            return
        status.set("CBOM SSH déclaré exporté. Aucun extrait brut ni affirmation de confiance.")

    ttk.Label(form, text=f"Périmètre : {tenant} • Capacité, configuration et négociation déclarées").grid(row=0, columnspan=3, sticky="w")
    ttk.Label(form, text="Actif").grid(row=1, column=0, sticky="w")
    ttk.Combobox(form, textvariable=asset, values=sorted(assets), state="readonly", name="asset").grid(row=1, column=1, sticky="ew")
    ttk.Label(form, text="JSON SSH v1").grid(row=2, column=0, sticky="w")
    ttk.Entry(form, textvariable=path, state="readonly", name="source").grid(row=2, column=1, sticky="ew")
    ttk.Button(form, text="Choisir…", command=choose, name="choose").grid(row=2, column=2)
    ttk.Checkbutton(form, text="J’autorise une seule lecture de ce fichier", variable=consent, name="consent").grid(row=3, columnspan=3, sticky="w")
    ttk.Button(form, text="Lire et examiner", command=inspect, name="inspect").grid(row=4, column=0, sticky="w")
    export = ttk.Button(form, text="Exporter le CBOM SSH…", command=save, state="disabled", name="export")
    export.grid(row=4, column=1, sticky="w")
    tree = ttk.Treeview(form, columns=("context", "status", "kex", "flags"), show="headings", name="review", height=7)
    for key, caption in (("context", "Contexte"), ("status", "État"), ("kex", "KEX déclaré, non vérifié"), ("flags", "Limites")):
        tree.heading(key, text=caption)
        tree.column(key, width=160)
    scroll = ttk.Scrollbar(form, command=tree.yview)
    scroll.grid(row=5, column=2, sticky="ns")
    tree.configure(yscrollcommand=scroll.set)
    tree.grid(row=5, columnspan=2, sticky="nsew")
    evidence = ttk.Treeview(form, columns=("context","source","time","algorithms"),
                            show="headings", name="evidence", height=5)
    for key, caption in (("context","Contexte"), ("source","Source déclarée"),
                         ("time","Date UTC déclarée"), ("algorithms","Algorithmes déclarés")):
        evidence.heading(key,text=caption)
        evidence.column(key,width=160)
    evidence.grid(row=6, columnspan=2, sticky="nsew")
    detail_scroll = ttk.Scrollbar(form, command=evidence.yview)
    detail_scroll.grid(row=6, column=2, sticky="ns")
    evidence.configure(yscrollcommand=detail_scroll.set)
    form.rowconfigure(5, weight=1)
    form.rowconfigure(6, weight=1)
    ttk.Label(form, textvariable=status, wraplength=650, name="status").grid(row=7, columnspan=3, sticky="w")
    traces = [(var, var.trace_add("write", clear)) for var in (path, asset)]
    def destroy(event):
        nonlocal latest
        if event.widget is window:
            latest = None
            for var, trace in traces:
                var.trace_remove("write", trace)
                var.set("")
    window.bind("<Destroy>", destroy, add="+")
    clear()
    return window
