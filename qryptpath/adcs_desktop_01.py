"""Windows offline Tk companion for comparing independently pinned AD CS exports."""
from datetime import datetime, timezone
import json
import time

from .adcs_continuity_02 import SignedADCSArtifact
from .adcs_evidence_01 import MAX_BYTES
from .adcs_signed_import_01 import HEX, MAX_MANIFEST
from .msp_report_publish import publish_report
from .offline_adcs import LIMIT
from .pki_lab_desktop_02 import local_fixed_path
from .ssh_evidence_v1 import timestamp

MAX_AGE = 86_400
EXPORT_LEASE = 300
SLOTS = (("publications", "Publications JSON", "JSON", "*.json", MAX_BYTES),
         ("policies", "Politiques JSON (facultatif)", "JSON", "*.json", LIMIT),
         ("manifest", "Manifeste JSON", "JSON", "*.json", MAX_MANIFEST),
         ("signature", "Signature Ed25519 brute", "Signature brute", "*.sig *.bin", 64))
LABELS = {
    "authority_kind_changed": "Type d’autorité déclaré différent",
    "publications_not_reobserved": "Publications non réobservées",
    "candidate_unresolved_templates": "Modèles non résolus",
    "policy_declarations_changed": "Politiques déclarées différentes",
    "policies_not_comparable": "Politiques non comparables",
}
STATUS = {
    "baseline-replay": "Rejeu de la référence : aucun écart calculé.",
    "same-time-ambiguous": "Deux manifestes à la même date : comparaison ambiguë.",
    "out-of-order": "Candidat antérieur à la référence : aucun écart calculé.",
    "candidate-reported-stale": "Candidat déclaré périmé : aucun écart calculé.",
}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def open_dialog(root, session, tenant, assets, generation, active_generation):
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from .offline_planner import read_selected_file

    window = tk.Toplevel(root)
    window.title("Comparer des exports AD CS signés")
    window.transient(root)
    form = ttk.Frame(window, padding=12)
    form.pack(fill="both", expand=True)
    form.columnconfigure(1, weight=1)
    fields = {}
    status = tk.StringVar(window, "Sélectionnez les deux exports et leurs preuves indépendantes.")
    consent = tk.BooleanVar(window, False)
    latest = None

    def current():
        if not window.winfo_exists() or active_generation() != generation:
            return False
        try:
            return session.tls_lab_scope() == (tenant, assets)
        except ValueError:
            return False

    def choose(key, label, pattern):
        path = filedialog.askopenfilename(parent=window, filetypes=((label, pattern),))
        if path and current():
            fields[key].set(path)

    def path_row(index, key, title, label, pattern, optional=False):
        fields[key] = tk.StringVar(window)
        ttk.Label(form, text=title).grid(row=index, column=0, sticky="w")
        ttk.Entry(form, textvariable=fields[key], width=55, state="readonly",
                  name=key).grid(row=index, column=1, sticky="ew")
        actions = ttk.Frame(form, name=key+"_actions")
        actions.grid(row=index, column=2, sticky="w")
        ttk.Button(actions, text="Choisir…", command=lambda: choose(key, label, pattern),
                   name="choose").pack(side="left")
        if optional:
            ttk.Button(actions, text="Effacer", command=lambda: fields[key].set(""),
                       name="clear").pack(side="left")

    ttk.Label(form, text="Inventaire autorisé : " + tenant).grid(row=0, column=0, columnspan=3, sticky="w")
    ttk.Label(form, text="Exports déjà préparés, sur disque local uniquement. La signature n’atteste pas l’annuaire.",
              wraplength=640).grid(row=1, column=0, columnspan=3, sticky="w")
    row = 2
    for prefix, title in (("baseline", "Référence"), ("candidate", "Candidat")):
        for key, caption, label, pattern, _ in SLOTS:
            path_row(row, prefix+"_"+key, title+" : "+caption, label, pattern, optional=key=="policies")
            row += 1
    path_row(row, "public_key", "Clé publique Ed25519 brute (32 octets)", "Clé publique brute", "*.pub *.bin")
    for index, key, title in ((row+1, "key_pin", "SHA-256 de la clé, obtenu séparément"),
                              (row+2, "baseline_pin", "SHA-256 du manifeste de référence, obtenu séparément")):
        fields[key] = tk.StringVar(window)
        ttk.Label(form, text=title).grid(row=index, column=0, sticky="w")
        ttk.Entry(form, textvariable=fields[key], width=66, name=key).grid(row=index, column=1, sticky="ew")
    ttk.Checkbutton(form, text="J’autorise une seule lecture et comparaison des artefacts indiqués",
                    variable=consent, name="consent").grid(row=row+3, column=0, columnspan=3, sticky="w")
    ttk.Label(form, textvariable=status, wraplength=640, name="status").grid(
        row=row+5, column=0, columnspan=3, sticky="ew")
    review = ttk.Treeview(form, columns=("category", "count", "sample"), show="headings",
                          height=5, name="priorities")
    for column, text, width in (("category", "À revoir", 235), ("count", "Nombre", 58), ("sample", "Exemple", 320)):
        review.heading(column, text=text)
        review.column(column, width=width, stretch=column == "sample")
    review.grid(row=row+6, column=0, columnspan=3, sticky="ew")

    def invalidate(*_):
        nonlocal latest
        latest = None
        consent.set(False)
        export.configure(state="disabled")
        children = review.get_children()
        if children:
            review.delete(*children)
        status.set("Aucun résultat valable pour la sélection actuelle.")

    def read(key, limit):
        return read_selected_file(local_fixed_path(fields[key].get()), limit=limit)

    def artifact(prefix):
        values = {}
        for key, _, _, _, limit in SLOTS:
            path_key = prefix+"_"+key
            values[key] = (None if key == "policies" and not fields[path_key].get()
                           else read(path_key, limit))
        return SignedADCSArtifact(**values)

    def compare_once():
        nonlocal latest
        allowed = consent.get()
        invalidate()
        if not allowed or not current():
            status.set("Consentement explicite et inventaire actif requis.")
            return
        try:
            signer_pin = fields["key_pin"].get()
            baseline_pin = fields["baseline_pin"].get()
            if HEX.fullmatch(signer_pin) is None or HEX.fullmatch(baseline_pin) is None:
                raise ValueError("two SHA-256 pins in lowercase hexadecimal required")
            result = session.compare_signed_adcs(artifact("baseline"), artifact("candidate"),
                                                read("public_key", 32), signer_pin, baseline_pin,
                                                as_of=_now(), max_age_seconds=MAX_AGE, authorized=True)
        except (OSError, ValueError, RuntimeError, RecursionError, TypeError, OverflowError):
            status.set("Comparaison refusée : vérifiez les fichiers locaux, les deux empreintes, les signatures et le périmètre.")
            return
        if not current():
            return
        if result["status"] != "comparable-declarations":
            status.set(STATUS.get(result["status"], "Comparaison non concluante."))
            return
        latest = (result, time.monotonic())
        for item in result["review_priorities"]:
            sample = json.dumps(item["examples"][0], ensure_ascii=True, sort_keys=True)[:140]
            review.insert("", "end", values=(LABELS[item["category"]], item["count"], sample))
        changes = sum(len(entries) for name, entries in result["drift"].items()
                      if name not in ("policies_not_comparable", "candidate_unresolved_templates"))
        status.set(f"Deux signatures vérifiées. {changes} entrées d’écart déclaré "
                   "(possibles recoupements). Couverture inconnue : aucune suppression ni migration confirmée.")
        export.configure(state="normal")

    def is_exportable(snapshot):
        if latest is None or latest is not snapshot or not current():
            return False
        report, completed = snapshot
        age = (timestamp(_now()) - timestamp(report["candidate_observed_at"])).total_seconds()
        return 0 <= age <= MAX_AGE and 0 <= time.monotonic() - completed <= EXPORT_LEASE

    def save():
        snapshot = latest
        if not is_exportable(snapshot):
            invalidate()
            return
        if not messagebox.askyesno("Export AD CS en clair",
                                    "Le rapport JSON contient des identifiants et des écarts déclarés. "
                                    "Confirmer l’export en clair vers un nouveau fichier privé ?", parent=window):
            return
        if not is_exportable(snapshot):
            return
        filename = filedialog.asksaveasfilename(parent=window, defaultextension=".json",
                                                filetypes=(("Rapport AD CS JSON", "*.json"),))
        if not filename or not is_exportable(snapshot):
            return
        try:
            target = local_fixed_path(filename)
            if target.suffix.lower() != ".json":
                raise ValueError("new JSON file required")
            publish_report(target, (json.dumps(snapshot[0], sort_keys=True, indent=2) + "\n").encode("ascii"))
        except (OSError, ValueError):
            status.set("Export refusé : utilisez un nouveau fichier JSON sur un disque local.")
            return
        status.set("Rapport AD CS exporté en clair. Aucune décision de migration.")

    ttk.Button(form, text="Comparer une fois", command=compare_once, name="compare").grid(
        row=row+4, column=0, sticky="w")
    export = ttk.Button(form, text="Exporter le rapport…", command=save, state="disabled", name="export")
    export.grid(row=row+4, column=1, sticky="w")
    for value in fields.values():
        value.trace_add("write", invalidate)
    window.grab_set()
    return window
