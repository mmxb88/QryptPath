"""Tk route for a scoped, read-only PQC planning scenario comparison."""
from datetime import datetime, timezone
import json
import os
import tempfile
from pathlib import Path


TITLE = "Scenarios de migration PQC"
MAX_ASSUMPTIONS_BYTES = 1_048_576


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate assumption field")
        result[key] = value
    return result


def _read_assumptions(path):
    with Path(path).open("rb") as source:
        raw = source.read(MAX_ASSUMPTIONS_BYTES + 1)
    if len(raw) > MAX_ASSUMPTIONS_BYTES:
        raise ValueError("assumptions file too large")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)


def _publish_snapshot(path, payload):
    """Stage in the target directory and publish once without replacing a destination."""
    target = Path(path)
    with tempfile.TemporaryDirectory(prefix=".qryptpath-export-", dir=target.parent) as folder:
        temporary = Path(folder) / "comparison.json"
        with temporary.open("xb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temporary, target)


def _display(result):
    lines = [
        "Comparaison hors ligne / Offline comparison",
        "Les chiffres sont declares. Aucun changement autorise.",
        "Unknown values are not zero; no deployment, budget or compatibility is verified.",
        f"Périmètre / Scope: {result['evidence']['tenant']}",
        f"Actifs / Assets: {result['assets_reviewed']}; Modifies / Changed: {len(result['changed_assets'])}",
        f"Contexte des preuves / Evidence context: {result['evidence_context_sha256']}",
        "",
    ]
    for row in result["changed_assets"]:
        lines.extend((
            f"{row['asset']} | Vague / Wave {row['review_wave'] + 1}",
            "  Dependances / Dependencies: " + (", ".join(row["depends_on"]) or "-"),
            "  Risques residuels / Residual risks: " + ", ".join(row["residual_risks"]),
        ))
        for field, values in row["changes"].items():
            lines.append(f"  {field}: {json.dumps(values['baseline'], ensure_ascii=True)}"
                         f" -> {json.dumps(values['candidate'], ensure_ascii=True)}")
        lines.append("")
    return "\n".join(lines)


def open_dialog(root, session, tenant, generation, current_generation):
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    window = tk.Toplevel(root)
    window.title(TITLE)
    frame = ttk.Frame(window, padding=12)
    frame.grid(sticky="nsew")
    window.columnconfigure(0, weight=1)
    window.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(4, weight=1)
    ttk.Label(frame, text=f"Organisation / Organization: {tenant}").grid(row=0, column=0, sticky="w")
    ttk.Label(frame, text="Choisir deux hypotheses JSON du meme inventaire / Choose two scenario JSON files."
              ).grid(row=1, column=0, sticky="w")
    ttk.Label(frame, text="Aucune collecte externe; preuves locales deja presentes dans cette session seulement."
              ).grid(row=2, column=0, sticky="w")
    actions = ttk.Frame(frame)
    actions.grid(row=3, column=0, sticky="w", pady=6)
    result = tk.Text(frame, width=90, height=20, wrap="word", state="disabled")
    result.grid(row=4, column=0, sticky="nsew")
    scroll = ttk.Scrollbar(frame, orient="vertical", command=result.yview)
    scroll.grid(row=4, column=1, sticky="ns")
    result.configure(yscrollcommand=scroll.set)
    pending = None

    def valid():
        return current_generation() == generation and window.winfo_exists()

    def show(content):
        result.configure(state="normal")
        result.delete("1.0", "end")
        result.insert("1.0", content)
        result.configure(state="disabled")

    def compare():
        nonlocal pending
        pending = None
        save.configure(state="disabled")
        show("")
        allow = messagebox.askyesno("Analyse hors ligne / Offline review",
            f"Lire deux fichiers JSON locaux pour {tenant} ? Aucun reseau ni changement.",
            parent=window)
        if not allow or not valid():
            return
        options = dict(parent=window, filetypes=[("JSON", "*.json")])
        first = filedialog.askopenfilename(title="Reference / Baseline", **options)
        if not first or not valid():
            return
        second = filedialog.askopenfilename(title="Candidat / Candidate", **options)
        if not second or not valid():
            return
        try:
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            comparison = session.compare_pqc_migration(
                _read_assumptions(first), _read_assumptions(second), as_of=now, authorized=True)
            # Serialize exactly what was displayed, not a second reading of the evidence.
            pending = (json.dumps(comparison, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                                  allow_nan=False) + "\n").encode("ascii")
            show(_display(comparison))
            save.configure(state="normal")
        except (OSError, ValueError, TypeError, RecursionError):
            show("Comparaison refusee. Fichiers invalides, trop volumineux ou hors perimetre. / Review refused.")

    def export():
        if pending is None or not valid():
            return
        snapshot = pending
        allow = messagebox.askyesno("Export local / Plaintext export",
            f"Exporter en clair les actifs et estimations de {tenant} ? / Save this sensitive snapshot?",
            parent=window)
        if not allow or not valid() or pending is not snapshot:
            return
        path = filedialog.asksaveasfilename(parent=window, defaultextension=".json",
                                            filetypes=[("JSON", "*.json")])
        if not path or not valid() or pending is not snapshot:
            return
        try:
            _publish_snapshot(path, snapshot)
        except OSError:
            messagebox.showerror("Export", "Fichier non cree. Aucun fichier existant n'est remplace.", parent=window)
        else:
            messagebox.showinfo("Export", "Instantane local enregistre / Local snapshot saved.", parent=window)

    ttk.Button(actions, text="Comparer / Compare", command=compare).grid(row=0, column=0, padx=(0, 6))
    save = ttk.Button(actions, text="Exporter JSON / Export JSON", command=export, state="disabled")
    save.grid(row=0, column=1)
    return window
