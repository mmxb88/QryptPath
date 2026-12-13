"""Opt-in loopback evidence panel for the offline PlanningSession desktop."""
from pathlib import Path


def render_observation(result):
    """Display group, CertificateVerify and certificate signature separately."""
    unknown = "non observé"
    signature = result["handshake_signature"] or unknown
    category = {
        "post-quantum-signature-observed": "signature de négociation post-quantique observée",
        "classical-signature-observed": "signature de négociation classique observée",
        "unknown": "signature de négociation non classée",
    }.get(result.get("handshake_signature_classification"))
    if result["handshake_signature"] and category:
        signature += " (" + category + ")"
    chain = result["verified_chain_sha256"]
    return ("TLS 1.3 validé sur cette connexion. Suite : {}; groupe : {}; "
            "signature TLS : {}; signature certificat (OID) : {}; chaîne : {}.").format(
                result["cipher_suite"], result["group"] or unknown, signature,
                result["leaf_certificate_signature_oid"] or unknown,
                len(chain) if chain else "validée, détails non exposés")




def open_dialog(root, session, tenant, assets, generation, active_generation):
    import os
    import sys
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from .offline_planner import read_selected_file
    from .tls_desktop_comparison_01 import ComparisonSlots, describe
    comparison = ComparisonSlots(tenant, assets, session.tls_lab_inventory_sha256())

    window = tk.Toplevel(root)
    window.title("Observation TLS 1.3 locale")
    window.transient(root)
    frame = ttk.Frame(window, padding=14)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(1, weight=1)
    labels = ("Actif de l’inventaire", "Contexte de laboratoire", "Adresse locale", "Port",
              "CA de laboratoire (PEM)", "Empreinte SHA-256 de la CA (DER)", "Moteur TLS")
    initial = (assets[0], "", "127.0.0.1", "", "", "", "python")
    values = [tk.StringVar(window, val) for val in initial]
    status = tk.StringVar(window, "Aucun octet applicatif envoyé. Une connexion sur boucle locale uniquement.")
    consent = tk.BooleanVar(window, False)
    slot = tk.StringVar(window, "A")
    comparison_text = tk.StringVar(window, "Aucune observation A/B.")
    last = None
    ttk.Label(frame, text="Périmètre : " + tenant).grid(row=0, column=0, columnspan=3, sticky="w")
    for i, label in enumerate(labels, 1):
        ttk.Label(frame, text=label).grid(row=i, column=0, sticky="w", pady=2)
        if i in (1, 3, 7):
            options = {1: assets, 3: ("127.0.0.1", "::1"),
                       7: ("python", "openssl-3.5.6") if sys.platform.startswith("linux") else ("python",)}
            w = ttk.Combobox(frame, textvariable=values[i-1], values=options[i],
                             state="readonly", width=30)
        else:
            w = ttk.Entry(frame, textvariable=values[i-1], width=45)
        w.grid(row=i, column=1, sticky="ew", pady=2)
    def current():
        if not window.winfo_exists() or active_generation() != generation:
            return False
        try:
            return session.tls_lab_scope() == (tenant, assets)
        except ValueError:
            return False
    def choose_ca():
        name = filedialog.askopenfilename(parent=window, filetypes=(("CA PEM", "*.pem"),))
        if name:
            values[4].set(name)
    ttk.Button(frame, text="Choisir…", command=choose_ca).grid(row=5, column=2)
    ttk.Checkbutton(frame, text="J’autorise cette connexion exacte au laboratoire local",
                    variable=consent).grid(row=8, column=0, columnspan=3, sticky="w")
    ttk.Label(frame, textvariable=status, wraplength=570).grid(row=10, column=0, columnspan=3, sticky="ew")
    def path_for_dialog(path):
        if os.name == "nt":
            from .pki_lab_desktop_02 import local_fixed_path
            return local_fixed_path(path)
        return Path(path)

    def invalidate(*_):
        nonlocal last
        last = None
        export.configure(state="disabled")
        consent.set(False)
    def collect():
        nonlocal last
        allowed = consent.get()
        invalidate()
        if allowed and current():
            comparison.clear_slot(slot.get())
            reload_comparison()
        try:
            if not current() or not allowed:
                raise ValueError("scope or consent")
            asset, context, host, port, path, fingerprint, provider = [v.get() for v in values]
            pem = read_selected_file(path_for_dialog(path), limit=16384).decode("ascii")
            result = session.observe_tls_lab(asset, context, host, int(port), pem, fingerprint,
                                             authorized=True, provider=provider)
        except (ValueError, OSError, PermissionError):
            status.set("Observation refusée. Vérifiez le périmètre, le port, la CA, l’empreinte et le certificat.")
            return
        finally:
            consent.set(False)
        last = result
        comparison._record(slot.get(), result)
        reload_comparison()
        export.configure(state="normal")
        status.set(render_observation(result))
    def save():
        if not current() or last is None or not messagebox.askyesno("Export TLS", "Exporter ce relevé local en clair ?",
                                                   parent=window):
            return
        path = filedialog.asksaveasfilename(parent=window, defaultextension=".json",
                                            filetypes=(("CycloneDX JSON", "*.json"),))
        if not path:
            return
        try:
            if not current() or last is None:
                raise ValueError("stale scope")
            session.export_tls_lab(path_for_dialog(path), plaintext_confirmed=True)
        except (ValueError, OSError):
            status.set("Export refusé. Le relevé doit encore appartenir à l’inventaire courant.")
            return
        status.set("Annexe TLS exportée. Aucun droit de migration n’est accordé.")
    def reload_comparison():
        proof = comparison.report()
        comparison_text.set("\n".join(describe(row) for row in proof["rows"])
                            or "Aucune observation A/B.")
        export_pair.configure(state="normal" if proof["ready_for_export"] else "disabled")

    def save_pair():
        if not current() or not comparison.report()["ready_for_export"]:
            return
        if not messagebox.askyesno("Comparaison TLS", "Exporter ces deux observations séparées en clair ?",
                                    parent=window):
            return
        if not current():
            return
        path = filedialog.asksaveasfilename(parent=window, defaultextension=".json",
                                            filetypes=(("CycloneDX JSON", "*.json"),))
        try:
            if path and current():
                comparison.export(path_for_dialog(path), plaintext_confirmed=True)
                status.set("Comparaison TLS exportée, sans assurance commune ni autorisation de migration.")
        except (ValueError, OSError):
            status.set("Export comparatif refusé. Deux observations courantes sont requises.")
        if window.winfo_exists():
            reload_comparison()


    ttk.Button(frame, text="Observer une fois", command=collect).grid(row=9, column=0, sticky="w", pady=4)
    export = ttk.Button(frame, text="Exporter l’annexe CBOM…", state="disabled", command=save)
    export.grid(row=9, column=1, sticky="w", pady=4)
    ttk.Label(frame, text="Observation comparative à remplacer").grid(row=11, column=0, sticky="w")
    ttk.Combobox(frame, textvariable=slot, values=("A", "B"), state="readonly", width=6,
                 name="comparison_slot").grid(row=11, column=1, sticky="w")
    ttk.Label(frame, textvariable=comparison_text, wraplength=650, name="comparison_status").grid(
        row=12, column=0, columnspan=3, sticky="ew")
    export_pair = ttk.Button(frame, text="Exporter la comparaison CBOM", command=save_pair,
                             name="comparison_export", state="disabled")
    export_pair.grid(row=13, column=0, columnspan=2, sticky="w")
    timer = None

    def refresh_expiry():
        nonlocal timer
        if current():
            reload_comparison()
            timer = window.after(1000, refresh_expiry)

    def destroyed(event):
        if event.widget is window and timer is not None:
            window.after_cancel(timer)

    window.bind("<Destroy>", destroyed, add="+")
    timer = window.after(1000, refresh_expiry)
    for value in (*values, slot):
        value.trace_add("write", invalidate)
    window.grab_set()
    return window
