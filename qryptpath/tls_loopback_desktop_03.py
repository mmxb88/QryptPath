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
    import sys
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from .offline_planner import read_selected_file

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
        return active_generation() == generation and session.tls_lab_scope() == (tenant, assets)
    def choose_ca():
        name = filedialog.askopenfilename(parent=window, filetypes=(("CA PEM", "*.pem"),))
        if name:
            values[4].set(name)
    ttk.Button(frame, text="Choisir…", command=choose_ca).grid(row=5, column=2)
    ttk.Checkbutton(frame, text="J’autorise cette connexion exacte au laboratoire local",
                    variable=consent).grid(row=8, column=0, columnspan=3, sticky="w")
    ttk.Label(frame, textvariable=status, wraplength=570).grid(row=10, column=0, columnspan=3, sticky="ew")
    def invalidate(*_):
        nonlocal last
        last = None
        export.configure(state="disabled")
    def collect():
        nonlocal last
        invalidate()
        try:
            if not current() or not consent.get():
                raise ValueError("scope or consent")
            asset, context, host, port, path, fingerprint, provider = [v.get() for v in values]
            pem = read_selected_file(Path(path), limit=16384).decode("ascii")
            result = session.observe_tls_lab(asset, context, host, int(port), pem, fingerprint,
                                             authorized=True, provider=provider)
        except (ValueError, OSError, PermissionError):
            status.set("Observation refusée. Vérifiez le périmètre, le port, la CA, l’empreinte et le certificat.")
            return
        finally:
            consent.set(False)
        last = result
        export.configure(state="normal")
        status.set(render_observation(result))
    def save():
        if last is None or not messagebox.askyesno("Export TLS", "Exporter ce relevé local en clair ?",
                                                   parent=window):
            return
        path = filedialog.asksaveasfilename(parent=window, defaultextension=".json",
                                            filetypes=(("CycloneDX JSON", "*.json"),))
        if not path:
            return
        try:
            if not current() or last is None:
                raise ValueError("stale scope")
            session.export_tls_lab(path, plaintext_confirmed=True)
        except (ValueError, OSError):
            status.set("Export refusé. Le relevé doit encore appartenir à l’inventaire courant.")
            return
        status.set("Annexe TLS exportée. Aucun droit de migration n’est accordé.")
    ttk.Button(frame, text="Observer une fois", command=collect).grid(row=9, column=0, sticky="w", pady=4)
    export = ttk.Button(frame, text="Exporter l’annexe CBOM…", state="disabled", command=save)
    export.grid(row=9, column=1, sticky="w", pady=4)
    for value in values:
        value.trace_add("write", invalidate)
    window.grab_set()
    return window
