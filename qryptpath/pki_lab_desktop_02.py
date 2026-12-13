"""Explicit disposable PKI chain verification in the offline Windows Planner."""
import os
from pathlib import Path
import re
import stat
import subprocess


def local_fixed_path(value):
    """Reject mapped drives, device/UNC paths and observed reparse points."""
    import ctypes
    path = Path(value)
    if (os.name != "nt" or not path.is_absolute() or not re.fullmatch(r"[A-Za-z]:", path.drive)
            or any(part.endswith((" ", ".")) or ":" in part for part in path.parts[1:])):
        raise ValueError("absolute local fixed disk required")
    drive_type = ctypes.windll.kernel32.GetDriveTypeW
    drive_type.argtypes = [ctypes.c_wchar_p]
    drive_type.restype = ctypes.c_uint
    if drive_type(path.anchor) != 3:
        raise ValueError("local fixed disk required")
    for part in (*reversed(path.parents), path):
        try:
            metadata = part.lstat()
        except FileNotFoundError:
            if part == path:
                continue
            raise
        if getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("local path must not contain reparse points")
    return path


def open_dialog(root, session, tenant, assets, generation, active_generation):
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from .offline_planner import read_selected_file
    from .pki_native_chain_02 import MAX_CERT
    from .pki_leaf_crl import MAX_CRL

    window = tk.Toplevel(root)
    window.title("Vérification locale de chaîne PKI")
    window.transient(root)
    form = ttk.Frame(window, padding=14)
    form.pack(fill="both", expand=True)
    form.columnconfigure(1, weight=1)
    ttk.Label(form, text="Périmètre : " + tenant).grid(row=0, column=0, columnspan=3, sticky="w")
    ttk.Label(form, text="Certificats publics de laboratoire uniquement. Aucun magasin système ni réseau.",
              wraplength=570).grid(row=1, column=0, columnspan=3, sticky="w")
    roles = ("Serveur", "Intermédiaire", "Racine")
    labels = [tk.StringVar(window) for _ in roles]
    paths = [tk.StringVar(window) for _ in roles]
    hostname, fingerprint, crl_path = (tk.StringVar(window) for _ in range(3))
    status = tk.StringVar(window, "Choisissez trois actifs, trois certificats et l'empreinte de confiance.")
    consent = tk.BooleanVar(window, False)
    last = False

    def still_current():
        if not window.winfo_exists() or active_generation() != generation:
            return False
        try:
            return session.tls_lab_scope() == (tenant, assets)
        except ValueError:
            return False

    def choose(i):
        filename = filedialog.askopenfilename(
            parent=window, filetypes=(("Certificats publics", "*.pem *.crt *.cer *.der"),))
        if filename and still_current():
            paths[i].set(filename)

    for i, role in enumerate(roles):
        n = 2 + i * 2
        ttk.Label(form, text=role + " : actif").grid(row=n, column=0, sticky="w")
        ttk.Combobox(form, textvariable=labels[i], values=assets, state="readonly",
                     name=f"asset{i}").grid(row=n, column=1, sticky="ew")
        ttk.Label(form, text=role + " : certificat").grid(row=n+1, column=0, sticky="w")
        ttk.Entry(form, textvariable=paths[i], state="readonly", width=48,
                  name=f"path{i}").grid(row=n+1, column=1, sticky="ew")
        ttk.Button(form, text="Choisir…", command=lambda i=i: choose(i),
                   name=f"choose{i}").grid(row=n+1, column=2)
    ttk.Label(form, text="Nom réservé .test").grid(row=8, column=0, sticky="w")
    ttk.Entry(form, textvariable=hostname, name="hostname").grid(row=8, column=1, sticky="ew")
    ttk.Label(form, text="Empreinte SHA-256 séparée de la racine (DER)").grid(row=9, column=0, sticky="w")
    ttk.Entry(form, textvariable=fingerprint, name="fingerprint").grid(row=9, column=1, sticky="ew")
    def choose_crl():
        filename = filedialog.askopenfilename(parent=window, filetypes=(("CRL publiques", "*.crl *.pem *.der"),))
        if filename and still_current():
            crl_path.set(filename)

    ttk.Label(form, text="CRL de l'émetteur (facultative)").grid(row=10, column=0, sticky="w")
    ttk.Entry(form, textvariable=crl_path, state="readonly", name="crl_path").grid(row=10, column=1, sticky="ew")
    crl_actions = ttk.Frame(form, name="crl_actions")
    crl_actions.grid(row=10, column=2)
    ttk.Button(crl_actions, text="Choisir…", command=choose_crl, name="choose_crl").pack(side="left")
    ttk.Button(crl_actions, text="Effacer", command=lambda: crl_path.set("")).pack(side="left")
    ttk.Checkbutton(form, text="J'autorise la lecture des fichiers sélectionnés et cette vérification hors ligne",
                    variable=consent, name="consent").grid(row=11, column=0, columnspan=3, sticky="w")
    ttk.Label(form, textvariable=status, wraplength=570, name="status").grid(
        row=13, column=0, columnspan=3, sticky="ew")

    def invalidate(*_):
        nonlocal last
        last = False
        consent.set(False)
        if still_current():
            session.discard_pki_lab()
        export.configure(state="disabled")
        status.set("Aucune vérification PKI valide pour la sélection actuelle.")

    def collect():
        nonlocal last
        allowed = consent.get()
        invalidate()
        try:
            if not allowed or not still_current():
                raise PermissionError("consent and current inventory required")
            selected = [local_fixed_path(v.get()) for v in paths]
            if any(p.suffix.lower() not in (".pem", ".crt", ".cer", ".der") for p in selected):
                raise ValueError("public certificate filename required")
            chain = [read_selected_file(p, limit=MAX_CERT) for p in selected]
            crl = None
            if crl_path.get():
                crl_file = local_fixed_path(crl_path.get())
                if crl_file.suffix.lower() not in (".crl", ".pem", ".der"):
                    raise ValueError("public CRL filename required")
                crl = read_selected_file(crl_file, limit=MAX_CRL)
            result = session.verify_pki_lab([v.get() for v in labels], chain, root_sha256=fingerprint.get(),
                                            hostname=hostname.get(), leaf_crl=crl, authorized=True)
        except (ValueError, OSError, subprocess.SubprocessError):
            status.set("Chaîne refusée. Vérifiez le consentement, le périmètre, les fichiers, le nom et l'empreinte.")
            return
        last = True
        export.configure(state="normal")
        native = result["native_verification"]
        signature = native["chain"][0]["certificate_signature"]
        revocation = {
            "not-listed-in-verified-lab-crl": "Certificat serveur non listé dans la CRL locale vérifiée.",
            "revoked-in-verified-lab-crl": "Certificat serveur révoqué dans la CRL locale vérifiée.",
            "unknown": "Révocation indéterminée : CRL non qualifiée.",
        }.get(native["revocation"], "Révocation non contrôlée.")
        status.set("Chaîne locale vérifiée ({} certificats, {}). Confiance limitée à la racine épinglée. "
                    "Signature du certificat serveur : {}. {} "
                   "Aucune autorisation de migration.".format(len(native["chain"]), native["provider"],
                       (signature.get("algorithm") or signature.get("oid")) if signature else "non observée", revocation))

    def save():
        if not last or not still_current():
            return
        if not messagebox.askyesno("Export PKI", "Exporter cette annexe de laboratoire en clair ?", parent=window):
            return
        if not still_current() or not last:
            return
        filename = filedialog.asksaveasfilename(parent=window, defaultextension=".json",
                                                filetypes=(("CycloneDX JSON", "*.json"),))
        if not filename or not still_current() or not last:
            return
        try:
            session.export_pki_lab(local_fixed_path(filename), plaintext_confirmed=True)
        except (ValueError, OSError):
            status.set("Export refusé. L'annexe doit être courante et viser un nouveau fichier JSON local.")
            return
        status.set("Annexe PKI exportée. Aucune autorisation de migration.")

    ttk.Button(form, text="Vérifier une fois", name="verify", command=collect).grid(row=12, column=0, sticky="w")
    export = ttk.Button(form, text="Exporter l'annexe CBOM", name="export", command=save, state="disabled")
    export.grid(row=12, column=1, sticky="w")
    for value in (*labels, *paths, hostname, fingerprint, crl_path):
        value.trace_add("write", invalidate)

    def discard_on_close(event):
        if event.widget is window and active_generation() == generation:
            session.discard_pki_lab()

    window.bind("<Destroy>", discard_on_close, add="+")
    session.discard_pki_lab()
    window.grab_set()
    return window
