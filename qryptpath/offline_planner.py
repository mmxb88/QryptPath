"""Standalone offline inventory planning; no vault, service or live discovery.

This profile accepts explicitly authorized supplied inventories. It does not
verify evidence, authorize migration, encrypt exports or certify production use.
"""
import copy
import csv
import json
import io
import re
import os
import stat
import time
from pathlib import Path
from .msp_pilot import assess, render_html, LABELS, MAX_BYTES, FIELDS
from .msp_report_publish import publish_report
from .msp_dashboard import dashboard

TEMPLATE = (
    "id,role,algorithm,duration_months,confidentiality_months,criticality,depends_on,evidence\n"
    "ca,signature,RSA,8,,5,,synthetic-ca\n"
    "gateway,key-establishment,ECDH,4,120,5,ca,synthetic-tls\n"
    "legacy-vpn,unknown,unknown,6,,4,gateway,synthetic-unknown\n"
    "storage,symmetric,AES-256,0,120,4,,synthetic-storage\n"
    "lab-kem,key-establishment,ML-KEM-768,0,12,1,,synthetic-kem\n"
)

def read_selected_file(path, *, limit=MAX_BYTES):
    """Bound reads to an ordinary file; reject observed replacements/changes.

    Not a security boundary against hostile same-account writers, parent
    directory substitution, or a remote/mapped filesystem.
    """
    if type(limit) is not int or not 1 <= limit <= 6_000_000:
        raise ValueError('invalid read limit')
    path = Path(path)
    def ordinary(s):
        return stat.S_ISREG(s.st_mode) and not (
            getattr(s, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        )
    def fingerprint(s):
        return (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    first = path.lstat()
    if not ordinary(first) or not 0 < first.st_size <= limit:
        raise ValueError("ordinary nonempty inventory within size limit required")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if not ordinary(before) or before.st_size != first.st_size or not before.st_ino:
            raise ValueError("inventory changed before read")
        if os.name != "nt" and fingerprint(first) != fingerprint(before):
            raise ValueError("inventory changed before read")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        final = path.lstat()
        if not ordinary(final) or final.st_size != after.st_size or fingerprint(before) != fingerprint(after) or len(raw) != before.st_size or len(raw) > limit:
            raise ValueError("inventory changed during read")
        # Windows path metadata and descriptor metadata can differ (including
        # on newly published hardlinks). Compare independently opened handles,
        # not fields from different stat implementations. Keep the original
        # handle open so a deleted/recreated path cannot reuse its identity.
        other = os.open(path, flags)
        try:
            verified = os.fstat(other)
            last = path.lstat()
            if not ordinary(verified) or not ordinary(last) or last.st_size != verified.st_size or fingerprint(after) != fingerprint(verified):
                raise ValueError("inventory path no longer identifies original file")
            if fingerprint(os.fstat(stream.fileno())) != fingerprint(after):
                raise ValueError("inventory changed during verification")
            if os.name != "nt" and fingerprint(last) != fingerprint(verified):
                raise ValueError("inventory path metadata changed")
        finally:
            os.close(other)
    return raw

def csv_separator(raw):
    text = raw.decode("utf-8-sig")
    matches = []
    for delimiter in (",", ";"):
        try:
            header = next(csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True))
        except (StopIteration, csv.Error):
            continue
        if len(header) == len(FIELDS) and set(header) == set(FIELDS):
            matches.append(delimiter)
    if len(matches) != 1:
        raise ValueError("invalid CSV columns")
    return matches[0]


def input_guidance(exc):
    # Do not echo arbitrary inventory values, paths or parser exception text.
    message = str(exc)
    if isinstance(exc, UnicodeError):
        return "Encodage invalide : enregistrez le fichier en UTF-8."
    if isinstance(exc, json.JSONDecodeError):
        return f"JSON invalide : ligne {exc.lineno}, colonne {exc.colno}."
    if isinstance(exc, csv.Error):
        return "CSV mal formé : vérifiez les guillemets et le séparateur."
    match = re.fullmatch(r"invalid CSV integer at line ([0-9]+): (duration_months|confidentiality_months|criticality)", message)
    if match:
        return f"Ligne {match[1]} : {match[2]} doit être un entier valide."
    match = re.fullmatch(r"invalid CSV row at line ([0-9]+)", message)
    if match:
        return f"Ligne {match[1]} : nombre de colonnes incorrect ou limite d’actifs atteinte."
    return {
        "invalid CSV columns": "En-têtes CSV incorrects. Utilisez le modèle fourni (virgule ou point-virgule).",
        "CSV requires explicit tenant": "Saisissez un identifiant de périmètre pour le CSV.",
        "JSON already declares tenant": "Le JSON contient déjà son périmètre ; laissez le champ CSV vide.",
        "duplicate asset": "Deux actifs ont le même identifiant. Chaque identifiant doit être unique.",
        "duplicate dependency": "Une dépendance est répétée dans un actif.",
        "missing dependency": "Une dépendance référence un actif absent de l’inventaire.",
        "cyclic dependency; manual review required": "Les dépendances forment un cycle. Corrigez-les avant l’analyse.",
        "invalid identifier": "Identifiant invalide : 1 à 100 lettres ASCII, chiffres, points, tirets ou underscores.",
        "invalid role": "Rôle invalide : key-establishment, signature, symmetric ou unknown.",
        "invalid asset fields": "Un actif ne possède pas exactement les champs requis.",
        "duplicate JSON key": "Le JSON contient un champ en double.",
        "expected tenant and assets": "Le JSON doit contenir tenant et assets.",
        "empty inventory refused": "Ajoutez au moins un actif.",
        "invalid horizon order": "L’horizon minimum ne peut pas dépasser le maximum.",
        "expected integer in [1, 1200]": "L’horizon doit être compris entre 1 et 1200 mois.",
        "expected integer in [0, 1200]": "La durée ou confidentialité doit être comprise entre 0 et 1200 mois.",
        "expected integer in [1, 5]": "La criticité doit être comprise entre 1 et 5.",
        "ordinary nonempty inventory within size limit required": "Sélectionnez un fichier local ordinaire, non vide, de 4 Mo maximum.",
        "CSV or JSON required": "Sélectionnez un fichier CSV ou JSON."
    }.get(message, "Inventaire ou hypothèses invalides. Vérifiez le modèle et les limites de saisie.")


class PlanningSession:
    def __init__(self):
        self._report = None
        self._source = None
        self._tls_lab = None
        self._pki_lab = None

    def clear(self):
        self._report = None
        self._source = None
        self._tls_lab = None
        self._pki_lab = None

    def analyze(self, path, horizon, tenant=None, *, authorized=False):
        self.clear()
        if authorized is not True:
            raise PermissionError("explicit authorization required")
        path = Path(path)
        fmt = path.suffix.lower().lstrip(".")
        if fmt not in ("csv", "json"):
            raise ValueError("CSV or JSON required")
        raw = read_selected_file(path)
        delimiter = csv_separator(raw) if fmt == "csv" else ","
        report = assess(raw, fmt, horizon, tenant, csv_delimiter=delimiter)
        if not report["inventory_size"]:
            raise ValueError("empty inventory refused")
        self._report = report
        self._source = (raw, fmt, tenant, tuple(horizon), delimiter)
        return copy.deepcopy(report)

    def verify_pki_lab(self, asset_ids, certificates, *, root_sha256, hostname, leaf_crl=None, intermediate_crl=None, authorized=False):
        """Verify one scoped lab path without rewriting inventory dependencies."""
        self._pki_lab = None
        if authorized is not True:
            raise PermissionError("explicit offline verification consent required")
        if self._report is None:
            raise ValueError("fresh analysis required")
        if (type(asset_ids) not in (list, tuple) or len(asset_ids) != 3
                or any(type(asset) is not str for asset in asset_ids) or len(set(asset_ids)) != 3
                or type(certificates) not in (list, tuple) or len(certificates) != 3):
            raise ValueError("three explicit ordered assets and certificates required")
        analysis = self._report["analysis"]
        assets = {row["id"]: row for row in analysis["assets"]}
        if (any(asset not in assets for asset in asset_ids)
                or any(issuer not in assets[subject]["depends_on"]
                       for subject, issuer in zip(asset_ids, asset_ids[1:]))):
            raise ValueError("certificate path outside declared inventory dependencies")
        from .pki_native_chain_02 import verify
        proof = verify(*certificates, root_sha256=root_sha256, hostname=hostname,
                       leaf_crl=leaf_crl, intermediate_crl=intermediate_crl, authorized=True)
        evidence = {
            "tenant": analysis["tenant"], "inventory_sha256": self._report["source_sha256"],
            "declared_asset_bindings": [
                {"asset": asset, "certificate_sha256": cert["sha256"]}
                for asset, cert in zip(asset_ids, proof["chain"])
            ],
            "declared_inventory_edges": [
                {"asset": subject, "depends_on": issuer}
                for subject, issuer in zip(asset_ids, asset_ids[1:])
            ],
            "deployed_binding_verified": False, "native_verification": proof,
        }
        self._pki_lab = (self._report, evidence, time.monotonic() + 300)
        return copy.deepcopy(evidence)

    def discard_pki_lab(self):
        self._pki_lab = None

    def export_pki_lab(self, path, *, plaintext_confirmed=False):
        if plaintext_confirmed is not True:
            raise PermissionError("explicit plaintext export confirmation required")
        if (self._pki_lab is None or self._pki_lab[0] is not self._report
                or time.monotonic() > self._pki_lab[2]):
            raise ValueError("current scoped PKI verification required")
        from .offline_cbom import build_cbom, prop
        from .offline_observation_register import ObservationRegister
        evidence = self._pki_lab[1]
        native = evidence["native_verification"]
        from datetime import datetime, timezone
        now = datetime.now(timezone.utc)
        for revocation in (native["revocation_check"], native["path_revocation"]["intermediate"]):
            if revocation["signature_verified"] and not (
                    datetime.fromisoformat(revocation["checked_at"]) <= now
                    < datetime.fromisoformat(revocation["next_update"])):
                raise ValueError("CRL evidence is no longer current")
        bom = build_cbom(ObservationRegister(evidence["tenant"]))
        bom["metadata"]["properties"].append(prop("pki-lab-verified-path-02", evidence))
        path = Path(path)
        if path.suffix.lower() != ".json":
            raise ValueError("JSON output required")
        publish_report(path, (json.dumps(bom, ensure_ascii=True, sort_keys=True, indent=2)+"\n").encode())


    def review_pki(self, snapshot, mapping, *, as_of, warning_days=30, authorized=False):
        """Review certificate evidence separately from migration decisions."""
        if authorized is not True:
            raise PermissionError("explicit authorization required")
        if self._report is None:
            raise ValueError("fresh analysis required")
        from .pki_evidence_01 import review
        return review(self._report, snapshot, mapping, as_of=as_of, warning_days=warning_days)

    def compare_signed_adcs(self, baseline, candidate, public_key, expected_key_sha256,
                            expected_baseline_sha256, *, as_of, max_age_seconds=86400, authorized=False):
        """Compare declared AD CS evidence against an explicitly pinned baseline."""
        if authorized is not True:
            raise PermissionError("explicit authorization required")
        if self._report is None:
            raise ValueError("fresh analysis required")
        from .adcs_continuity_02 import compare
        return compare(self._report, baseline, candidate, public_key, expected_key_sha256,
                       expected_baseline_sha256, as_of=as_of, max_age_seconds=max_age_seconds)

    def review_signed_adcs(self, publications, policies, manifest, signature, public_key,
                           expected_key_sha256, *, as_of, max_age_seconds=86400, authorized=False):
        """Import authenticated artifact bytes without granting any new authority."""
        if authorized is not True:
            raise PermissionError("explicit authorization required")
        if self._report is None:
            raise ValueError("fresh analysis required")
        from .adcs_signed_import_01 import review_signed
        return review_signed(self._report, publications, policies, manifest, signature, public_key,
                             expected_key_sha256, as_of=as_of, max_age_seconds=max_age_seconds)

    def review_adcs(self, publications, policies, scope, *, as_of, max_age_seconds=86400, authorized=False):
        """Review declared CA/template publications without changing the plan."""
        if authorized is not True:
            raise PermissionError("explicit authorization required")
        if self._report is None:
            raise ValueError("fresh analysis required")
        from .adcs_evidence_01 import review
        return review(self._report, publications, policies, scope, as_of=as_of,
                      max_age_seconds=max_age_seconds)

    def review_ssh(self, records, *, as_of, max_age_seconds, authorized=False):
        """Return a companion review without changing the plan or saved project."""
        if authorized is not True:
            raise PermissionError("explicit authorization required")
        if self._report is None:
            raise ValueError("fresh analysis required")
        from .ssh_evidence_v1 import review
        analysis = self._report["analysis"]
        result = review(analysis["tenant"], records, as_of=as_of, max_age_seconds=max_age_seconds)
        assets = {row["id"] for row in analysis["assets"]}
        contexts = result.pop("contexts")
        return result | {"inventory_sha256": self._report["source_sha256"],
                         "linked_contexts": [c for c in contexts if c["asset"] in assets],
                         "unlinked_contexts": [c for c in contexts if c["asset"] not in assets]}

    def review_tls(self, records, *, as_of, max_age_seconds, authorized=False):
        """Link TLS claims to inventory IDs without changing migration decisions."""
        if authorized is not True:
            raise PermissionError("explicit authorization required")
        if self._report is None:
            raise ValueError("fresh analysis required")
        from .tls_evidence_v2 import review
        analysis = self._report["analysis"]
        result = review(analysis["tenant"], records, as_of=as_of, max_age_seconds=max_age_seconds)
        assets = {row["id"]: row for row in analysis["assets"]}
        contexts = result.pop("contexts")
        linked = [c | {"inventory_dependencies": sorted(assets[c["asset"]]["depends_on"])}
                  for c in contexts if c["asset"] in assets]
        return result | {"inventory_sha256": self._report["source_sha256"],
                         "linked_contexts": linked,
                         "unlinked_contexts": [c for c in contexts if c["asset"] not in assets]}


    def plan_pqc_migration(self, assumptions, **options):
        """Build dependency-first advisory waves without changing plan or inventory."""
        from .pqc_migration_01 import session_review
        return session_review(self, assumptions, **options)


    def compare_pqc_migration(self, baseline, candidate, **options):
        """Compare two scoped assumptions against one offline evidence review."""
        from .pqc_scenario_01 import compare
        return compare(self, baseline, candidate, **options)

    def export_pqc_migration_comparison(self, baseline, candidate, **options):
        """Return a canonical JSON export without writing it to disk."""
        from .pqc_scenario_01 import export_comparison
        return export_comparison(self, baseline, candidate, **options)

    def tls_lab_scope(self):
        if self._report is None:
            raise ValueError("fresh analysis required")
        return (self._report["analysis"]["tenant"],
                tuple(row["id"] for row in self._report["analysis"]["assets"]))

    def tls_lab_inventory_sha256(self):
        if self._report is None:
            raise ValueError("fresh analysis required")
        return self._report["source_sha256"]

    def observe_tls_lab(self, asset, context, host, port, ca_pem, ca_sha256, *, authorized=False, provider="python"):
        self._tls_lab = None
        tenant, assets = self.tls_lab_scope()
        if asset not in assets:
            raise ValueError("asset outside current inventory")
        if provider == "python":
            from .tls_loopback_evidence_03 import observe
        elif provider == "openssl-3.5.6":
            from .tls_openssl_loopback_04 import observe_openssl as observe
        else:
            raise ValueError("unsupported TLS provider")
        result = observe(tenant, asset, context, host, port, ca_pem, ca_sha256, authorized=authorized)
        self._tls_lab = (self._report, result, time.monotonic() + 300)
        return copy.deepcopy(result)

    def export_tls_lab(self, path, *, plaintext_confirmed=False):
        if plaintext_confirmed is not True:
            raise PermissionError("explicit plaintext export confirmation required")
        if (self._tls_lab is None or self._tls_lab[0] is not self._report
                or time.monotonic() > self._tls_lab[2]):
            raise ValueError("current TLS observation required")
        from .offline_cbom import build_cbom, prop
        from .offline_observation_register import ObservationRegister
        from .tls_loopback_evidence_03 import graph_claims
        from datetime import datetime, timezone
        report = self._tls_lab[1]
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        claims = graph_claims(report)
        review = self.review_tls(claims, as_of=now, max_age_seconds=300, authorized=True)
        if not review["linked_contexts"] or any(x["freshness"] != "current-by-policy" for x in review["manifest"]):
            raise ValueError("current linked TLS observation required")
        bom = build_cbom(ObservationRegister(report["tenant"]), tls_records=claims,
                         tls_as_of=now, tls_max_age_seconds=300)
        bom["metadata"]["properties"].extend([
            prop("tls-local-runtime-observation-" + ("04" if report["schema"].endswith("-04") else "03"), report),
            prop("tls-inventory-review-03", review),
        ])
        path = Path(path)
        if path.suffix.lower() != ".json":
            raise ValueError("JSON output required")
        publish_report(path, (json.dumps(bom, ensure_ascii=True, sort_keys=True, indent=2)+"\n").encode())

    def save_project(self, path, password):
        if self._source is None or self._report is None:
            raise ValueError("fresh analysis required")
        from .offline_project import save_project
        save_project(path,self._source,password)

    def open_project(self,path,password,*,authorized=False):
        self.clear()
        if authorized is not True:
            raise PermissionError("explicit authorization required")
        from .offline_project import open_project, MAX_PROJECT_BYTES
        path=Path(path)
        if path.suffix.lower()!=".qpp":raise ValueError("QPP extension required")
        source,report=open_project(read_selected_file(path,limit=MAX_PROJECT_BYTES),password)
        self._source=source
        self._report=report
        return copy.deepcopy(report)

    def timeline(self):
        if self._report is None:raise ValueError('fresh analysis required')
        from .offline_timeline import timeline
        return timeline(self._report)

    def resources(self,capacities,assignments):
        if self._report is None:raise ValueError("fresh analysis required")
        from .offline_resource_plan import resource_plan
        return resource_plan(self._report,capacities,assignments)

    def comparison_assets(self):
        if self._source is None or self._report is None:
            raise ValueError('fresh analysis required')
        return {r['id']:r['duration_months'] for r in self._report['analysis']['assets']}

    def compare(self, asset_id, duration):
        if self._source is None or self._report is None:
            raise ValueError('fresh analysis required')
        from .offline_scenario import compare_duration
        raw, fmt, tenant, horizon, delimiter = self._source
        result = compare_duration(raw, fmt, tenant, horizon, asset_id, duration, csv_delimiter=delimiter)
        if result['source_sha256'] != self._report['source_sha256']:
            raise ValueError('source mismatch')
        return result

    def export(self, path, *, plaintext_confirmed=False, language="fr"):
        if language not in ("fr", "en"):
            raise ValueError("invalid report language")
        if self._report is None:
            raise ValueError("fresh analysis required")
        if plaintext_confirmed is not True:
            raise PermissionError("explicit plaintext export confirmation required")
        path = Path(path)
        if path.suffix.lower() == ".html":
            data = render_html(self._report, language).encode("utf-8")
        elif path.suffix.lower() == ".json":
            data = (json.dumps(self._report, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
        else:
            raise ValueError("HTML or JSON required")
        publish_report(path, data)

def write_template(path):
    path = Path(path)
    if path.suffix.lower() != ".csv":
        raise ValueError("CSV required")
    publish_report(path, TEMPLATE.encode("utf-8"))

def build_desktop(root):
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox, simpledialog

    class Planner:
        def __init__(self, root):
            self.root, self.session = root, PlanningSession()
            root.title("QryptPath — Planification cryptographique hors ligne")
            root.geometry("1160x740")
            root.minsize(900, 680)
            style=ttk.Style(root)
            style.theme_use("clam")
            style.configure(".",font=("Segoe UI" if os.name=="nt" else "TkDefaultFont",10),background="#f1f5f9",foreground="#172d40")
            style.configure("TButton",padding=(7,3),background="#e2e8f0",bordercolor="#cbd5e1")
            style.map("TButton",background=[("active","#d2e4ed"),("disabled","#f1f5f9")])
            style.configure("Accent.TButton",background="#245d70",foreground="white")
            style.map("Accent.TButton",background=[("active","#19495a"),("disabled","#cbd5e1")],foreground=[("disabled","#64748b")])
            style.configure("Treeview",rowheight=25,background="white",fieldbackground="white",bordercolor="#cbd5e1")
            style.configure("Treeview.Heading",font=("Segoe UI" if os.name=="nt" else "TkDefaultFont",10,"bold"),padding=(4,5),background="#e2e8f0")
            style.map("Treeview",background=[("selected","#d7e8ef")],foreground=[("selected","#172d40")])
            style.configure("TLabelframe",bordercolor="#cbd5e1")
            root.configure(bg="#f1f5f9")
            self.file = tk.StringVar()
            self.tenant = tk.StringVar()
            self.low, self.high = tk.StringVar(value="60"), tk.StringVar(value="180")
            self.authorized = tk.BooleanVar(master=root,value=False)
            self.language = tk.StringVar(master=root,value="fr")
            self.generation = 0
            self.restoring = False
            self.editor_window = None
            self.monitor_window = None
            self.monitor_worker = None
            self.comparison_window = None
            self.timeline_window = None
            self.dependency_window = None
            self.timeline_view = None
            self.resource_window = None
            self.resource_view = None
            self.editor = None
            self.comparator = None
            self.idle_seconds = 300
            self.last_activity = time.monotonic()
            self.timer = None
            self.dashboard_data = None
            self.status = tk.StringVar(value="Choisissez un inventaire CSV ou JSON, ou créez le modèle fictif.")
            self.summary = tk.StringVar(value="Aucun inventaire analysé.")
            outer = ttk.Frame(root, padding=12)
            outer.pack(fill="both", expand=True)
            header=tk.Frame(outer,bg="#172d40",padx=14,pady=7)
            header.pack(fill="x",pady=(0,6))
            tk.Label(header,text="QryptPath  /  Migration Intelligence",font=("TkDefaultFont",18,"bold"),bg="#172d40",fg="#ffffff").pack(anchor="w")
            tk.Label(header,text="Analyse locale · Inventaire fourni · Aucune action sur les systèmes",bg="#172d40",fg="#d7e4ec").pack(anchor="w")
            self.scope=tk.StringVar(master=root,value="Aucun périmètre actif")
            ttk.Label(outer,textvariable=self.scope).pack(anchor="w",pady=(0,4))
            controls = ttk.LabelFrame(outer, text="1. Inventaire et hypothèses", padding=5)
            controls.pack(fill="x")
            controls.columnconfigure(1, weight=1)
            ttk.Label(controls, text="Inventaire").grid(row=0,column=0,sticky="w")
            ttk.Entry(controls,textvariable=self.file,state="readonly").grid(row=0,column=1,sticky="ew",padx=6)
            ttk.Button(controls,text="Parcourir…",command=self.choose).grid(row=0,column=2,padx=3)
            ttk.Button(controls,text="Modèle CSV fictif",command=self.template).grid(row=0,column=3,padx=3)
            self.editor_button=ttk.Button(controls,text="Éditer un inventaire…",command=self.open_editor)
            self.editor_button.grid(row=1,column=2,columnspan=2,sticky="e",padx=3)
            projects=ttk.Frame(controls)
            projects.grid(row=4,column=0,columnspan=4,sticky="w",pady=4)
            ttk.Button(projects,text="Ouvrir projet chiffré…",command=self.open_project).pack(side="left")
            self.save_project_button=ttk.Button(projects,text="Enregistrer projet chiffré…",command=self.save_project,state="disabled")
            self.save_project_button.pack(side="left",padx=6)
            ttk.Label(controls,text="Client / périmètre (CSV)").grid(row=1,column=0,sticky="w",pady=5)
            self.tenant_entry=ttk.Entry(controls,textvariable=self.tenant)
            self.tenant_entry.grid(row=1,column=1,sticky="ew",padx=6,pady=5)
            scenario=ttk.Frame(controls)
            scenario.grid(row=2,column=0,columnspan=4,sticky="w",pady=5)
            ttk.Label(scenario,text="Horizons hypothétiques (mois)").pack(side="left")
            ttk.Entry(scenario,textvariable=self.low,width=7).pack(side="left",padx=5)
            ttk.Label(scenario,text="à").pack(side="left")
            ttk.Entry(scenario,textvariable=self.high,width=7).pack(side="left",padx=5)
            ttk.Checkbutton(controls,text="Je suis autorisé à traiter cet inventaire dans cet environnement.",variable=self.authorized).grid(row=3,column=0,columnspan=4,sticky="w",pady=5)
            actions=ttk.Frame(outer)
            actions.pack(fill="x",pady=5)
            self.analyze_button=ttk.Button(actions,text="Analyser",command=self.analyze,style="Accent.TButton")
            self.analyze_button.pack(side="left")
            ttk.Label(actions,text="Langue du rapport").pack(side="right",padx=4)
            ttk.Combobox(actions,textvariable=self.language,values=("fr","en"),state="readonly",width=5).pack(side="right")
            self.export_button=ttk.Button(actions,text="Exporter le rapport…",command=self.export,state="disabled")
            self.export_button.pack(side="left",padx=8)
            self.compare_button=ttk.Button(actions,text="Comparer…",command=self.open_comparator,state="disabled")
            self.compare_button.pack(side="left",padx=(0,8))
            self.timeline_button=ttk.Button(actions,text="Chronologie…",command=self.open_timeline,state="disabled")
            self.timeline_button.pack(side="left",padx=(0,8))
            self.dependency_button=ttk.Button(actions,text="Graphe.",command=self.open_dependencies,state="disabled")
            self.dependency_button.pack(side="left",padx=(0,8))
            self.resource_button=ttk.Button(actions,text="Ressources…",command=self.open_resources,state="disabled")
            self.resource_button.pack(side="left",padx=(0,8))
            self.lock_button=ttk.Button(actions,text="Verrouiller",command=self.lock)
            self.lock_button.pack(side="left")
            ttk.Label(outer,textvariable=self.summary,font=("TkDefaultFont",12,"bold"),wraplength=1000).pack(anchor="w",pady=(0,8))
            metrics=ttk.Frame(outer)
            metrics.pack(fill="x",pady=(0,6))
            self.metrics={}
            for i,(key,label) in enumerate((("size","Actifs"),("quantum-vulnerable","Vulnérables"),("unknown-review-required","Inconnus"),("symmetric-policy-review","Symétriques"),("pqc-algorithm-reported","PQC déclarés"),("critical_path","Chemin (mois)"))):
                metrics.columnconfigure(i,weight=1,uniform="kpi")
                tile=ttk.LabelFrame(metrics,text=label,padding=(8,4))
                tile.grid(row=0,column=i,sticky="nsew",padx=(0,4))
                var=tk.StringVar(master=root,value="—")
                self.metrics[key]=var
                ttk.Label(tile,textvariable=var,font=("TkDefaultFont",16,"bold")).pack(anchor="w")
            self.distribution=tk.Canvas(outer,height=20,highlightthickness=0,bg="#e2e8f0")
            self.distribution.pack(fill="x",pady=(0,5))
            self.distribution.bind("<Configure>",self.draw_distribution,add="+")
            filterbar=ttk.Frame(outer)
            filterbar.pack(fill="x",pady=(0,5))
            ttk.Label(filterbar,text="Rechercher").pack(side="left")
            self.search=tk.StringVar(master=root)
            ttk.Entry(filterbar,textvariable=self.search,width=24).pack(side="left",padx=5)
            self.filter_labels={"Toutes les classifications":None,**{v[0]:k for k,v in LABELS.items()}}
            self.class_filter=tk.StringVar(master=root,value="Toutes les classifications")
            ttk.Combobox(filterbar,textvariable=self.class_filter,values=tuple(self.filter_labels),state="readonly",width=30).pack(side="left",padx=5)
            self.visible_count=tk.StringVar(master=root,value="0 actif affiché")
            ttk.Label(filterbar,textvariable=self.visible_count).pack(side="right")
            footer=ttk.Frame(outer)
            footer.pack(side="bottom",fill="x",pady=(6,0))
            self.warning_label=ttk.Label(footer,text="Inventaire non vérifié · Horizons hypothétiques · Borne selon les dépendances · Exports HTML/JSON en clair.",wraplength=870)
            self.warning_label.pack(anchor="w")
            self.status_label=ttk.Label(footer,textvariable=self.status,wraplength=870)
            self.status_label.pack(anchor="w")
            footer.bind("<Configure>",lambda e: (self.warning_label.configure(wraplength=max(100,e.width)),self.status_label.configure(wraplength=max(100,e.width))),add="+")
            panel=ttk.LabelFrame(outer,text="2. Priorités de revue — filtres de consultation",padding=5)
            panel.pack(fill="both",expand=True)
            panel.rowconfigure(0,weight=1)
            panel.columnconfigure(0,weight=1)
            cols=("asset","algorithm","class","criticality","finish","margin","dependencies")
            self.tree=ttk.Treeview(panel,columns=cols,show="headings",selectmode="browse")
            for c,label,width in zip(cols,("Actif","Algorithme","Classification","Criticité","Fin (mois)","Marge (mois)","Dépendances"),(130,110,220,70,95,115,170)):
                self.tree.heading(c,text=label)
                self.tree.column(c,width=width,minwidth=60)
            y=ttk.Scrollbar(panel,orient="vertical",command=self.tree.yview)
            x=ttk.Scrollbar(panel,orient="horizontal",command=self.tree.xview)
            self.tree.configure(yscrollcommand=y.set,xscrollcommand=x.set)
            self.tree.grid(row=0,column=0,sticky="nsew")
            for k,color in (("quantum-vulnerable","#9b2424"),("unknown-review-required","#805b14"),("symmetric-policy-review","#435468"),("pqc-algorithm-reported","#185c65")):
                self.tree.tag_configure(k,foreground=color)
            self.search.trace_add("write",self.refresh_rows)
            self.class_filter.trace_add("write",self.refresh_rows)
            y.grid(row=0,column=1,sticky="ns")
            x.grid(row=1,column=0,sticky="ew")
            for var in (self.file,self.tenant,self.low,self.high,self.authorized):
                var.trace_add("write",self.invalidate)
            self.ssh_review_window=None
            self.adcs_window=None
            self.pki_lab_window=None
            self.pqc_scenario_window=None
            self.tls_lab_window=None
            self.menu=tk.Menu(root)
            automation=tk.Menu(self.menu,tearoff=False)
            automation.add_command(label="Créer un espace d’inventaire sécurisé…",command=self.create_inventory_workspace,
                                   state="normal" if os.name=="nt" else "disabled")
            automation.add_command(label="Activer un espace d’inventaire…",command=self.activate_inventory_workspace,
                                   state="normal" if os.name=="nt" else "disabled")
            automation.add_command(label="Démarrer maintenant…",command=self.start_inventory_workspace,
                                   state="normal" if os.name=="nt" else "disabled")
            automation.add_separator()
            automation.add_command(label="Préparer le démarrage automatique…",command=self.export_automatic_inventory,
                                   state="normal" if os.name=="nt" else "disabled")
            automation.add_command(label="Activer à la prochaine ouverture de session…",command=self.activate_automatic_inventory,
                                   state="normal" if os.name=="nt" else "disabled")
            automation.add_separator()
            automation.add_command(label="Consulter l’état de la tâche…",command=self.automatic_inventory_status,
                                   state="normal" if os.name=="nt" else "disabled")
            automation.add_command(label="Désactiver les démarrages futurs…",command=self.disable_automatic_inventory,
                                   state="normal" if os.name=="nt" else "disabled")
            automation.add_separator()
            automation.add_command(label="Demander un arrêt propre…",command=self.stop_automatic_inventory,
                                   state="normal" if os.name=="nt" else "disabled")
            automation.add_command(label="Lever l’arrêt après contrôle d’intégrité…",command=self.resume_automatic_inventory,
                                   state="normal" if os.name=="nt" else "disabled")
            automation.add_separator()
            automation.add_command(label="Tableau de surveillance…",command=self.open_inventory_monitor,
                                   state="normal" if os.name=="nt" else "disabled")
            self.menu.add_cascade(label="Inventaire automatique",menu=automation)
            self.menu.add_command(label="Preuves SSH hors ligne…", command=self.open_ssh_review,
                                  state="normal" if os.name=="nt" else "disabled")
            self.menu.add_command(label="Comparaison AD CS signée…", command=self.open_adcs,
                                  state="normal" if os.name=="nt" else "disabled")
            self.menu.add_command(label="Chaîne PKI locale…", command=self.open_pki_lab,
                                  state="normal" if os.name=="nt" else "disabled")
            self.menu.add_command(label="Scenarios PQC", command=self.open_pqc_scenarios)
            self.menu.add_command(label="TLS loopback…", command=self.open_tls_lab)
            root.configure(menu=self.menu)
            root.protocol("WM_DELETE_WINDOW",self.close)
            # This standalone application owns the Tk interpreter.
            self.activity_bindings=[]
            for event in ("<KeyPress>","<ButtonPress>","<MouseWheel>"):
                binding=root.bind_all(event,self.touch,add="+")
                self.activity_bindings.append((event,binding))
            root.bind("<Destroy>",self.on_destroy,add="+")
            self.timer=root.after(1000,self.tick)

        def open_ssh_review(self):
            if os.name != "nt" or not self.authorized.get():
                return
            if self.ssh_review_window is not None and self.ssh_review_window.winfo_exists():
                self.ssh_review_window.lift()
                return
            try:
                tenant, assets = self.session.tls_lab_scope()
            except ValueError:
                self.status.set("Analysez d’abord un inventaire.")
                return
            from .ssh_desktop_01 import open_dialog
            self.ssh_review_window = open_dialog(self.root, self.session, tenant, assets, self.generation,
                                                 lambda: self.generation)

        def open_adcs(self):
            if os.name != "nt":
                return
            if self.adcs_window is not None and self.adcs_window.winfo_exists():
                self.adcs_window.lift()
                return
            try:
                tenant, assets = self.session.tls_lab_scope()
            except ValueError:
                self.status.set("Analysez d’abord un inventaire.")
                return
            from .adcs_desktop_01 import open_dialog
            self.adcs_window = open_dialog(self.root, self.session, tenant, assets, self.generation,
                            lambda: self.generation)

        def open_pki_lab(self):
            if os.name != "nt":
                return
            if self.pki_lab_window is not None and self.pki_lab_window.winfo_exists():
                self.pki_lab_window.lift()
                return
            try:
                tenant, assets = self.session.tls_lab_scope()
            except ValueError:
                self.status.set("Analysez d'abord un inventaire.")
                return
            from .pki_lab_desktop_02 import open_dialog
            self.pki_lab_window = open_dialog(self.root, self.session, tenant, assets, self.generation,
                        lambda: self.generation)

        def open_pqc_scenarios(self):
            if self.pqc_scenario_window is not None and self.pqc_scenario_window.winfo_exists():
                self.pqc_scenario_window.lift()
                return
            try:
                tenant, _ = self.session.tls_lab_scope()
            except ValueError:
                self.status.set("Analysez d'abord un inventaire.")
                return
            from .pqc_scenario_desktop_01 import open_dialog
            self.pqc_scenario_window = open_dialog(
                self.root, self.session, tenant, self.generation, lambda: self.generation)

        def open_tls_lab(self):
            if self.tls_lab_window is not None and self.tls_lab_window.winfo_exists():
                self.tls_lab_window.lift()
                return
            try:
                tenant, assets = self.session.tls_lab_scope()
            except ValueError:
                self.status.set("Analysez d’abord un inventaire.")
                return
            from .tls_loopback_desktop_03 import open_dialog
            self.tls_lab_window = open_dialog(self.root, self.session, tenant, assets, self.generation,
                        lambda: self.generation)

        def touch(self,event=None):
            self.last_activity=time.monotonic()

        def tick(self):
            # A direct tick (e.g. an explicit inactivity check) must not
            # orphan the previously scheduled callback.
            if self.timer is not None:
                self.root.after_cancel(self.timer)
                self.timer=None
            if time.monotonic()-self.last_activity>=self.idle_seconds:
                self.lock()
            if self.root.winfo_exists():self.timer=self.root.after(1000,self.tick)

        def on_destroy(self,event):
            if event.widget is self.root and self.timer is not None:
                self.root.after_cancel(self.timer)
                self.timer=None

        def lock(self):
            # Lock discards unsaved in-memory work intentionally; never
            # auto-export sensitive content. Existing files are untouched.
            for attr,view in (("resource_window",self.resource_view),("timeline_window",self.timeline_view),("comparison_window",self.comparator),("editor_window",self.editor)):
                if view is not None:view.revoke()
                w=getattr(self,attr)
                if w is not None:
                    w.destroy()
                    setattr(self,attr,None)
            self.editor=None
            self.comparator=None
            self.timeline_view=None
            self.resource_view=None
            self.reset()
            self.touch()
            self.status.set("Session verrouillée. Les modifications non enregistrées sont perdues. Rouvrez le projet ou réimportez un inventaire.")

        def invalidate(self,*_):
            if self.restoring:return
            # The companion PKI verification window follows this generation.
            self.generation += 1
            if self.ssh_review_window is not None and self.ssh_review_window.winfo_exists():
                self.ssh_review_window.destroy()
            self.ssh_review_window=None
            self.close_dependencies()
            if self.adcs_window is not None and self.adcs_window.winfo_exists():
                self.adcs_window.destroy()
            if self.pki_lab_window is not None and self.pki_lab_window.winfo_exists():
                self.pki_lab_window.destroy()
            self.adcs_window=None
            self.pki_lab_window=None
            if self.tls_lab_window is not None and self.tls_lab_window.winfo_exists():
                self.tls_lab_window.destroy()
            self.tls_lab_window=None
            if self.pqc_scenario_window is not None and self.pqc_scenario_window.winfo_exists():
                self.pqc_scenario_window.destroy()
            self.pqc_scenario_window=None
            if self.monitor_window is not None:self.monitor_window.destroy()
            self.session.clear()
            if self.resource_window is not None:
                if self.resource_view is not None:self.resource_view.revoke()
                self.resource_window.destroy()
            if self.timeline_window is not None:
                self.timeline_view.revoke()
                self.timeline_window.destroy()
            self.dashboard_data=None
            self.search.set("")
            self.class_filter.set("Toutes les classifications")
            self.scope.set("Aucun périmètre actif")
            for value in self.metrics.values():value.set("—")
            self.draw_distribution()
            self.visible_count.set("0 actif affiché")
            children=self.tree.get_children()
            if children:self.tree.delete(*children)
            self.summary.set("Aucun résultat valide pour les paramètres actuels.")
            self.export_button.configure(state="disabled")
            self.compare_button.configure(state="disabled")
            self.timeline_button.configure(state="disabled")
            self.dependency_button.configure(state="disabled")
            self.resource_button.configure(state="disabled")
            self.save_project_button.configure(state="disabled")
            self.status.set("Analyse requise.")
        
        def choose(self):
            generation=self.generation
            p=filedialog.askopenfilename(parent=self.root,filetypes=[("Inventaires CSV ou JSON","*.csv *.json")])
            if p and generation==self.generation:
                self.authorized.set(False)
                self.tenant.set("")
                self.file.set(p)
                self.tenant_entry.configure(state="normal" if Path(p).suffix.lower()==".csv" else "disabled")

        def save_project(self):
            generation=self.generation
            p=filedialog.asksaveasfilename(parent=self.root,defaultextension=".qpp",filetypes=[("Projet QryptPath chiffré","*.qpp")])
            if not p or generation!=self.generation:return
            password=simpledialog.askstring("Protection du projet","Phrase secrète (16 caractères minimum). Conservez-la hors ligne : aucune récupération possible.",show="*",parent=self.root)
            if password is None or generation!=self.generation:return
            repeated=simpledialog.askstring("Confirmation","Confirmez la phrase secrète.",show="*",parent=self.root)
            if repeated is None:return
            if generation!=self.generation or password!=repeated:
                self.status.set("Enregistrement refusé : confirmation ou session modifiée.");return
            try:self.session.save_project(p,password)
            except (ImportError,ValueError,TypeError,OSError):self.status.set("Projet non enregistré : chiffrement disponible, phrase secrète valide et nouveau fichier requis.")
            else:self.status.set("Projet chiffré enregistré. Conservez la phrase secrète séparément.")
            finally:password=repeated=None

        def open_project(self):
            if self.resource_window is not None:return
            if self.editor_window is not None or self.comparison_window is not None or self.timeline_window is not None:return
            generation=self.generation
            p=filedialog.askopenfilename(parent=self.root,filetypes=[("Projet QryptPath chiffré","*.qpp")])
            if not p:return
            if generation!=self.generation:return
            if not messagebox.askyesno("Autorisation","Confirmez-vous le droit de traiter cet inventaire dans cet environnement ?",parent=self.root):return
            if generation!=self.generation:return
            password=simpledialog.askstring("Ouvrir le projet","Phrase secrète du projet.",show="*",parent=self.root)
            if password is None:return
            if generation!=self.generation:return
            self.reset()
            self.file.set(p)
            self.tenant_entry.configure(state="disabled")
            try:
                r=self.session.open_project(p,password,authorized=True)
                # Set visible scope before restoring the analyzed snapshot. Tk
                # traces invalidate ordinary input changes, so suspend only
                # these traces during the controlled restoration.
                self.restoring=True
                try:
                    self.low.set(str(r["analysis"]["horizon_months"][0]))
                    self.high.set(str(r["analysis"]["horizon_months"][1]))
                    self.authorized.set(True)
                finally:self.restoring=False
                self.show_report(r)
                self.status.set("Projet authentifié et recalculé. Pour changer les hypothèses de base, réimportez un inventaire ; utilisez Comparer pour un scénario.")
            except (ImportError,ValueError,TypeError,OSError,RecursionError,csv.Error):
                self.invalidate()
                self.status.set("Projet refusé : phrase secrète incorrecte, fichier altéré ou format indisponible.")
            finally:password=None

        def open_resources(self):
            if any(w is not None for w in (self.editor_window,self.comparison_window,self.timeline_window)):return
            if self.resource_window is not None:
                self.resource_window.lift();return
            try:self.session.comparison_assets()
            except ValueError:return
            from .offline_resource_view import build_resource_view
            w=tk.Toplevel(self.root)
            self.resource_window=w;w.transient(self.root)
            def destroyed(event):
                if event.widget is w:
                    self.resource_window=None;self.resource_view=None
            w.bind("<Destroy>",destroyed,add="+")
            try:self.resource_view=build_resource_view(w,self.session)
            except Exception:
                w.destroy();self.status.set("Planification des ressources indisponible.");return
            w.grab_set()

        def close_dependencies(self):
            if self.dependency_window is not None:
                self.dependency_window.destroy()
                self.dependency_window=None

        def open_dependencies(self):
            if (not self.authorized.get() or not self.dashboard_data
                    or not self.dashboard_data["rows"]
                    or self.resource_window is not None or self.timeline_window is not None
                    or self.comparison_window is not None or self.editor_window is not None):
                return
            if self.dependency_window is not None:
                self.dependency_window.lift();return
            from .offline_dependency_desktop import build_dependency_view
            ids=self.tree.selection()
            selected=self.tree.item(ids[0],"values")[0] if ids else None
            w=tk.Toplevel(self.root)
            w.transient(self.root)
            self.dependency_window=w
            w.protocol("WM_DELETE_WINDOW", self.close_dependencies)
            try:build_dependency_view(w,self.dashboard_data,selected)
            except (ValueError, KeyError, TypeError, tk.TclError):
                self.close_dependencies()
                self.status.set("Graphe indisponible.")

        def open_timeline(self):
            if self.resource_window is not None:return
            if self.editor_window is not None or self.comparison_window is not None:return
            if self.timeline_window is not None:
                self.timeline_window.lift();return
            from .offline_timeline import build_timeline
            try:data=self.session.timeline()
            except (ValueError,TypeError,KeyError):return
            w=tk.Toplevel(self.root)
            self.timeline_window=w
            w.transient(self.root)
            def destroyed(event):
                if event.widget is w:
                    self.timeline_window=None
                    self.timeline_view=None
            w.bind("<Destroy>",destroyed,add="+")
            try:self.timeline_view=build_timeline(w,data)
            except Exception:
                w.destroy();self.status.set("Chronologie indisponible.");return
            w.grab_set()

        def open_comparator(self):
            if self.resource_window is not None:return
            if self.editor_window is not None or self.timeline_window is not None:return
            if self.comparison_window is not None:
                self.comparison_window.lift();return
            try:self.session.comparison_assets()
            except ValueError:return
            from .offline_scenario import build_comparator
            w=tk.Toplevel(self.root)
            self.comparison_window=w
            w.transient(self.root)
            def destroyed(event):
                if event.widget is w:
                    self.comparison_window=None
                    self.comparator=None
            w.bind("<Destroy>",destroyed,add="+")
            try:self.comparator=build_comparator(w,self.session)
            except Exception:
                w.destroy();self.status.set("Comparateur indisponible.");return
            w.grab_set()

        def open_editor(self):
            if self.resource_window is not None:return
            if self.comparison_window is not None or self.timeline_window is not None:return
            if self.editor_window is not None:
                self.editor_window.lift();return
            from .offline_inventory_editor import build_editor
            w=tk.Toplevel(self.root)
            self.editor_window=w
            w.transient(self.root)
            def destroyed(event):
                if event.widget is w:
                    self.editor_window=None
                    self.editor=None
            w.bind("<Destroy>",destroyed,add="+")
            def saved(path):
                if self.editor_window is not w or self.editor is None or self.editor.revoked:return
                self.authorized.set(False)
                self.tenant.set("")
                self.file.set(path)
                self.tenant_entry.configure(state="disabled")
                self.status.set("Nouvel inventaire sélectionné. Confirmez l’autorisation puis analysez.")
            try:self.editor=build_editor(w,saved)
            except Exception:
                w.destroy();self.status.set("Éditeur indisponible.");return
            w.grab_set()

        def create_inventory_workspace(self):
            if os.name!="nt":return
            if any(w is not None for w in (self.editor_window,self.comparison_window,self.timeline_window,self.resource_window,self.monitor_window)):return
            generation=self.generation
            def active():return generation==self.generation
            parent=self.root
            if not messagebox.askyesno("Nouvel espace d’inventaire",
                "Créer une configuration locale avec un manifeste, un coffre DPAPI et deux dossiers privés. "
                "Aucune collecte, connexion réseau ni tâche Windows ne sera lancée. Continuer ?",parent=parent):return
            if not active():return
            tenant=simpledialog.askstring("Organisation","Identifiant de l’organisation (lettres ASCII, chiffres, points, tirets ou soulignés)",parent=parent)
            if tenant is None or not active():return
            machine=simpledialog.askstring("Machine","Identifiant de cette machine (lettres ASCII, chiffres, points, tirets ou soulignés)",parent=parent)
            if machine is None or not active():return
            try:
                from .core import identifier
                identifier(tenant);identifier(machine)
            except ValueError:
                self.status.set("Identifiant d’organisation ou de machine invalide.");return
            tasks=[]
            for location,label in (("CurrentUser","compte Windows actuel"),("LocalMachine","machine Windows locale")):
                choice=messagebox.askyesnocancel("Sources locales",
                    "Inclure les certificats publics des magasins My, CA et Root du "+label+" ? "
                    "Les clés privées ne seront pas exportées.",parent=parent)
                if choice is None or not active():return
                if choice:tasks.extend(dict(kind="windows-certificates",location=location,store=store) for store in ("My","CA","Root"))
            from pathlib import Path
            from .offline_collection import MAX_TASKS
            from .offline_windows_task import local_path
            for kind,label,filters in (
                    ("ssh-public-keys","Fichiers de clés publiques SSH", [("Clés publiques OpenSSH","*.pub")]),
                    ("public-certificates","Fichiers de certificats publics", [("Certificats publics","*.pem *.cer *.crt *.der")]),
                    ("dpkg","Inventaires de paquets Debian ou Ubuntu", [("Base dpkg exportée","status *.txt")]),
                    ("rpm-tsv","Inventaires de paquets RPM", [("Inventaire RPM TSV","*.tsv")])):
                choice=messagebox.askyesnocancel("Sources locales","Inclure des "+label.lower()+" explicitement sélectionnés ? "
                    "Aucune recherche réseau ou exploration automatique de dossiers.",parent=parent)
                if choice is None or not active():return
                if not choice:continue
                selected=filedialog.askopenfilenames(parent=parent,title=label,filetypes=filters)
                if not selected or not active():return
                try:
                    from .offline_inventory_supervisor import ordinary
                    import stat
                    for filename in selected:
                        candidate=Path(str(local_path(filename)))
                        ordinary(candidate,stat.S_ISREG)
                        allowed={"ssh-public-keys":(".pub",),"public-certificates":(".pem",".cer",".crt",".der"),
                                 "dpkg":(".txt",),"rpm-tsv":(".tsv",)}[kind]
                        if candidate.suffix.lower() not in allowed and not (kind=="dpkg" and candidate.name=="status"):
                            raise ValueError("selected source format required")
                        task=dict(kind=kind,path=str(candidate.resolve(strict=True)))
                        if task not in tasks:tasks.append(task)
                        if len(tasks)>MAX_TASKS:raise ValueError("source limit")
                except (OSError,ValueError,TypeError):
                    self.status.set("Source locale refusée : fichier ordinaire au format attendu et 32 sources au maximum.");return
            choice=messagebox.askyesnocancel("Composants système Windows",
                "Inclure automatiquement les versions de sept bibliothèques cryptographiques système Windows prédéfinies ? "
                "Lecture seule des métadonnées ; aucun chargement de ces bibliothèques, aucune preuve d’utilisation applicative.",parent=parent)
            if choice is None or not active():return
            if choice:tasks.append(dict(kind="windows-system-components"))
            choice=messagebox.askyesnocancel("Cartographie applicative Windows",
                "Observer périodiquement les bibliothèques mappées par des applications explicitement sélectionnées du compte actuel ? "
                "Les applications doivent être en cours d’exécution et correspondre chacune à un seul processus. "
                "Une application fermée sera signalée comme non observée ; un processus ambigu ou inaccessible empêchera la validation du cycle. Aucune application ne sera lancée.",parent=parent)
            if choice is None or not active():return
            if choice:
                selected=filedialog.askopenfilenames(parent=parent,title="Exécutables locaux autorisés",filetypes=[("Applications Windows","*.exe")])
                if not selected or not active():return
                aliases=set();paths=set()
                try:
                    from .offline_inventory_supervisor import ordinary
                    import stat
                    for filename in selected:
                        candidate=Path(str(local_path(filename)))
                        ordinary(candidate,stat.S_ISREG)
                        if candidate.suffix.lower()!=".exe":raise ValueError("executable required")
                        resolved=str(candidate.resolve(strict=True))
                        if resolved.casefold() in paths:raise ValueError("duplicate application")
                        paths.add(resolved.casefold())
                        alias=simpledialog.askstring("Alias applicatif","Identifiant unique pour "+resolved,parent=parent)
                        if alias is None or not active():return
                        identifier(alias)
                        if alias.casefold() in aliases:raise ValueError("duplicate application alias")
                        aliases.add(alias.casefold())
                        tasks.append(dict(kind="windows-application-mappings",path=resolved,alias=alias))
                        if len(tasks)>MAX_TASKS:raise ValueError("source limit")
                except (OSError,ValueError,TypeError):
                    self.status.set("Application refusée : exécutable local ordinaire, alias unique et 32 sources au maximum.");return
            if len(tasks)>MAX_TASKS:
                self.status.set("Limite de 32 sources dépassée ; espace non créé.");return
            if not tasks:
                self.status.set("Aucune source sélectionnée ; espace non créé.");return
            directory=filedialog.askdirectory(parent=parent,title="Dossier parent local de confiance",mustexist=True)
            if not directory or not active():return
            name=simpledialog.askstring("Nouvel espace","Nom du nouveau dossier, sans chemin",initialvalue="QryptPath-Inventory",parent=parent)
            if name is None or not active():return
            import re
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}",name) or re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]",name,re.I):
                self.status.set("Nom du dossier invalide.");return
            from pathlib import Path
            workspace=Path(directory)/name
            password=simpledialog.askstring("Coffre DPAPI","Phrase secrète de 16 caractères ou plus. Conservez-la en lieu sûr.",show="*",parent=parent)
            if password is None or not active():return
            confirm=None
            try:
                confirm=simpledialog.askstring("Confirmation du coffre","Répétez la phrase secrète",show="*",parent=parent)
                if confirm is None or not active():return
                if password!=confirm or not 16<=len(password)<=1024 or len(password.encode("utf-8"))>4096:
                    self.status.set("Phrase secrète invalide ou différente de la confirmation.");return
                from .offline_observation_register import encode
                from .offline_collection import parse_manifest,SCHEMA
                raw=encode(dict(schema=SCHEMA,tenant=tenant,machine=machine,tasks=tasks))
                parse_manifest(raw)
                if not messagebox.askyesno("Créer l’espace privé",
                    "Destination : "+str(workspace)+"\nOrganisation : "+tenant+"\nMachine : "+machine+
                    "\nSources sélectionnées : "+str(len(tasks))+
                    "\n\nCréer les fichiers et les permissions privées ? Aucune tâche ne sera activée.",parent=parent):return
                if not active():return
                from .offline_inventory_supervisor import create_windows_inventory_workspace
                result=create_windows_inventory_workspace(workspace,raw,password,authorized=True)
                self.status.set("Espace privé créé : "+result["manifest"]+". Choisissez Inventaire automatique > Activer un espace d’inventaire.")
            except (OSError,ValueError,TypeError,ImportError,KeyError):
                self.status.set("Création non confirmée : vérifiez le dossier et ses permissions. Un dossier partiel peut subsister ; aucun fichier existant ne sera réutilisé.")
            finally:password=confirm=None

        def activate_inventory_workspace(self):
            return self._request_workspace_task(start_now=False)

        def start_inventory_workspace(self):
            return self._request_workspace_task(start_now=True)

        def _request_workspace_task(self,*,start_now):
            if os.name!="nt":return
            if any(w is not None for w in (self.editor_window,self.comparison_window,self.timeline_window,self.resource_window,self.monitor_window)):return
            generation=self.generation
            def active():return generation==self.generation
            parent=self.root
            directory=filedialog.askdirectory(parent=parent,title="Espace privé QryptPath existant",mustexist=True)
            if not directory or not active():return
            from pathlib import Path
            from subprocess import SubprocessError
            try:
                from .offline_inventory_supervisor import verify_windows_private_acl,private_directory,stop_requested
                from .offline_collection import parse_manifest,MAX_MANIFEST
                from .offline_periodic_collection import MIN_INTERVAL,MAX_INTERVAL
                from .offline_windows_task import register_logon_task,start_logon_task,manage_logon_task
                workspace=private_directory(Path(directory))
                verify_windows_private_acl(workspace)
                manifest,history,witness,secret=(workspace/n for n in ("manifest.json","history","witness","inventory.qps"))
                for item in (manifest,history,witness,secret):verify_windows_private_acl(item)
                raw=read_selected_file(manifest,limit=MAX_MANIFEST)
                scope=parse_manifest(raw)
                # Only the explicitly reviewed local sources supported by the
                # wizard; no remote endpoint or implicit filesystem search.
                from .offline_windows_task import local_path
                from .offline_inventory_supervisor import ordinary
                import stat
                for task in scope["tasks"]:
                    if task["kind"] in ("windows-certificates","windows-system-components"):continue
                    if task["kind"] not in ("ssh-public-keys","public-certificates","dpkg","rpm-tsv","windows-application-mappings"):
                        raise ValueError("unsupported simplified workspace scope")
                    candidate=Path(str(local_path(task["path"])))
                    ordinary(candidate,stat.S_ISREG)
                    kind=task["kind"]
                    allowed={"ssh-public-keys":(".pub",),"public-certificates":(".pem",".cer",".crt",".der"),
                             "dpkg":(".txt",),"rpm-tsv":(".tsv",),"windows-application-mappings":(".exe",)}[kind]
                    if candidate.suffix.lower() not in allowed and not (kind=="dpkg" and candidate.name=="status"):
                        raise ValueError("selected source format required")
                if stop_requested(history):
                    self.status.set("Arrêt persistant demandé. Vérifiez l’intégrité et levez l’arrêt avant l’activation.")
                    return
                if start_now:
                    state=manage_logon_task(manifest,authorized=True)
                    if not state["exists"] or not state["enabled"] or state["running_instances"] or state["state"]!=3:
                        self.status.set("Démarrage refusé : tâche absente, désactivée ou non disponible.");return
                interval=simpledialog.askinteger("Fréquence",
                    "Intervalle déjà enregistré dans la tâche (secondes)" if start_now else "Intervalle de collecte en secondes",
                    parent=parent,minvalue=MIN_INTERVAL,maxvalue=MAX_INTERVAL,initialvalue=3600)
                if interval is None or not active():return
                labels={"ssh-public-keys":"SSH public","public-certificates":"Certificat public",
                        "dpkg":"Métadonnées Debian/Ubuntu (fichier)","rpm-tsv":"Métadonnées RPM (fichier)"}
                def describe(t):
                    if t["kind"]=="windows-certificates":return t["location"]+" / "+t["store"]
                    if t["kind"]=="windows-system-components":return "Windows : versions des sept DLL cryptographiques système prédéfinies"
                    if t["kind"]=="windows-application-mappings":return "Application "+t["alias"]+" : "+t["path"]+" (processus unique du même compte requis ; aucune exécution)"
                    return labels[t["kind"]]+" : "+t["path"]
                sources="\n".join(describe(t) for t in scope["tasks"])
                if any(t["kind"]=="windows-application-mappings" for t in scope["tasks"]):
                    sources+="\nApplication fermée : observation indisponible. Application ambiguë ou inaccessible : cycle non validé."
                if not messagebox.askyesno("Autoriser le démarrage immédiat" if start_now else "Autoriser l’inventaire périodique",
                    "Espace : "+str(workspace)+"\nOrganisation : "+scope["tenant"]+"\nMachine : "+scope["machine"]+
                    "\n\nSources sélectionnées :\n"+sources+"\n\nIntervalle : "+str(interval)+" secondes. "+
                    ("Démarrer maintenant la tâche existante et poursuivre les collectes périodiques ? "
                     "La tâche et sa fréquence doivent correspondre exactement à cette configuration. "
                     "Aucune modification de la tâche ni exportation de clé privée."
                     if start_now else
                     "Autoriser une tâche du compte Windows actuel qui collectera à la prochaine ouverture de session, même si QryptPath est fermé ? "
                     "Aucun lancement immédiat, aucune exportation de clé privée."),parent=parent):return
                if not active():return
                if read_selected_file(manifest,limit=MAX_MANIFEST)!=raw or stop_requested(history):
                    raise ValueError("scope or stop request changed after review")
                if start_now:
                    result=start_logon_task(manifest,history,witness,secret,interval,authorized=True)
                    if result["start_requested"] is not True:raise ValueError("unconfirmed start")
                else:name=register_logon_task(manifest,history,witness,secret,interval,authorized=True)
            except (OSError,ValueError,TypeError,ImportError,KeyError,SubprocessError):
                self.status.set(("Démarrage" if start_now else "Activation")+" non confirmé : vérifiez l’espace, les permissions et le Planificateur de tâches avant de réessayer.")
            else:
                if start_now:self.status.set("Démarrage demandé au Planificateur de tâches. Aucun inventaire terminé n’est encore confirmé.")
                else:self.status.set("Tâche enregistrée : "+name+". Démarrage prévu à la prochaine ouverture de session. Aucune collecte lancée maintenant.")

        def export_automatic_inventory(self):
            return self.configure_automatic_inventory(activate=False)

        def activate_automatic_inventory(self):
            return self.configure_automatic_inventory(activate=True)

        def configure_automatic_inventory(self,*,activate):
            # Independent collection scope; the planner's consent checkbox
            # does not authorize a persistent collection task.
            if os.name!="nt":return
            if any(w is not None for w in (self.editor_window,self.comparison_window,self.timeline_window,self.resource_window)):return
            generation=self.generation
            def active():return generation==self.generation
            parent=self.root
            if not messagebox.askyesno("Inventaire automatique",
                "Préparer une tâche à l’ouverture de session du compte Windows actuel. "
                "Un manifeste de collecte, un coffre DPAPI existant et deux dossiers privés distincts sont nécessaires. "
                +("La tâche sera enregistrée pour les prochaines ouvertures de session, sans lancement immédiat. Continuer ?" if activate
                   else "La tâche sera exportée, pas activée. Continuer ?"),parent=parent):return
            if not active():return
            manifest=filedialog.askopenfilename(parent=parent,title="Manifeste de collecte autorisé",filetypes=[("JSON","*.json")])
            if not manifest or not active():return
            secret=filedialog.askopenfilename(parent=parent,title="Coffre DPAPI existant",filetypes=[("Coffre DPAPI","*.qps"),("Tous les fichiers","*")])
            if not secret or not active():return
            history=filedialog.askdirectory(parent=parent,title="Dossier privé de l’historique",mustexist=True)
            if not history or not active():return
            witness=filedialog.askdirectory(parent=parent,title="Dossier privé des témoins d’intégrité",mustexist=True)
            if not witness or not active():return
            from .offline_periodic_collection import MIN_INTERVAL,MAX_INTERVAL
            interval=simpledialog.askinteger("Fréquence","Intervalle de collecte en secondes",parent=parent,
                       minvalue=MIN_INTERVAL,maxvalue=MAX_INTERVAL,initialvalue=max(MIN_INTERVAL,min(3600,MAX_INTERVAL)))
            if interval is None or not active():return
            if not activate:
                output=filedialog.asksaveasfilename(parent=parent,title="Nouvelle configuration de tâche",defaultextension=".xml",filetypes=[("Tâche Windows","*.xml")])
                if not output or not active():return
            action=("Enregistrer cette tâche Windows maintenant ? Elle collectera périodiquement les données à partir de la prochaine ouverture de session, même lorsque la fenêtre QryptPath sera fermée. "
                    "Pour l’arrêter ou la supprimer, utilisez le Planificateur de tâches Windows." if activate else
                    "Le fichier XML contient les chemins et l’identifiant du compte, mais pas la phrase secrète. Il devra être importé séparément pour activer la tâche.")
            if not messagebox.askyesno("Autorisation de collecte périodique",
                    "Confirmez-vous le droit de collecter périodiquement les données du manifeste sélectionné ?\n\n"
                    +f"Manifeste : {manifest}\nIntervalle : {interval} secondes\n\n"+action,parent=parent):return
            if not active():return
            from subprocess import SubprocessError
            try:
                from .offline_windows_task import export_logon_task,register_logon_task
                if activate:
                    name=register_logon_task(manifest,history,witness,secret,interval,authorized=True)
                else:export_logon_task(manifest,history,witness,secret,interval,output,authorized=True)
            except (OSError,ValueError,TypeError,ImportError,SubprocessError):
                if activate:self.status.set("Activation refusée ou résultat incertain : vérifiez les permissions et le Planificateur de tâches avant toute nouvelle tentative.")
                else:self.status.set("Export refusé : vérifiez le coffre, le manifeste, les permissions et le nouvel emplacement XML.")
            else:
                if activate:self.status.set("Tâche enregistrée : "+name+". Démarrage prévu à la prochaine ouverture de session. Aucune collecte lancée maintenant.")
                else:self.status.set("Configuration XML créée. Aucune tâche enregistrée ni démarrée.")

        def automatic_inventory_status(self):
            return self.manage_automatic_inventory(disable=False)

        def disable_automatic_inventory(self):
            return self.manage_automatic_inventory(disable=True)

        def manage_automatic_inventory(self,*,disable):
            if os.name!="nt":return
            if any(w is not None for w in (self.editor_window,self.comparison_window,self.timeline_window,self.resource_window)):return
            generation=self.generation
            parent=self.root
            manifest=filedialog.askopenfilename(parent=parent,title="Manifeste de la tâche à gérer",filetypes=[("JSON","*.json")])
            if not manifest or generation!=self.generation:return
            from subprocess import SubprocessError
            try:
                from .offline_windows_task import manage_logon_task
                result=manage_logon_task(manifest,authorized=True)
                if generation!=self.generation:return
                if not result["exists"]:
                    self.status.set("Aucune tâche QryptPath correspondante pour ce compte et ce manifeste.")
                    return
                if disable:
                    if not messagebox.askyesno("Désactiver les démarrages futurs",
                        "Tâche : "+result["name"]+"\n\nManifeste : "+manifest+
                        "\n\nDésactiver les démarrages automatiques futurs ? "
                        "Une collecte déjà active continuera. Aucun historique ni coffre ne sera supprimé.",parent=parent):return
                    if generation!=self.generation:return
                    result=manage_logon_task(manifest,operation="disable",authorized=True)
                    if not result["exists"] or result["enabled"]:
                        raise ValueError("désactivation non confirmée")
                state={0:"inconnu",1:"désactivé",2:"en attente",3:"prêt",4:"en cours"}.get(result["state"],"inconnu")
                enabled="autorisés" if result["enabled"] else "désactivés"
                self.status.set(f"Tâche : {result['name']} | Démarrages futurs : {enabled} | État Windows : {state} | Instances actives : {result['running_instances']}.")
            except (OSError,ValueError,TypeError,ImportError,SubprocessError,KeyError):
                self.status.set("État ou désactivation non confirmé : vérifiez le Planificateur de tâches Windows. Aucune suppression de données demandée.")

        def stop_automatic_inventory(self):
            if os.name!="nt":return
            if any(w is not None for w in (self.editor_window,self.comparison_window,self.timeline_window,self.resource_window)):return
            generation=self.generation
            parent=self.root
            root=filedialog.askdirectory(parent=parent,title="Dossier privé de l’historique à arrêter",mustexist=True)
            if not root or generation!=self.generation:return
            if not messagebox.askyesno("Arrêt coopératif",
                "Historique : "+root+"\n\nDemander l’arrêt de la collecte après son cycle courant ? "
                "La demande persistera jusqu’à sa levée explicite. La tâche Windows ne sera pas désactivée. "
                "Aucune donnée ne sera supprimée.",parent=parent):return
            if generation!=self.generation:return
            try:
                from .offline_inventory_supervisor import request_supervisor_stop
                request_supervisor_stop(root,authorized=True)
            except (OSError,ValueError,TypeError,ImportError):
                self.status.set("Demande d’arrêt non confirmée : vérifiez le dossier et ses permissions.")
            else:self.status.set("Arrêt demandé. Attendez la fin du cycle en cours et vérifiez les instances actives. La tâche Windows reste inchangée.")

        def resume_automatic_inventory(self):
            if os.name!="nt":return
            if any(w is not None for w in (self.editor_window,self.comparison_window,self.timeline_window,self.resource_window)):return
            generation=self.generation
            def active():return generation==self.generation
            parent=self.root
            manifest=filedialog.askopenfilename(parent=parent,title="Manifeste de collecte autorisé",filetypes=[("JSON","*.json")])
            if not manifest or not active():return
            root=filedialog.askdirectory(parent=parent,title="Dossier privé de l’historique arrêté",mustexist=True)
            if not root or not active():return
            witness=filedialog.askdirectory(parent=parent,title="Dossier privé des témoins d’intégrité",mustexist=True)
            if not witness or not active():return
            secret=filedialog.askopenfilename(parent=parent,title="Coffre DPAPI existant",filetypes=[("Coffre DPAPI","*.qps"),("Tous les fichiers","*")])
            if not secret or not active():return
            if not messagebox.askyesno("Reprise contrôlée",
                "Manifeste : "+manifest+"\nHistorique : "+root+
                "\n\nAutorisez-vous la levée de l’arrêt persistant après vérification du coffre, des verrous et de l’intégrité ? "
                "Aucune collecte ne sera lancée par cette commande. Une tâche Windows déjà activée pourra collecter à la prochaine ouverture de session.",parent=parent):return
            if not active():return
            try:
                from .offline_inventory_supervisor import clear_windows_supervisor_stop
                result=clear_windows_supervisor_stop(manifest,root,witness,secret,authorized=True)
                if result["stop_request_cleared"] is not True:raise ValueError("reprise non confirmée")
            except (OSError,ValueError,TypeError,ImportError,KeyError):
                self.status.set("Reprise non confirmée : vérifiez l’arrêt du superviseur, les permissions, le coffre et le témoin d’intégrité.")
            else:self.status.set(f"Arrêt levé après contrôle du cycle {result['sequence']}. Aucune collecte lancée par cette commande ; état de la tâche Windows inchangé.")

        def open_inventory_monitor(self):
            if os.name!="nt":return
            if self.monitor_window is not None:
                self.monitor_window.lift();return
            if any(w is not None for w in (self.editor_window,self.comparison_window,self.timeline_window,self.resource_window)):return
            if self.monitor_worker is not None and self.monitor_worker.is_alive():
                self.status.set("Une lecture précédente se termine ; réessayez ensuite.")
                return
            generation=self.generation
            def active():return generation==self.generation
            parent=self.root
            manifest=filedialog.askopenfilename(parent=parent,title="Manifeste de collecte autorisé",filetypes=[("JSON","*.json")])
            if not manifest or not active():return
            history=filedialog.askdirectory(parent=parent,title="Historique privé",mustexist=True)
            if not history or not active():return
            witness=filedialog.askdirectory(parent=parent,title="Témoins d’intégrité privés",mustexist=True)
            if not witness or not active():return
            secret=filedialog.askopenfilename(parent=parent,title="Coffre DPAPI",filetypes=[("Coffre DPAPI","*.qps"),("Tous les fichiers","*")])
            if not secret or not active():return
            if not messagebox.askyesno("Surveillance locale",
                "Autorisez-vous la consultation des deux derniers cycles enregistrés ? "
                "La vue se réactualise toutes les 30 secondes tant qu’elle reste ouverte. "
                "Seuls les cycles terminés sont consultés. Aucun inventaire ne sera lancé ni exporté.",parent=parent):return
            if not active():return
            def read_monitor():
                from .offline_inventory_supervisor import inspect_windows_inventory
                result=inspect_windows_inventory(manifest,history,witness,secret,authorized=True,allow_active=True)
                if result["sequence"] and result["latest_cycle_authenticated"] is not True:
                    raise ValueError("cycle non authentifié")
                if result["changes"] is not None and result["comparison_authenticated"] is not True:
                    raise ValueError("comparaison non authentifiée")
                return result
            try:result=read_monitor()
            except Exception:
                self.status.set("Surveillance indisponible : vérifiez le coffre et les témoins d’intégrité, ou réessayez si un cycle vient de se terminer.")
                return
            if not active():return
            w=tk.Toplevel(parent)
            self.monitor_window=w
            w.title("QryptPath — Surveillance des inventaires")
            w.transient(parent)
            w.geometry("790x540")
            w.minsize(660,480)
            import queue
            import threading
            pending=queue.SimpleQueue()
            callbacks={"refresh":None,"poll":None}
            last_head=[None]
            last_sequence=[None]
            def alive():return active() and self.monitor_window is w
            def cancel(kind):
                if callbacks[kind] is not None:
                    w.after_cancel(callbacks[kind])
                    callbacks[kind]=None
            def destroyed(event):
                if event.widget is w:
                    for kind in callbacks:cancel(kind)
                    self.monitor_window=None
            w.bind("<Destroy>",destroyed,add="+")
            try:
                frame=ttk.Frame(w,padding=16);frame.pack(fill="both",expand=True)
                ttk.Label(frame,text="Surveillance cryptographique",font=("TkDefaultFont",17,"bold")).pack(anchor="w")
                collected=tk.StringVar(master=w)
                stopped=tk.StringVar(master=w)
                feedback=tk.StringVar(master=w)
                ttk.Label(frame,textvariable=collected,wraplength=740).pack(anchor="w",pady=(4,2))
                ttk.Label(frame,textvariable=stopped).pack(anchor="w")
                ttk.Label(frame,textvariable=feedback,wraplength=740).pack(anchor="w")
                metrics=ttk.Frame(frame);metrics.pack(fill="x",pady=12)
                values={}
                for index,(key,label) in enumerate((("sequence","Cycle"),("observations","Observations"),("newly_observed","Nouveaux"),("changed","Modifiés"),("not_reobserved","Non réobservés"))):
                    metrics.columnconfigure(index,weight=1,uniform="monitor")
                    tile=ttk.LabelFrame(metrics,text=label,padding=8)
                    tile.grid(row=0,column=index,sticky="nsew",padx=2)
                    values[key]=tk.StringVar(master=w,value="—")
                    ttk.Label(tile,textvariable=values[key],font=("TkDefaultFont",17,"bold")).pack(anchor="w")
                ttk.Label(frame,text="Alertes au moment de la collecte",font=("TkDefaultFont",11,"bold")).pack(anchor="w")
                labels={"expired":"Certificats expirés","renewal-review":"Renouvellement à examiner",
                        "not-yet-valid":"Certificats pas encore valides","classical-review":"Cryptographie classique à examiner",
                        "unknown-review":"Classification inconnue","observation-refused":"Observation refusée","application-not-running":"Application non observée"}
                table=ttk.Treeview(frame,columns=("condition","active","new","absent"),show="headings",height=7)
                for col,label,width in (("condition","Condition",320),("active","Actives",90),("new","Nouvelles",90),("absent","Non réobservées",120)):
                    table.heading(col,text=label);table.column(col,width=width,minwidth=60)
                table.pack(fill="both",expand=True,pady=6)
                ttk.Label(frame,text="Les absences ne prouvent pas une suppression. Pas de garantie contre une restauration privilégiée des deux dossiers. Actualisation locale des cycles terminés toutes les 30 secondes.",
                          wraplength=730).pack(anchor="w",pady=4)
                def clear_view(message):
                    collected.set("Dernière collecte : —")
                    stopped.set("Arrêt persistant : —")
                    for v in values.values():v.set("—")
                    table.delete(*table.get_children())
                    feedback.set(message)
                def render(data):
                    sequence=data["sequence"];head=data["head_anchor"]
                    if last_sequence[0] is not None and (sequence<last_sequence[0] or
                            sequence==last_sequence[0] and head!=last_head[0]):
                        raise ValueError("committed head regressed")
                    collected.set("Dernière collecte : "+(data["collected_at"] or "Aucune collecte"))
                    stopped.set("Arrêt persistant : "+("demandé" if data["stop_requested"] else "non demandé"))
                    changes=data["changes"] or {}
                    for key,v in values.items():v.set(str(data[key] if key in ("sequence","observations") else changes.get(key,"—")))
                    alerts=data["alerts"] or {}
                    buckets=[alerts.get(k,{}) for k in ("active","new","no_longer_observed")]
                    table.delete(*table.get_children())
                    for key in sorted(set().union(*(set(b) for b in buckets))):
                        table.insert("","end",values=(labels.get(key,key),*(b.get(key,0) for b in buckets)))
                    feedback.set("Dernier cycle et comparaison authentifiés." if data["comparison_authenticated"] else
                                 "Dernier cycle authentifié ; aucune comparaison disponible." if data["latest_cycle_authenticated"] else
                                 "Aucun cycle enregistré.")
                    last_sequence[0],last_head[0]=sequence,head
                def schedule():
                    if alive():callbacks["refresh"]=w.after(30000,refresh)
                def poll():
                    callbacks["poll"]=None
                    if not alive():return
                    try:ok,data=pending.get_nowait()
                    except queue.Empty:
                        callbacks["poll"]=w.after(100,poll)
                        return
                    try:
                        if not ok:raise ValueError("monitor unavailable")
                        render(data)
                    except Exception:clear_view("Lecture non confirmée : intégrité ou cycle en transition. Nouvelle tentative automatique.")
                    refresh_button.configure(state="normal")
                    schedule()
                def refresh():
                    cancel("refresh")
                    if not alive():return
                    if self.monitor_worker is not None and self.monitor_worker.is_alive():
                        schedule();return
                    clear_view("Vérification des derniers cycles terminés…")
                    refresh_button.configure(state="disabled")
                    def worker():
                        try:pending.put((True,read_monitor()))
                        except Exception:pending.put((False,None))
                    self.monitor_worker=threading.Thread(target=worker,daemon=True)
                    self.monitor_worker.start()
                    callbacks["poll"]=w.after(100,poll)
                buttons=ttk.Frame(frame);buttons.pack(fill="x",pady=(4,0))
                refresh_button=ttk.Button(buttons,text="Actualiser",command=refresh)
                refresh_button.pack(side="left")
                ttk.Button(buttons,text="Fermer",command=w.destroy).pack(side="right")
                render(result)
                schedule()
                w.grab_set()
            except Exception:
                w.destroy()
                self.status.set("Tableau de surveillance indisponible.")

        def template(self):
            p=filedialog.asksaveasfilename(parent=self.root,defaultextension=".csv",filetypes=[("CSV","*.csv")])
            if not p:return
            try:write_template(p)
            except (OSError,ValueError):self.status.set("Création refusée : choisissez un nouveau fichier accessible.")
            else:self.status.set("Modèle fictif créé. Importez-le et utilisez le client demo-only.")

        def analyze(self):
            if Path(self.file.get()).suffix.lower()==".qpp":
                self.status.set("Rouvrez le projet chiffré pour recalculer son inventaire.");return
            self.invalidate()
            try:
                if not all(re.fullmatch(r"[0-9]{1,4}",v) for v in (self.low.get(),self.high.get())):
                    self.status.set("Saisissez deux horizons entiers entre 1 et 1200 mois.")
                    return
                h=[int(self.low.get()),int(self.high.get())]
                if not 1 <= h[0] <= h[1] <= 1200:
                    self.status.set("Horizons invalides : 1 à 1200 mois, minimum ≤ maximum.")
                    return
                r=self.session.analyze(self.file.get(),h,self.tenant.get() or None,authorized=self.authorized.get())
            except PermissionError:self.status.set("Autorisation requise ou accès refusé.")
            except (ValueError,TypeError,RecursionError,csv.Error) as exc:self.status.set(input_guidance(exc))
            except OSError:self.status.set("Lecture impossible : vérifiez le fichier et les permissions.")
            else:self.show_report(r)

        def draw_distribution(self,event=None):
            self.distribution.delete("all")
            d=self.dashboard_data
            if not d or not d["size"]:return
            width=max(1,self.distribution.winfo_width())
            start=0
            total=0
            for key,color in (("quantum-vulnerable","#9b2424"),("unknown-review-required","#ad791e"),("symmetric-policy-review","#64748b"),("pqc-algorithm-reported","#257580")):
                count=d["counts"][key]
                total+=count
                end=width*total/d["size"]
                if count:
                    self.distribution.create_rectangle(start,0,end,20,fill=color,outline="",tags=(key,))
                start=end

        def refresh_rows(self,*_):
            self.tree.delete(*self.tree.get_children())
            d=self.dashboard_data
            if not d:
                self.visible_count.set("0 actif affiché")
                return
            q=self.search.get().casefold().strip()
            chosen=self.filter_labels.get(self.class_filter.get())
            count=0
            for a in d["rows"]:
                if chosen and a["classification"]!=chosen:continue
                if q and not any(q in str(v).casefold() for v in (a["id"],a["algorithm"],*a["dependencies"])):continue
                m=a["margin"]
                self.tree.insert("","end",values=(a["id"],a["algorithm"],a["label"],a["criticality"],a["finish"]," / ".join(map(str,m)) if m is not None else "—"," | ".join(a["dependencies"])),tags=(a["classification"],))
                count+=1
            self.visible_count.set(f"{count} / {d['size']} actifs affichés")

        def show_report(self,r):
            try:d=dashboard(r,r["analysis"]["tenant"])
            except (ValueError,TypeError,KeyError):
                self.invalidate()
                self.status.set("Résultat incohérent : analyse refusée.")
                return
            self.close_dependencies()
            if self.ssh_review_window is not None and self.ssh_review_window.winfo_exists():
                self.ssh_review_window.destroy()
            self.ssh_review_window=None
            self.dashboard_data=d
            self.scope.set(f"Périmètre : {d['tenant']}  |  Horizons hypothétiques : {d['horizon'][0]}–{d['horizon'][1]} mois")
            for key,value in self.metrics.items():value.set(str(d[key] if key in ("size","critical_path") else d["counts"][key]))
            self.draw_distribution()
            self.refresh_rows()
            self.summary.set(f"{r['inventory_size']} actifs · {r['counts']['quantum-vulnerable']} vulnérables au quantique · {r['counts']['unknown-review-required']} inconnus · {r['critical_path_months']} mois")
            self.export_button.configure(state="normal")
            self.compare_button.configure(state="normal")
            self.timeline_button.configure(state="normal")
            self.dependency_button.configure(state="normal" if d["rows"] else "disabled")
            self.resource_button.configure(state="normal")
            self.save_project_button.configure(state="normal")
            self.status.set("Analyse terminée. Les filtres modifient uniquement l’affichage ; les exports couvrent l’inventaire complet.")

        def export(self):
            generation, language = self.generation, self.language.get()
            if not messagebox.askyesno("Rapport en clair","Le rapport contient des données d'inventaire non chiffrées. Confirmez un emplacement privé autorisé. Continuer ?",parent=self.root):return
            if generation!=self.generation:return
            p=filedialog.asksaveasfilename(parent=self.root,defaultextension=".html",filetypes=[("Rapport HTML","*.html"),("Rapport JSON","*.json")])
            if not p:return
            if generation != self.generation or language != self.language.get():
                self.status.set("Paramètres modifiés : relancez l’export.")
                return
            try:self.session.export(p,plaintext_confirmed=True,language=language)
            except (OSError,ValueError):self.status.set("Export refusé : nouveau fichier et dossier compatible requis.")
            else:self.status.set("Rapport enregistré. Protégez son accès.")

        def reset(self):
            self.file.set("")
            self.tenant.set("")
            self.authorized.set(False)
            self.low.set("60")
            self.high.set("180")
            self.tenant_entry.configure(state="normal")
            self.invalidate()
            self.status.set("Session effacée de l'interface ; aucun fichier supprimé.")

        def close(self):
            if self.resource_window is not None:
                self.resource_window.lift();return
            if self.timeline_window is not None:
                self.timeline_window.lift();return
            if self.comparison_window is not None:
                self.comparison_window.lift();return
            if self.editor_window is not None:
                self.editor_window.lift()
                return
            self.lock()
            self.root.destroy()

    return Planner(root)

def run_desktop():
    import tkinter as tk
    root=tk.Tk()
    build_desktop(root)
    root.mainloop()

if __name__ == "__main__":
    run_desktop()
