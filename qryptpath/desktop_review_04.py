"""Optional read-only Desktop evidence view. The caller supplies a trusted authorized backend."""
from dataclasses import dataclass
import re

KINDS = ("certificate", "pki", "tls", "tls-lab-report", "ssh-import", "ssh-key", "component", "mapping")
ROLES = frozenset(("reviewer", "admin"))
SHA = re.compile(r"[0-9a-f]{64}")
PAGE = 40

@dataclass(frozen=True)
class Grant:
    tenant: str
    role: str
    revision: str  # unique session/scope generation from authenticated application owner

class ReviewModel:
    """UI scope guard, not a replacement for backend authentication or ACL."""
    def __init__(self, backend, authorized_scope):
        self.backend = backend
        self.current = authorized_scope
        self.scope = None
        self.closed = False
        try:
            self.scope = self._guard(first=True)
        except Exception:
            self.closed = True
            raise
        self.clear()

    def clear(self):
        self.rows, self.next_after, self.query = [], None, None

    def _guard(self, first=False):
        try:
            scope = self.current()
            if (self.closed or type(scope) is not Grant or scope.role not in ROLES
                or any(type(x) is not str or not x for x in (scope.tenant, scope.revision))
                or (not first and scope != self.scope)
                or self.backend.scope() != scope
                or self.backend.encrypted() is not True):
                raise PermissionError("review unavailable")
            return scope
        except Exception:
            self.closed = True
            self.clear()
            raise PermissionError("review unavailable") from None

    def search(self, term, kind="", after=0):
        self.clear()
        scope = self._guard()
        if (type(term) is not str or not 1 <= len(term.strip()) <= 256 or not term.isprintable()
            or kind not in ("", *KINDS) or type(after) is not int or after < 0):
            raise ValueError("invalid lookup")
        term = term.strip()
        rows = self.backend.search(scope, term, kind, after, PAGE + 1)
        self._guard()
        if type(rows) is not list or len(rows) > PAGE + 1:
            raise ValueError("invalid page")
        last = after
        for row in rows:
            if (type(row) is not dict or type(row.get("oid")) is not int or row["oid"] <= last
                or row.get("kind") not in KINDS or type(row.get("identity")) is not str):
                raise ValueError("invalid record")
            last = row["oid"]
        self.rows = rows[:PAGE]
        self.query = (term, kind)
        self.next_after = self.rows[-1]["oid"] if len(rows) > PAGE else None
        return self.rows

    def more(self):
        self._guard()
        if self.query is None or self.next_after is None:
            return []
        return self.search(*self.query, after=self.next_after)

    def decisions(self, oid, as_of):
        scope = self._guard()
        row = next((r for r in self.rows if r["oid"] == oid), None)
        if not row:
            raise ValueError("select an observation on this page")
        known = row.get("fingerprint")
        if type(known) is not str or not SHA.fullmatch(known):
            return []
        report = self.backend.decisions(scope, known, as_of)
        self._guard()
        if (type(report) is not dict or report.get("tenant") != scope.tenant
            or report.get("scope") != "reported-local-evidence-only"
            or type(report.get("decisions")) is not list or len(report["decisions"]) > 100):
            raise ValueError("invalid review scope")
        return sorted(report["decisions"], key=lambda x: (x["priority"], x["key"]))

    def evidence(self, oid, as_of, digest):
        if type(digest) is not str or not SHA.fullmatch(digest):
            raise ValueError("invalid source ID")
        decisions = self.decisions(oid, as_of)
        # No arbitrary hash read or display of the raw secret-bearing blob.
        links = [e for d in decisions for e in d["evidence"] if e["source"] == digest]
        if not links:
            raise ValueError("source does not belong to this decision")
        scope = self._guard()
        result = self.backend.verify_digest(scope, digest)
        self._guard()
        if result is not True:
            raise ValueError("exact source digest unavailable")
        return links


def attach_review(parent, model, *, clock, language="fr"):
    """Attach to an authenticated Desktop container; no file picker or plaintext fallback."""
    import tkinter as tk
    from tkinter import ttk
    from .quality_dashboard_03 import INDEX_TOKENS
    from .decision_actions_consol03 import load_selected, open_action_dialog
    from .followup_persistence_consol04 import EncryptedPlanSession
    from .desktop_cipher_backend_04 import CipherReviewBackend
    if language not in ("fr", "en"):
        raise ValueError("language")
    tr = (lambda fr, en: fr) if language == "fr" else (lambda fr, en: en)
    frame = ttk.Frame(parent, padding=10)
    tkterm, tkfilter, status = tk.StringVar(frame), tk.StringVar(frame), tk.StringVar(frame)
    query = ttk.Entry(frame, textvariable=tkterm, width=36)
    query.grid(row=0, column=0, sticky="ew")
    ttk.Combobox(frame, textvariable=tkfilter, values=("", *KINDS), state="readonly", width=18).grid(row=0, column=1)
    records = ttk.Treeview(frame, columns=("kind", "identity"), show="headings", height=10)
    for col, label in (("kind", tr("Type", "Kind")), ("identity", tr("Observation", "Observation"))):
        records.heading(col, text=label)
    records.grid(row=2, column=0, columnspan=4, sticky="nsew")
    decisions = ttk.Treeview(frame, columns=("priority", "reason", "action", "verify"), show="headings", height=5)
    for col, label in (("priority", tr("Priorité", "Priority")), ("reason", tr("Motif", "Reason")),
                       ("action", tr("Action", "Action")), ("verify", tr("Vérification", "Verification"))):
        decisions.heading(col, text=label)
        decisions.column(col, width=70 if col == "priority" else 180)
    decisions.grid(row=3, column=0, columnspan=4, sticky="nsew")
    sources = ttk.Treeview(frame, columns=("machine", "sha"), show="headings", height=4)
    for col, label in (("machine", tr("Machine", "Machine")), ("sha", "SHA-256")):
        sources.heading(col, text=label)
        sources.column(col, width=150 if col == "machine" else 400)
    sources.grid(row=4, column=0, columnspan=4, sticky="nsew")
    ttk.Label(frame, textvariable=status, wraplength=640).grid(row=5, column=0, columnspan=4, sticky="w")
    for index in (2, 3, 4):
        frame.rowconfigure(index, weight=1)
    frame.columnconfigure(0, weight=1)
    details, source_ids = {}, {}
    selected = None
    selected_time = None
    plan = EncryptedPlanSession(model.backend, model._guard) if isinstance(model.backend, CipherReviewBackend) else None
    dialog = None

    def reset_details():
        nonlocal selected, selected_time
        selected = selected_time = None
        details.clear()
        source_ids.clear()
        decisions.delete(*decisions.get_children())
        sources.delete(*sources.get_children())

    def deny():
        model.clear()
        if plan is not None and model.closed:
            plan.close()
        if dialog is not None and dialog.winfo_exists():
            dialog.destroy()
        records.delete(*records.get_children())
        reset_details()
        next_button.config(state="disabled")
        status.set(tr("Revue indisponible pour cette session.", "Review unavailable for this session."))

    def show(rows):
        reset_details()
        records.delete(*records.get_children())
        for row in rows:
            records.insert("", "end", iid=str(row["oid"]), values=(row["kind"],row["identity"]))
        next_button.config(state="normal" if model.next_after is not None else "disabled")
        status.set(tr("Preuves rapportées, non attestées.", "Reported evidence, not attestation."))

    def run(event=None):
        try:
            show(model.search(tkterm.get(), tkfilter.get()))
        except Exception:
            deny()

    def more():
        try:
            show(model.more())
        except Exception:
            deny()

    def inspect(event):
        nonlocal selected, selected_time
        selection = records.selection()
        reset_details()
        if not selection:
            return
        try:
            selected, selected_time = int(selection[0]), clock()
            for i, row in enumerate(model.decisions(selected, selected_time)):
                iid = str(i)
                labels=tuple(INDEX_TOKENS.get(row[k],{}).get(language,row[k]) for k in ("why","action","verification"))
                details[iid] = (row["evidence"],labels)
                decisions.insert("", "end", iid=iid, values=(row["priority"],*labels))
        except Exception:
            deny()

    def linked(event):
        source_ids.clear()
        sources.delete(*sources.get_children())
        selection = decisions.selection()
        if not selection:
            return
        evidence, labels = details.get(selection[0], ([],()))
        if labels:
            status.set(" · ".join(labels))
        for i, source in enumerate(evidence):
            iid = str(i)
            source_ids[iid] = source["source"]
            sources.insert("", "end", iid=iid, values=(source["machine"],source["source"]))

    def verify(event):
        selected_source = sources.selection()
        if not selected_source or selected is None:
            return
        try:
            model.evidence(selected, selected_time, source_ids[selected_source[0]])
            status.set(tr("Source locale retrouvée et empreinte vérifiée ; provenance non attestée.",
                          "Local source found and digest verified; provenance not attested."))
        except Exception:
            deny()

    def follow_action():
        nonlocal dialog
        selection = records.selection()
        if not selection or plan is None:
            status.set(tr("Sélectionnez une observation.", "Select an observation."))
            return
        if dialog is not None and dialog.winfo_exists():
            dialog.lift()
            return
        try:
            oid = int(selection[0])
            if not any(row["oid"] == oid for row in model.rows):
                raise ValueError("selection no longer belongs to current page")
            scope = model._guard()
            rows = load_selected(model.backend, scope, oid, plan, language)
            dialog = open_action_dialog(frame, plan, rows, locale=language, clock=clock)
        except PermissionError:
            deny()
        except (ValueError, KeyError, TypeError):
            status.set(tr("Action non disponible pour ce relevé.", "Action unavailable for this observation."))

    def reopen_plan():
        nonlocal dialog
        if plan is None:
            return
        try:
            if dialog is not None and dialog.winfo_exists():
                dialog.lift()
                return
            rows = plan.actions()
            if not rows:
                status.set(tr("Aucun plan à reprendre.", "No plan to resume."))
                return
            dialog = open_action_dialog(frame, plan, rows, locale=language, clock=clock)
        except PermissionError:
            deny()

    watch_id = None

    def watch():
        nonlocal watch_id
        watch_id = None
        if not frame.winfo_exists():
            return
        try:
            model._guard()
        except PermissionError:
            deny()
            return
        watch_id = frame.after(500, watch)

    def stop_watch(event):
        nonlocal watch_id
        if event.widget is frame:
            if watch_id is not None:
                frame.after_cancel(watch_id)
                watch_id = None
            if plan is not None:
                plan.close()

    if plan is not None:
        ttk.Button(frame, text=tr("Suivre cette observation", "Follow this observation"),
                   command=follow_action).grid(row=6, column=0, columnspan=2, sticky="w")
        ttk.Button(frame, text=tr("Reprendre le plan", "Resume plan"),
                   command=reopen_plan).grid(row=6, column=2, columnspan=2, sticky="w")
    ttk.Button(frame, text=tr("Rechercher", "Search"), command=run).grid(row=0, column=2)
    next_button = ttk.Button(frame, text=tr("Suivant", "Next"), command=more, state="disabled")
    next_button.grid(row=0, column=3)
    query.bind("<Return>", run)
    records.bind("<<TreeviewSelect>>", inspect)
    decisions.bind("<<TreeviewSelect>>", linked)
    sources.bind("<Double-1>", verify)
    sources.bind("<Return>", verify)
    frame.bind("<Destroy>", stop_watch, add="+")
    watch_id = frame.after(500, watch)
    return frame
