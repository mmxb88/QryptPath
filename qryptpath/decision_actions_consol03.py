"""Authenticated session follow-up for exact, evidence-scoped recommendations."""
from collections.abc import Mapping
from dataclasses import asdict, dataclass, replace
from datetime import date, datetime, timedelta, timezone
from hashlib import sha256
import json
import re

_SHA = re.compile(r"[a-f0-9]{64}")
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
_KINDS = frozenset({"machine", "application", "service", "dependency"})
MAX_ACTIONS = 256


def _string(value, size=160, *, empty=False):
    if (type(value) is not str or len(value) > size or value != value.strip()
            or not value.isprintable() and value != "" or not empty and not value):
        raise ValueError("invalid bounded action text")
    return value


def _digest(value):
    if type(value) is not str or not _SHA.fullmatch(value):
        raise ValueError("invalid SHA-256 reference")
    return value


def _time(value):
    if type(value) is not str or not _STAMP.fullmatch(value):
        raise ValueError("expected UTC timestamp in seconds")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def _day(value):
    if value is None:
        return
    if type(value) is not str or date.fromisoformat(value).isoformat() != value:
        raise ValueError("expected ISO calendar date")


def _key(fields):
    return sha256(json.dumps(fields, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Target:
    fleet: str
    machine: str
    kind: str
    identity: str

    def __post_init__(self):
        for s in (self.fleet, self.machine, self.identity):
            _string(s)
        if type(self.kind) is not str or self.kind not in _KINDS:
            raise ValueError("unsupported target kind")
        if self.kind == "machine" and self.identity != self.machine:
            raise ValueError("machine target must match its scope")


@dataclass(frozen=True)
class Action:
    id: str
    target: Target
    recommendation: str
    rationale: str
    priority: int
    source_refs: tuple[str, ...] = ()
    owner: str = ""
    due: str | None = None
    depends_on: tuple[str, ...] = ()
    declared_at: str | None = None
    verification_ref: str | None = None
    verification_at: str | None = None
    verification_valid_until: str | None = None

    def payload_hash(self):
        """Bind verification to the exact revision and declaration, not just the stable ID."""
        doc = asdict(self)
        for k in ("verification_ref", "verification_at", "verification_valid_until"):
            del doc[k]
        return _key(doc)


class PlanSession:
    """Volatile on purpose; never writes storage, credentials or the active index.

    A trusted, independently authorized verifier is an explicit application
    dependency; the normal deployment has none. File presence, reported test
    provenance, an exact hash and an operator declaration are not attestation.
    """
    def __init__(self, current_grant, *, verifier=None):
        self._current = current_grant
        self._grant = None
        self._rows = {}
        self._verifier = verifier
        self._closed = False
        self._grant = self._check(first=True)

    def close(self):
        self._closed = True
        self._rows.clear()

    def _check(self, *, first=False, admin=False):
        from .desktop_review_04 import Grant, ROLES
        try:
            now = self._current()
            if (self._closed or type(now) is not Grant or now.role not in ROLES
                    or any(type(x) is not str or not x for x in (now.tenant, now.revision))
                    or (not first and now != self._grant)):
                raise ValueError("grant changed")
        except Exception:
            self.close()
            raise PermissionError("action session unavailable") from None
        if admin and now.role != "admin":
            raise PermissionError("admin confirmation required")
        return now

    def _get(self, action_id):
        _digest(action_id)
        try:
            return self._rows[action_id]
        except KeyError:
            raise ValueError("action is outside this session") from None

    def ensure(self, target, recommendation, rationale, priority, source_refs=()):
        """Register a trusted recommendation; not a scan or an attestation."""
        scope = self._check()
        if type(target) is not Target:
            raise ValueError("exact target required")
        _string(recommendation, 280)
        _string(rationale, 400)
        if type(source_refs) is not tuple or len(source_refs) > 30:
            raise ValueError("invalid bounded sources")
        refs = tuple(sorted({_digest(x) for x in source_refs}))
        if type(priority) is not int or not 1 <= priority <= 5:
            raise ValueError("priority must be between 1 and 5")
        action_id = _key([scope.tenant, asdict(target), recommendation])
        action = self._rows.get(action_id)
        if action is None:
            if len(self._rows) >= MAX_ACTIONS:
                raise ValueError("session action limit reached")
            action = Action(action_id, target, recommendation, rationale, priority, refs)
        elif action.source_refs != refs:
            action = replace(action, source_refs=refs, declared_at=None,
                             verification_ref=None, verification_at=None, verification_valid_until=None)
        self._check()
        self._rows[action_id] = action
        return action

    def get(self, action_id):
        self._check()
        return self._get(action_id)

    def actions(self):
        self._check()
        return tuple(self._rows.values())

    def update(self, action_id, *, owner, due, priority, rationale, depends_on, confirmed):
        self._check(admin=True)
        if confirmed is not True:
            raise PermissionError("explicit confirmation required")
        _string(owner, empty=True)
        _string(rationale, 400)
        _day(due)
        if type(priority) is not int or not 1 <= priority <= 5:
            raise ValueError("priority must be between 1 and 5")
        if type(depends_on) is not tuple or len(depends_on) > 20:
            raise ValueError("invalid bounded dependencies")
        deps = tuple(dict.fromkeys(_digest(x) for x in depends_on))
        unseen = list(deps)
        seen = set()
        while unseen:
            dep = unseen.pop()
            if dep == action_id:
                raise ValueError("circular action dependency")
            if dep not in seen:
                unseen.extend(self._get(dep).depends_on)
                seen.add(dep)
        old = self._get(action_id)
        row = replace(old, owner=owner, due=due, priority=priority, rationale=rationale, depends_on=deps)
        if row != old:
            row = replace(row, declared_at=None, verification_ref=None, verification_at=None,
                          verification_valid_until=None)
        self._check(admin=True)
        self._rows[action_id] = row
        return row

    def declare(self, action_id, *, at, confirmed):
        self._check(admin=True)
        _time(at)
        if confirmed is not True:
            raise PermissionError("explicit confirmation required")
        row = self._get(action_id)
        if row.declared_at is not None:
            return row
        row = replace(row, declared_at=at)
        self._check(admin=True)
        self._rows[action_id] = row
        return row

    def verify(self, action_id, digest, *, as_of, confirmed):
        scope = self._check(admin=True)
        _digest(digest)
        now = _time(as_of)
        row = self._get(action_id)
        if confirmed is not True or self._verifier is None or row.declared_at is None:
            raise PermissionError("independent verification is unavailable")
        if any(self.state(dep, as_of=as_of) != "verified" for dep in row.depends_on):
            raise ValueError("dependency lacks current verification")
        claim = self._verifier(scope, row, digest, as_of)
        if (not isinstance(claim, Mapping) or set(claim) != {"tenant", "action_id", "revision",
                 "digest", "verified_at", "valid_until"} or claim["tenant"] != scope.tenant
                or claim["action_id"] != row.id or claim["revision"] != row.payload_hash()
                or claim["digest"] != digest):
            raise ValueError("independent claim does not match this exact action")
        verified_at, expiry = _time(claim["verified_at"]), _time(claim["valid_until"])
        if not _time(row.declared_at) <= verified_at <= now < expiry <= verified_at + timedelta(days=7):
            raise ValueError("independent claim is missing or stale")
        result = replace(row, verification_ref=digest, verification_at=claim["verified_at"],
                         verification_valid_until=claim["valid_until"])
        self._check(admin=True)
        if self._get(action_id) != row:
            raise ValueError("action changed during verification")
        self._rows[action_id] = result
        return result

    def state(self, action_id, *, as_of):
        self._check()
        now = _time(as_of)
        row = self._get(action_id)
        if row.declared_at is None:
            return "planned"
        pending = [row]
        seen = set()
        while pending:
            dependency = pending.pop()
            if dependency.id in seen:
                continue
            if (dependency.verification_ref is None
                    or not _time(dependency.verification_at) <= now < _time(dependency.verification_valid_until)):
                return "declared"
            seen.add(dependency.id)
            pending.extend(self._get(d) for d in dependency.depends_on)
        return "verified"


def observation_actions(row):
    """Conservative proposals where the indexed observation actually names a target.

    Does not infer that a file, mapping, configured asset or lab capture is
    used in production. Specifically, an SBOM package is not an application,
    and a process map is not proof of an active service dependency.
    """
    if type(row) is not dict:
        raise ValueError("indexed observation required")
    fleet, machine, ident, kind = (row[k] for k in ("fleet", "machine", "identity", "kind"))
    base = ((Target(fleet, machine, "machine", machine), "VERIFY_MACHINE", 3),)
    if kind in ("tls", "tls-lab-report"):
        return base + ((Target(fleet, machine, "service", ident), "VERIFY_SERVICE", 2),)
    if kind == "mapping":
        app, sep, lib = ident.partition(":")
        if not sep or not app or not lib:
            raise ValueError("process map is incomplete")
        return base + ((Target(fleet, machine, "application", app), "VERIFY_APPLICATION", 2),
                       (Target(fleet, machine, "dependency", ident), "VERIFY_DEPENDENCY", 2))
    if kind == "application-unavailable":
        return base + ((Target(fleet, machine, "application", ident), "VERIFY_APPLICATION", 2),)
    return base


TEXT = {
    "fr": {
        "VERIFY_MACHINE": ("Confirmer le périmètre de la machine", "Un relevé ne couvre pas tous les services de la machine."),
        "VERIFY_SERVICE": ("Vérifier l’usage cryptographique du service", "Le service est déclaré dans une observation ; son exploitation réelle reste à établir."),
        "VERIFY_APPLICATION": ("Vérifier l’application sur cette machine", "Les composants signalés ou absents n’attestent pas l’exécution réelle de l’application."),
        "VERIFY_DEPENDENCY": ("Vérifier le lien application–bibliothèque", "Une bibliothèque mappée ne prouve pas son utilisation par une opération cryptographique."),
        "machine": "Machine", "service": "Service", "application": "Application", "dependency": "Dépendance",
        "planned": "Planifiée", "declared": "Déclarée terminée, non vérifiée", "verified": "Vérifiée",
    },
    "en": {
        "VERIFY_MACHINE": ("Confirm the machine scope", "An observation does not cover every service on a machine."),
        "VERIFY_SERVICE": ("Verify the service’s cryptographic use", "The service is reported in an observation; actual deployment is not established."),
        "VERIFY_APPLICATION": ("Verify the application on this machine", "Reported or absent components do not attest to actual application execution."),
        "VERIFY_DEPENDENCY": ("Verify the application–library link", "A mapped library does not prove use by a cryptographic operation."),
        "machine": "Machine", "service": "Service", "application": "Application", "dependency": "Dependency",
        "planned": "Planned", "declared": "Declared complete, not verified", "verified": "Verified",
    },
}


def load_selected(backend, scope, observation_id, plan, language):
    """Re-read one selected encrypted row. Never trust IDs typed into a GUI."""
    from .desktop_cipher_backend_04 import CipherReviewBackend
    if (not isinstance(backend, CipherReviewBackend) or backend.encrypted() is not True
            or type(observation_id) is not int or observation_id < 1 or language not in TEXT
            or backend.scope() != scope or plan._check() != scope):
        raise PermissionError("exact encrypted review scope required")
    cursor = backend.index.db.execute(
        "SELECT o.fleet,o.machine,o.kind,o.identity,"
        "(SELECT group_concat(digest,',') FROM (SELECT digest FROM provenance "
        "WHERE oid=o.oid ORDER BY digest LIMIT 30)) "
        "FROM observation AS o WHERE o.oid=? LIMIT 1", (observation_id,))
    try:
        raw = cursor.fetchone()
    finally:
        cursor.close()
    if raw is None:
        raise ValueError("selected observation unavailable")
    row = dict(zip(("fleet", "machine", "kind", "identity"), raw[:4], strict=True))
    refs = tuple(raw[4].split(",")) if raw[4] else ()
    if backend.scope() != scope:
        raise PermissionError("review scope changed")
    return tuple(plan.ensure(target, code, TEXT["en"][code][1], priority, refs)
                 for target, code, priority in observation_actions(row))


def open_action_dialog(parent, plan, selected, *, locale, clock):
    """Keyboard-operable action editor over a revocable session, no writes."""
    import tkinter as tk
    from tkinter import messagebox, ttk
    labels = TEXT[locale]
    tr = (lambda fr, en: fr if locale == "fr" else en)
    if not selected:
        return None
    window = tk.Toplevel(parent)
    window.title(tr("Suivi des actions", "Follow-up actions"))
    window.transient(parent.winfo_toplevel())
    frame = ttk.Frame(window, padding=8)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(1, weight=1)
    mode = plan._check().role
    choice = ttk.Combobox(frame, state="readonly", width=55, values=[
        f'{labels[row.target.kind]} : {row.target.identity} · {labels[row.recommendation][0]}'
        for row in selected])
    ttk.Label(frame, text=tr("Action ciblée", "Targeted action")).grid(row=0, column=0, sticky="w")
    choice.grid(row=0, column=1, columnspan=2, sticky="ew")
    state = tk.StringVar(frame)
    context = tk.StringVar(frame)
    ttk.Label(frame, textvariable=context, wraplength=500).grid(row=1, column=0, columnspan=3, sticky="w")
    persisted = hasattr(plan, "_saved")
    ttl = (tr("Les modifications confirmées sont enregistrées dans l’index chiffré.",
              "Confirmed changes are saved in the encrypted index.") if persisted else
           tr("Suivi de cette session seulement ; rien n’est enregistré.", "Session only; nothing is saved."))
    ttk.Label(frame, text=ttl, wraplength=500).grid(row=2, column=0, columnspan=3, sticky="w")
    vals = {}
    for i, (key, label) in enumerate((
        ("owner", tr("Responsable", "Owner")), ("due", tr("Échéance AAAA-MM-JJ", "Due YYYY-MM-DD")),
        ("priority", tr("Priorité 1–5", "Priority 1–5")), ("rationale", tr("Justification", "Rationale")),
        ("deps", tr("Dépendances (indices)", "Dependencies (numbers)")),
    ), 3):
        vals[key] = tk.StringVar(frame)
        ttk.Label(frame, text=label).grid(row=i, column=0, sticky="w")
        ttk.Entry(frame, textvariable=vals[key], state="normal" if mode=="admin" else "readonly").grid(
            row=i, column=1, columnspan=2, sticky="ew")

    choices = plan.actions()
    listing = tk.Listbox(frame, height=min(5, len(choices)), exportselection=False)
    for i, row in enumerate(choices, 1):
        listing.insert("end", f'{i}. {row.target.identity} · {labels[row.recommendation][0]}')
    listing.grid(row=8, column=0, columnspan=3, sticky="ew")
    ttk.Label(frame, textvariable=state, wraplength=500).grid(row=9, column=0, columnspan=3, sticky="w")

    def current():
        return plan.get(selected[choice.current()].id)

    def show(event=None):
        row = current()
        for k, value in (("owner",row.owner),("due",row.due or ""),("priority",str(row.priority)),
                         ("rationale", labels[row.recommendation][1] if locale == "fr" and
                          row.rationale == TEXT["en"][row.recommendation][1] else row.rationale)):
            vals[k].set(value)
        vals["deps"].set(",".join(str(i) for i,x in enumerate(choices,1) if x.id in row.depends_on))
        context.set(f'{row.target.fleet} / {row.target.machine} · ' +
                    tr(f"{len(row.source_refs)} source(s) rapportée(s), non attestée(s).",
                       f"{len(row.source_refs)} reported source(s), not attested."))
        state.set(labels[plan.state(row.id, as_of=clock())])

    def act(declare=False):
        try:
            row = current()
            choice_id = row.id
            title = tr("Confirmer", "Confirm")
            prompt = tr("Déclarer terminée sans preuve indépendante ?", "Declare complete without independent evidence?") if declare else ttl
            if not messagebox.askyesno(title, prompt, parent=window):
                return
            if declare:
                plan.declare(choice_id, at=clock(), confirmed=True)
            else:
                raw = vals["deps"].get().strip()
                positions = [int(x.strip()) for x in raw.split(",")] if raw else []
                if any(not 1 <= x <= len(choices) for x in positions):
                    raise ValueError("unlisted dependent action")
                rationale = vals["rationale"].get()
                if rationale == labels[row.recommendation][1]:
                    rationale = TEXT["en"][row.recommendation][1]
                plan.update(choice_id, owner=vals["owner"].get(), due=vals["due"].get() or None,
                    priority=int(vals["priority"].get()), rationale=rationale,
                    depends_on=tuple(choices[x-1].id for x in positions), confirmed=True)
            show()
        except PermissionError:
            window.destroy()
        except (ValueError, TypeError, KeyError, IndexError, OverflowError):
            state.set(tr("La saisie n’a pas été acceptée.", "The input was not accepted."))

    if mode == "admin":
        ttk.Button(frame, text=tr("Appliquer", "Apply"), command=act).grid(row=10,column=0)
        ttk.Button(frame, text=tr("Déclarer terminée", "Declare complete"),
                   command=lambda:act(True)).grid(row=10,column=1)
    ttk.Button(frame,text=tr("Fermer", "Close"),command=window.destroy).grid(row=10,column=2)
    tick = None
    def guard():
        nonlocal tick
        tick = None
        try:
            plan._check()
        except PermissionError:
            window.destroy()
            return
        tick = window.after(500, guard)
    def cleanup(event):
        if event.widget is window and tick is not None:
            window.after_cancel(tick)
    window.bind("<Destroy>", cleanup, add="+")
    window.bind("<Escape>", lambda event: window.destroy())
    choice.bind("<<ComboboxSelected>>", show)
    choice.current(0)
    show()
    choice.focus_set()
    tick = window.after(500, guard)
    return window
