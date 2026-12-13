"""Opt-in read-only local inventory view; no index mutation or export."""
import re
from queue import Empty, SimpleQueue
from threading import Event, Thread

from .desktop_review_04 import Grant, ROLES
from .desktop_windows_review_05 import WindowsRevocableReview
from .local_crypto_plan_ux02 import proposals

LABEL = {
    "fr": dict(
        title="QryptPath | Analyse locale", bound="Lecture seule : Windows CurrentUser CA et LocalMachine Root ; sept fichiers système connus ; nombre d’entrées de désinstallation utilisateur et machine ; modules cryptographiques connus chargés dans QryptPath ; réglage Windows FIPS. Aucun nom d’application, autre processus, réseau, changement ni remédiation.",
        consent="Autoriser la lecture locale", analyze="Analyser", understand="Comprendre", plan="Planifier",
        cancel="Annuler", report="Voir le rapport", language="English", ready="Prêt. Autorisez la lecture, puis choisissez Analyser.",
        armed="Lecture autorisée pour cette session. L’analyse n’a pas encore démarré.",
        running="Analyse locale en cours", cancelling="Annulation demandée. Les résultats en cours seront écartés.",
        cancelled="Analyse annulée. Aucun résultat de cet essai n’a été affiché.",
        denied="Session indisponible ou révoquée. Les résultats ont été effacés.",
        error="Analyse interrompue. Réessayez sans modifier les permissions.",
        done="Analyse terminée. Consultez l’essentiel, les actions ou le rapport.",
        observed="Observé", unknown="Inconnu", missing="Manquant", unsupported="Non pris en charge", refused="Refusé",
        why="Importance : la présence d’un certificat ou d’une bibliothèque ne démontre ni son usage ni l’état de la migration.",
        problem="Problème : cet inventaire ne prouve pas quelles protections sont réellement utilisées.",
        action="Action : examinez les observations non confirmées en premier. Demandez une preuve native autorisée si nécessaire.",
        verify="Vérification : comparez la provenance et distinguez une présence locale d’un usage attesté.",
        estimate="Estimation : aucun coût, délai ou niveau de risque déduit de cet inventaire.",
        gap="Une absence ou un refus de lecture ne prouve pas l’absence de cryptographie.",
        readme="Rapport en mémoire, sans export. Aucun changement n’a été appliqué.",
        examples="Exemples de métadonnées (limités)", estimate_note="Les totaux comptent les observations par source, pas des actifs uniques.",
        no_plan="Aucune action n’est déduite de ce relevé ; vérifiez son périmètre.",
        issue_label="Problème", reason_label="Importance", action_label="Action", verify_label="Vérification",
        keyboard="Clavier : Tab ou Maj+Tab pour naviguer, Entrée ou Espace pour choisir, Échap pour annuler.",
        next_step="Prochaine étape : ouvrez Planifier pour voir les vérifications proposées.",
        heading="Ordre conseillé : contrôles proposés, jamais exécutés automatiquement.",
        caution="Une entrée de désinstallation ou un fichier présent ne prouve pas son usage. Un module chargé ne prouve pas qu’un algorithme a été utilisé.",
        fips="Réglage Windows FIPS (ne prouve pas la conformité)",
        enabled="activé", disabled="désactivé", acquired_loaded="Chargé dans QryptPath",
        machine_entries="Entrées de désinstallation machine", user_entries="Entrées de désinstallation utilisateur",
        windows_installed_apps="Registres de désinstallation utilisateur et machine",
        qryptpath_process_modules="Modules chargés dans le processus QryptPath",
        windows_runtime_configuration="Configuration Windows FIPS",
        applications="Registre local des applications", loaded_libraries="Modules chargés dans QryptPath",
        configuration="Configuration système autorisée",
        sources="Périmètres examinés", current_user_ca="Autorités intermédiaires de l’utilisateur", local_machine_root="Racines de confiance de la machine", windows_system_files="Fichiers système Windows prédéfinis", certificate="Certificats", certificates="Certificats",
        packages="Paquets", libraries="Bibliothèques", processes="Processus", start="Démarrage",
        complete="Finalisation", finish="Finalisation", finished="Finalisation", inventory="Inventaire", progress="Progression"),
    "en": dict(
        title="QryptPath | Local analysis", bound="Read-only: Windows CurrentUser CA and LocalMachine Root; seven known system files; user and machine uninstall-entry counts; known cryptographic modules loaded in QryptPath; Windows FIPS setting. No app names, other processes, network access, changes, or remediation.",
        consent="Authorize local reading", analyze="Analyze", understand="Understand", plan="Plan",
        cancel="Cancel", report="View report", language="Français", ready="Ready. Authorize local reading, then choose Analyze.",
        armed="Reading authorized for this session. Analysis has not started.",
        running="Local analysis in progress", cancelling="Cancellation requested. Pending results will be discarded.",
        cancelled="Analysis cancelled. Results from this attempt were not displayed.",
        denied="Session unavailable or revoked. Results cleared.",
        error="Analysis stopped. Retry without changing permissions.",
        done="Analysis complete. Review the essentials, actions, or report.",
        observed="Observed", unknown="Unknown", missing="Missing", unsupported="Not supported", refused="Refused",
        why="Importance: finding a certificate or library does not prove its use or migration status.",
        problem="Problem: this inventory does not prove which protections are actively in use.",
        action="Action: review unconfirmed observations first. Obtain authorized native evidence if needed.",
        verify="Verification: check provenance and distinguish local presence from verified use.",
        estimate="Estimate: this inventory does not estimate cost, time, or risk.",
        gap="A missing result or denied read does not prove absence of cryptography.",
        readme="In-memory report, no export. No changes were applied.",
        examples="Metadata examples (limited)", estimate_note="Totals count source observations, not unique assets.",
        no_plan="This inventory does not support any action. Check its scope.",
        issue_label="Problem", reason_label="Importance", action_label="Action", verify_label="Verification",
        keyboard="Keyboard: Tab or Shift+Tab to move, Enter or Space to choose, Escape to cancel.",
        next_step="Next step: open Plan to review the suggested checks.",
        heading="Suggested order: these checks are never run automatically.",
        caution="An uninstall entry or file does not prove use. A loaded module does not prove an algorithm was used.",
        fips="Windows FIPS setting (does not prove compliance)",
        enabled="enabled", disabled="disabled", acquired_loaded="Loaded in QryptPath",
        machine_entries="Machine uninstall entries", user_entries="User uninstall entries",
        windows_installed_apps="User and machine uninstall registries",
        qryptpath_process_modules="Modules loaded in the QryptPath process",
        windows_runtime_configuration="Windows FIPS configuration",
        applications="Local application registry", loaded_libraries="Modules loaded in QryptPath",
        configuration="Authorized system configuration",
        sources="Scopes reviewed", current_user_ca="Current user intermediate authorities", local_machine_root="Local machine trust roots", windows_system_files="Predefined Windows system files", certificate="Certificates", certificates="Certificates",
        packages="Packages", libraries="Libraries", processes="Processes", start="Starting",
        complete="Finalizing", finish="Finalizing", finished="Finalizing", inventory="Inventory", progress="Progress"),
}
STATES = ("observed", "unknown", "missing", "unsupported", "refused")
STAGES = frozenset(("certificates", "certificate", "packages", "libraries", "processes", "start",
                    "complete", "finish", "finished", "inventory",
                    "applications", "loaded_libraries", "configuration"))
SCOPES = frozenset(("current_user_ca", "local_machine_root", "windows_system_files",
                    "windows_installed_apps", "qryptpath_process_modules", "windows_runtime_configuration"))
_DLL = frozenset(("bcrypt.dll", "ncrypt.dll", "crypt32.dll", "cryptbase.dll", "bcryptprimitives.dll", "schannel.dll", "rsaenh.dll"))
_ALGORITHM = frozenset(("RSA", "RSA-PSS", "EC", "Ed25519", "Ed448", "RSA-SHA256", "RSA-SHA384",
                        "RSA-SHA512", "ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512", "ML-DSA-44",
                        "ML-DSA-65", "ML-DSA-87", "?"))


def _summary(document):
    if type(document) is not dict or type(document.get("summary")) is not dict:
        raise ValueError("invalid inventory result")
    counts = {}
    for key in STATES:
        count = document["summary"].get(key)
        if type(count) is not int or not 0 <= count <= 100_000_000:
            raise ValueError("invalid inventory count")
        counts[key] = count
    return counts


def _scopes(document):
    coverage = document.get("coverage")
    coverage = coverage if type(coverage) is list else ()
    compact = []
    for item in coverage[:30]:
        if type(item) is not dict:
            continue
        key, status = item.get("scope"), item.get("status")
        if type(key) is str and type(status) is str and key in SCOPES and status in STATES:
            if (key, status) not in compact:
                compact.append((key, status))
    return tuple(compact)


def _examples(document):
    rows = document.get("observations")
    if type(rows) is not list:
        return ()
    items = []
    for row in rows[:80]:
        if type(row) is not dict:
            continue
        kind, label = row.get("kind"), row.get("label")
        if type(label) is not str:
            continue
        if kind == "library" and label in _DLL:
            ver = row.get("version")
            item = f"{label} {ver}" if type(ver) is str and re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8}){3}", ver) else label
        elif kind == "certificate":
            left, sep, right = label.partition(" / ")
            if not sep or left not in _ALGORITHM or right not in _ALGORITHM:
                continue
            item = label
        else:
            continue
        if item not in items:
            items.append(item)
        if len(items) >= 12:
            break
    return tuple(items)


def _extra_observations(document):
    """Bounded typed projection; no application names, PIDs, paths, nor raw text."""
    rows = document.get("observations")
    found = {}
    if type(rows) is list:
        for row in rows[:160]:
            if type(row) is not dict or row.get("status") != "observed":
                continue
            key = (row.get("kind"), row.get("scope"))
            label = row.get("label")
            if type(label) is not str:
                continue
            if key == ("application", "windows_installed_apps"):
                group = {"machine_uninstall_entries": "machine_entries",
                         "user_uninstall_entries": "user_entries"}.get(label)
                count = row.get("count")
                if group and type(count) is int and 0 <= count <= 100_000:
                    found.setdefault((group, ""), count)
            elif key == ("loaded_library", "qryptpath_process_modules") and label in _DLL:
                found.setdefault(("acquired_loaded", label), None)
            elif key == ("configuration", "windows_runtime_configuration") and label == "windows_fips_policy":
                value = row.get("value")
                if value in ("enabled", "disabled"):
                    found.setdefault(("fips", ""), value)
    return tuple((group, detail, value) for (group, detail), value in found.items())[:10]


def attach_guided_windows_local(parent, index, current_grant, *, language="fr"):
    """Application-provided trusted session and existing Windows encrypted index."""
    backend = WindowsRevocableReview(index, current_grant)
    try:
        return _attach(parent, backend.scope, backend.close, language=language)
    except BaseException:
        backend.close()
        raise


def attach_guided_local(parent, *, current_grant, language="fr"):
    """Standalone index-free local inventory view inside an authenticated Desktop."""
    return _attach(parent, current_grant, lambda: None, language=language)


def _attach(parent, current_grant, close_scope, *, language):
    import tkinter as tk
    from tkinter import ttk
    from . import local_crypto_inventory_ux02 as collector

    if language not in LABEL or not callable(current_grant):
        raise ValueError("invalid language or session source")
    first = current_grant()
    if (type(first) is not Grant or first.role not in ROLES or
            any(type(x) is not str or not x for x in (first.tenant, first.revision))):
        raise PermissionError("authenticated Desktop grant required")

    frame = ttk.Frame(parent, padding=12)
    frame.columnconfigure(0, weight=1, uniform="control")
    frame.columnconfigure(1, weight=1, uniform="control")
    frame.columnconfigure(2, weight=1, uniform="control")
    frame.rowconfigure(7, weight=1)
    textvar = tk.StringVar(frame)
    phase, locale = "ready", language
    approved, closed, destroyed = False, False, False
    token, queue, counts, details, timer, stage = None, None, None, None, None, None
    view = "understand"

    def tr(key):
        return LABEL[locale][key]

    def display(value):
        out.configure(state="normal")
        out.delete("1.0", "end")
        if value:
            out.insert("1.0", value)
        out.configure(state="disabled")

    def render():
        if counts is None:
            display("")
            return
        coverage, examples, plans, extra = details
        parts = [tr(view), "", *(f'{tr(k)} : {counts[k]}' for k in STATES), "",
                 tr("estimate_note"), tr("gap"), tr("caution")]
        if view == "understand":
            parts.extend(("", tr("next_step")))
        if view in ("plan", "report"):
            parts.extend(("", tr("heading")))
            if plans[locale]:
                for row in plans[locale]:
                    parts.extend(("", f'{row["priority"]}. {row["title"]}'))
                    for label, field in (("issue_label", "problem"), ("reason_label", "importance"),
                                         ("action_label", "action"), ("verify_label", "verification")):
                        parts.append(f'{tr(label)} : {row[field]}')
            else:
                parts.extend(("", tr("no_plan")))
            parts.extend(("", tr("estimate")))
        if view == "report":
            parts.extend(("", tr("readme")))
            if coverage:
                parts.extend(("", tr("sources"), *(f"• {tr(k)} : {tr(s)}" for k, s in coverage)))
            if examples or extra:
                parts.extend(("", tr("examples"), *examples))
                for group, detail, value in extra:
                    if group == "fips":
                        value = tr(value)
                    parts.append(f"• {tr(group)} : {detail if value is None else value}")
        display("\n".join(parts))

    def redraw():
        p = tr(phase)
        if phase == "running" and stage in STAGES:
            p += " : " + tr(stage)
        textvar.set(p)
        title.configure(text=tr("title"))
        bound.configure(text=tr("bound"))
        help_keys.configure(text=tr("keyboard"))
        for key, w in controls.items():
            label_key = "consent" if key == "authorize" else key
            w.configure(text=tr(label_key))
        enabled = ("language",)
        if not closed:
            if not approved:
                enabled += ("authorize",)
            elif token is not None:
                if phase != "cancelling":
                    enabled += ("cancel",)
            else:
                enabled += ("analyze",)
                if counts is not None:
                    enabled += ("report", "understand", "plan")
        for key, w in controls.items():
            w.configure(state="normal" if key in enabled else "disabled", takefocus=key in enabled)
        render()

    def revoke():
        nonlocal closed, phase, counts, details, approved
        if not closed:
            closed, approved, counts, details, phase = True, False, None, None, "denied"
            if token is not None:
                token.set()
            progress.stop()
            try:
                close_scope()
            except Exception:
                pass  # Nothing will be revealed again by this view.
            redraw()

    def valid():
        if closed or destroyed:
            return False
        try:
            current = current_grant()
            if type(current) is not Grant or current != first:
                raise PermissionError
        except Exception:
            revoke()
            return False
        return True

    def authorize():
        nonlocal approved, phase
        if token is None and valid():
            approved, phase = True, "armed"
            redraw()
            controls["analyze"].focus_set()

    def worker(cancel_event, channel):
        def step(value):
            # Never return raw source/host text from the worker to the UI.
            channel.put(("stage", value if isinstance(value, str) and value in STAGES else None))
        try:
            doc = collector.collect_local(authorized=True, extended=True, cancel=cancel_event, progress=step)
            plans = {lang: proposals(doc, language=lang)[:8] for lang in LABEL}
            channel.put(("done", (_summary(doc), (_scopes(doc), _examples(doc), plans, _extra_observations(doc)))))
        except collector.InventoryCancelled:
            channel.put(("cancelled", None))
        except Exception:
            channel.put(("error", None))

    def analyze():
        nonlocal token, queue, counts, details, phase, stage, view
        if token is not None or not approved or not valid():
            return
        token, queue = Event(), SimpleQueue()
        counts, details, view = None, None, "understand"
        phase, stage = "running", None
        progress.start(70)
        redraw()
        controls["cancel"].focus_set()
        try:
            Thread(target=worker, args=(token, queue), daemon=True, name="qryptpath-read-only-inventory").start()
        except (RuntimeError, OSError):
            token, queue, phase = None, None, "error"
            progress.stop()
            redraw()

    def cancel():
        nonlocal phase, counts, details
        if token is not None and valid():
            token.set()
            phase, counts, details = "cancelling", None, None
            redraw()

    def pick(mode):
        nonlocal view
        if counts is not None and valid():
            view = mode
            render()
            out.focus_set()

    def language_click():
        nonlocal locale
        if not closed:
            valid()
        locale = "en" if locale == "fr" else "fr"
        redraw()

    def poll():
        nonlocal timer, token, queue, counts, details, phase, stage
        if destroyed:
            return
        live = valid()
        if queue is not None:
            for _ in range(32):
                try:
                    kind, value = queue.get_nowait()
                except Empty:
                    break
                if kind == "stage":
                    if live and phase == "running" and stage != value:
                        stage = value
                        redraw()
                    continue
                was_cancelled = token.is_set()
                token, queue = None, None
                progress.stop()
                if live and valid():
                    phase = ("cancelled" if was_cancelled or kind == "cancelled" else
                             ("done" if kind == "done" else "error"))
                    counts, details = value if phase == "done" else (None, None)
                    redraw()
                    controls["report" if counts is not None else "analyze"].focus_set()
                break
        if not closed or queue is not None:
            timer = frame.after(70, poll)

    def dispose(event):
        nonlocal destroyed
        if event.widget is not frame:
            return
        destroyed = True
        if token is not None:
            token.set()
        if timer is not None:
            frame.after_cancel(timer)
        if not closed:
            try:
                close_scope()
            except Exception:
                pass

    title = ttk.Label(frame, name="title")
    title.grid(row=0, column=0, columnspan=2, sticky="w")
    bound = ttk.Label(frame, name="bound", wraplength=660)
    bound.grid(row=1, column=0, columnspan=3, padx=3, pady=(5, 7), sticky="w")
    def escape(_):
        cancel()
        return "break"

    def next_focus(event):
        next_widget = event.widget.tk_focusNext()
        if next_widget is not None:
            next_widget.focus_set()
        return "break"

    def prev_focus(event):
        prev_widget = event.widget.tk_focusPrev()
        if prev_widget is not None:
            prev_widget.focus_set()
        return "break"

    controls = {}
    for key, row, col, command in (
        ("language", 0, 2, language_click), ("authorize", 2, 0, authorize),
        ("analyze", 2, 1, analyze), ("cancel", 2, 2, cancel),
        ("understand", 3, 0, lambda: pick("understand")),
        ("plan", 3, 1, lambda: pick("plan")), ("report", 3, 2, lambda: pick("report")),
    ):
        button = ttk.Button(frame, name=key, command=command, takefocus=True)
        button.grid(row=row, column=col, padx=3, pady=3, sticky="ew")
        def activate(_, w=button):
            w.invoke()
            return "break"
        for sequence in ("<Return>", "<KP_Enter>", "<space>"):
            button.bind(sequence, activate)
        button.bind("<Escape>", escape)
        button.bind("<Tab>", next_focus)
        button.bind("<Shift-Tab>", prev_focus)
        button.bind("<ISO_Left_Tab>", prev_focus)
        controls[key] = button
    progress = ttk.Progressbar(frame, name="progress", mode="indeterminate", takefocus=False)
    progress.grid(row=4, column=0, columnspan=3, padx=3, pady=(5, 2), sticky="ew")
    status = ttk.Label(frame, name="status", textvariable=textvar, wraplength=660)
    status.grid(row=5, column=0, columnspan=3, padx=3, pady=(2, 5), sticky="w")
    help_keys = ttk.Label(frame, name="help_keys", wraplength=660)
    help_keys.grid(row=6, column=0, columnspan=3, padx=3, sticky="w")
    out = tk.Text(frame, name="result", height=12, width=48, wrap="word", state="disabled", takefocus=1)
    out.grid(row=7, column=0, columnspan=3, padx=3, sticky="nsew")
    scroll = ttk.Scrollbar(frame, command=out.yview, takefocus=False)
    scroll.grid(row=7, column=3, sticky="ns")
    out.configure(yscrollcommand=scroll.set)
    out.bind("<Escape>", escape)
    out.bind("<Tab>", next_focus)
    out.bind("<Shift-Tab>", prev_focus)
    out.bind("<ISO_Left_Tab>", prev_focus)

    def reflow(event):
        if event.widget is frame:
            width = max(150, event.width - 32)
            bound.configure(wraplength=width)
            status.configure(wraplength=width)
            help_keys.configure(wraplength=width)
    frame.bind("<Configure>", reflow)
    frame.bind("<Escape>", escape)
    frame.bind("<Destroy>", dispose)
    redraw()
    controls["authorize"].focus_set()
    timer = frame.after(70, poll)
    return frame
