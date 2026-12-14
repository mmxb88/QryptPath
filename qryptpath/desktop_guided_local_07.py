"""Guided read-only inventory; separately confirmed history and private HTML export."""
import re
from queue import Empty, SimpleQueue
from threading import Event, Thread

from .desktop_review_04 import Grant, ROLES
from .windows_guided_recovery_ux06 import WindowsRecoveryRuntime, recover
from .windows_guided_report_export_ux05 import GeneratedReport, prepare_report_path, publish_private_html
from .guided_report_pdf_consol02 import pdf_available
from .windows_guided_report_pdf_consol02 import GeneratedPdfReport, prepare_pdf_path, publish_private_pdf
from .desktop_windows_review_05 import WindowsRevocableReview
from .local_crypto_plan_ux02 import proposals

LABEL = {
    "fr": dict(
        follow_up="Actions ciblées", recovery="Sauvegarde et reprise", backup_copy="Sauvegarder", verify_copy="Vérifier la copie",
        restore_copy="Restaurer une copie", confirm_recovery="Confirmer l’action", discard_recovery="Annuler",
        recovery_intro="Reprise locale, réservée au même compte Windows. Une restauration crée une nouvelle copie chiffrée, sans remplacer votre index actif.",
        recovery_locked="Reprise sur une autre machine : non disponible.",
        recovery_limit="Ce parcours de laboratoire traite uniquement les petits index (jusqu’à 16 Mio).",
        recovery_choose="Choisissez une action. Rien ne se fait automatiquement.",
        recovery_prompt="Confirmez l’action pour le profil Windows actuel. Votre index actif ne sera pas remplacé.",
        recovery_backup_done="Copie chiffrée créée et vérifiée. Index actif inchangé.",
        recovery_verify_done="Intégrité de la copie chiffrée vérifiée. Index actif inchangé.",
        recovery_restore_done="Nouvelle copie chiffrée restaurée et vérifiée. Index actif inchangé.",
        recovery_error="Action non confirmée. L’index actif n’a pas été remplacé. Vérifiez les copies privées avant de réessayer.",
        close_recovery="Fermer la reprise", recovery_source="Source", recovery_destination="Nouvelle copie",
        export="Exporter en HTML", confirm_export="Confirmer l’export HTML", discard_export="Annuler l’export",
        export_pdf="Exporter en PDF", confirm_pdf="Confirmer l’export PDF",
        pdf_prompt="Aperçu du contenu ci-dessus. Ce PDF sera écrit en clair dans le dossier Windows privé indiqué, sans ouverture ni partage.",
        pdf_done="Rapport PDF enregistré dans le dossier privé. Aucun fichier n’a été ouvert ni partagé.",
        export_technical="Inclure l’annexe technique (facultatif)",
        export_prompt="Ce rapport HTML sera écrit en clair dans ce dossier Windows privé. Il ne sera ni ouvert ni partagé. Vérifiez la destination :",
        export_done="Rapport HTML enregistré dans le dossier privé. Aucun fichier n’a été ouvert ni partagé.",
        export_error="L’export n’a pas été confirmé. Vérifiez le dossier privé avant de réessayer.",
        save="Enregistrer le bilan", history="Historique",
        history_policy="Conservation des bilans", history_entry="Bilan antérieur",
        history_latest_only="La comparaison porte sur les deux derniers bilans.",
        history_choose="Combien de bilans garder dans cet espace chiffré (2 à 24) ?",
        history_confirm="Garder les {keep} derniers bilans ? En cas de réduction, les plus anciens ne seront plus visibles dans cet historique.",
        confirm_save="Confirmer", discard_save="Ne pas enregistrer",
        consent_save="Enregistrer la date et les totaux par source dans l’index chiffré de cette organisation ? Aucun détail d’actif ni export.",
        persisted="Bilan enregistré dans l’index chiffré de cette organisation.",
        previous="Précédent", latest="Dernier", no_history="Aucun bilan enregistré.",
        one_history="Un seul bilan enregistré : aucune comparaison pour l’instant.",
        no_counts="Inconnu", no_known_change="Inchangé", increased="Hausse",
        decreased="Baisse", unchanged="Inchangé", change_unknown="Comparaison non établie",
        history_note="Ces écarts décrivent la couverture du relevé. Ils ne mesurent pas la sécurité ni l’avancement d’une migration.",
        save_error="L’enregistrement n’a pas été confirmé. Vérifiez l’historique avant de réessayer.",
        history_error="L’historique chiffré n’est pas disponible pour cette session.",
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
        follow_up="Targeted actions", recovery="Backup and recovery", backup_copy="Create backup", verify_copy="Verify copy",
        restore_copy="Restore a copy", confirm_recovery="Confirm action", discard_recovery="Cancel",
        recovery_intro="Local recovery for the same Windows account only. Restore creates a new encrypted copy without replacing your active index.",
        recovery_locked="Recovery on another machine is unavailable.",
        recovery_limit="This laboratory workflow supports small indexes only (up to 16 MiB).",
        recovery_choose="Choose an action. Nothing runs automatically.",
        recovery_prompt="Confirm the action for the current Windows profile. Your active index will not be replaced.",
        recovery_backup_done="Encrypted backup created and verified. Active index unchanged.",
        recovery_verify_done="Encrypted copy integrity verified. Active index unchanged.",
        recovery_restore_done="New encrypted copy restored and verified. Active index unchanged.",
        recovery_error="Action not confirmed. The active index was not replaced. Check private copies before retrying.",
        close_recovery="Close recovery", recovery_source="Source", recovery_destination="New copy",
        export="Export HTML", confirm_export="Confirm HTML export", discard_export="Cancel export",
        export_pdf="Export PDF", confirm_pdf="Confirm PDF export",
        pdf_prompt="Content preview above. This PDF will be written as plaintext in the private Windows folder shown, without being opened or shared.",
        pdf_done="PDF report saved in the private folder. No file was opened or shared.",
        export_technical="Include technical appendix (optional)",
        export_prompt="This HTML report will be written as plaintext in this private Windows folder. It will not be opened or shared. Check the destination:",
        export_done="HTML report saved in the private folder. No file was opened or shared.",
        export_error="Export was not confirmed. Check the private folder before trying again.",
        save="Save summary", history="History",
        history_policy="Summary retention", history_entry="Earlier summary",
        history_latest_only="The comparison uses the latest two summaries.",
        history_choose="How many summaries should this encrypted workspace keep (2 to 24)?",
        history_confirm="Keep the latest {keep} summaries? Reducing retention removes older summaries from this history.",
        confirm_save="Confirm", discard_save="Do not save",
        consent_save="Save the date and source totals in this organization's encrypted index? No asset details or export.",
        persisted="Summary saved in this organization's encrypted index.",
        previous="Previous", latest="Latest", no_history="No saved summaries.",
        one_history="One saved summary: no comparison yet.",
        no_counts="Unknown", no_known_change="No change", increased="Increase",
        decreased="Decrease", unchanged="No change", change_unknown="Comparison unknown",
        history_note="These differences describe inventory coverage, not security or migration progress.",
        save_error="Saving was not confirmed. Check history before trying again.",
        history_error="Encrypted history is unavailable for this session.",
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


_HISTORY_KINDS = {
    "current_user_ca": "certificate", "local_machine_root": "certificate",
    "windows_system_files": "library", "windows_installed_apps": "application",
    "qryptpath_process_modules": "loaded_library", "windows_runtime_configuration": "configuration",
}


def _history_payload(document):
    """Keep aggregate provenance only, not observations, values, labels or scan identifiers."""
    if document.get("schema") != "qryptpath-local-crypto-inventory-ux02":
        raise ValueError("unsupported inventory summary")
    coverage = document.get("coverage")
    if type(coverage) is not list or not 1 <= len(coverage) <= len(_HISTORY_KINDS):
        raise ValueError("invalid inventory aggregate count")
    safe, seen = [], set()
    for item in coverage:
        if type(item) is not dict:
            raise ValueError("invalid coverage record")
        scope, kind, status, count = (item.get(k) for k in ("scope", "kind", "status", "count"))
        if (type(scope) is not str or scope in seen or scope not in _HISTORY_KINDS or _HISTORY_KINDS[scope] != kind
                or type(status) is not str or status not in STATES
                or (count is not None and (type(count) is not int or not 0 <= count <= 65536))
                or (status == "observed" and count is None)):
            raise ValueError("invalid coverage aggregate")
        seen.add(scope)
        safe.append(dict(kind=kind, scope=scope, status=status,
                         count=count if status == "observed" else None))
    if seen not in ({"current_user_ca", "local_machine_root", "windows_system_files"}, _HISTORY_KINDS.keys()):
        raise ValueError("incomplete history coverage")
    return {"schema": "qryptpath-local-crypto-inventory-ux02", "coverage": safe}


def _history_view(data, tr):
    """Do not display labels or strings not constrained by the storage contract."""
    items, changes = data["snapshots"], data["changes"]
    from .scan_history_ux04 import MAX_RETAINED
    if type(items) is not list or len(items) > MAX_RETAINED or type(changes) is not list or len(changes) > len(_HISTORY_KINDS):
        raise ValueError("history outside view bounds")
    lines = [tr("history"), "", tr("history_note")]
    if not items:
        return "\n".join((*lines, "", tr("no_history")))
    if len(items) == 1:
        lines.extend(("", tr("one_history")))
    if len(items)>2:
        lines.extend(("",tr("history_latest_only")))
    for i, item in enumerate(items):
        at = item["created_utc"]
        if type(at) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,18}Z", at):
            raise ValueError("invalid history timestamp")
        title = tr("latest" if i == 0 else "previous" if i == 1 else "history_entry")
        lines.extend(("", f"{title} : {at}"))
        safe = _history_payload({"schema": "qryptpath-local-crypto-inventory-ux02",
                                 "coverage": item["coverage"]})
        for row in safe["coverage"]:
            count = row["count"]
            tail = f" ({count})" if count is not None else ""
            lines.append(f'• {tr(row["scope"])} : {tr(row["status"])}{tail}')
    for row in changes:
        key, status, before, after = (row[k] for k in ("scope", "status", "before", "after"))
        if key not in _HISTORY_KINDS or status not in ("increased", "decreased", "unchanged", "unknown"):
            raise ValueError("invalid history comparison")
        for value in before, after:
            if value is not None and (type(value) is not int or not 0 <= value <= 65536):
                raise ValueError("invalid compared count")
        status = "change_unknown" if status == "unknown" or before is None or after is None else status
        count = "" if status == "change_unknown" else f" ({before} → {after})"
        lines.append(f"• {tr(key)} : {tr(status)}{count}")
    return "\n".join(lines)


def attach_guided_windows_local(parent, index, current_grant, *, language="fr", report_directory=None,
                                recovery_runtime=None):
    """Authenticated Windows index with an optional app-supplied private report folder."""
    backend = WindowsRevocableReview(index, current_grant)
    try:
        return _attach(parent, backend.scope, backend.close, language=language,
                       history_backend=backend, report_directory=report_directory,
                       recovery_runtime=recovery_runtime)
    except BaseException:
        backend.close()
        raise


def attach_guided_local(parent, *, current_grant, language="fr"):
    """Standalone index-free local inventory view inside an authenticated Desktop."""
    return _attach(parent, current_grant, lambda: None, language=language)


def _attach(parent, current_grant, close_scope, *, language, history_backend=None, report_directory=None,
            recovery_runtime=None):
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
    frame.rowconfigure(9, weight=1)
    textvar = tk.StringVar(frame)
    technical_opt = tk.BooleanVar(frame, value=False)
    phase, locale = "ready", language
    approved, closed, destroyed = False, False, False
    token, queue, counts, details, timer, stage = None, None, None, None, None, None
    view = "understand"
    snapshot, history, confirming = None, None, False
    html, export_target, last_export = None, None, None
    retention_allowed = (history_backend is not None and first.role=="admin" and
                         callable(getattr(history_backend,"set_scan_history_retention",None)))
    export_allowed = history_backend is not None and first.role == "admin" and report_directory is not None
    pdf_allowed = export_allowed and pdf_available()

    def pdf_key(lang):
        return ("pdf", lang)
    recovery_allowed = (history_backend is not None and first.role == "admin" and
                        type(recovery_runtime) is WindowsRecoveryRuntime)
    recovery_open, recovery_intent, backup_ready = False, None, False
    action_window = None

    def tr(key):
        return LABEL[locale][key]

    def display(value):
        out.configure(state="normal")
        out.delete("1.0", "end")
        if value:
            out.insert("1.0", value)
        out.configure(state="disabled")

    def render():
        if recovery_open and not closed:
            parts = [tr("recovery"), "", tr("recovery_intro"), tr("recovery_locked"),
                     tr("recovery_limit"), "", tr(phase)]
            if recovery_intent is not None:
                parts.extend(("", tr(recovery_intent + "_copy"), tr("recovery_prompt")))
                source = recovery_runtime.backup_name if backup_ready else recovery_runtime.source_name
                if recovery_intent in ("verify", "restore"):
                    parts.append(f'{tr("recovery_source")} : {source.rsplit(".", 1)[0]}')
                if recovery_intent in ("backup", "restore"):
                    target = recovery_runtime.backup_name if recovery_intent == "backup" else recovery_runtime.restore_name
                    parts.append(f'{tr("recovery_destination")} : {target.rsplit(".", 1)[0]}')
            display("\n".join(parts))
            return
        if view == "history":
            display(_history_view(history, tr) if history is not None else "")
            return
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
        if phase == "export_done" and last_export is not None:
            if last_export.suffix == ".pdf":
                p = tr("pdf_done")
            p += "\n" + str(last_export)
        textvar.set(p)
        title.configure(text=tr("title"))
        bound.configure(text=tr("bound"))
        help_keys.configure(text=tr("keyboard"))
        if history_backend is not None:
            confirm_label.configure(text=tr("consent_save"))
            for w in (confirm_label, controls["confirm_save"], controls["discard_save"]):
                if confirming:
                    w.grid()
                else:
                    w.grid_remove()
        if export_allowed:
            prompt = tr("pdf_prompt" if export_target is not None and export_target.suffix == ".pdf" else "export_prompt")
            if export_target is not None:
                prompt += "\n" + str(export_target)
            export_label.configure(text=prompt)
            for w in (export_label, controls["export_technical"], controls["confirm_export"], controls["discard_export"]):
                if export_target is not None:
                    w.grid()
                else:
                    w.grid_remove()
        if recovery_allowed:
            if confirming or export_target is not None or closed:
                controls["recovery"].grid_remove()
            else:
                controls["recovery"].grid()
            for key in ("backup_copy", "verify_copy", "restore_copy",
                        "confirm_recovery", "discard_recovery"):
                needs_confirm = key in ("confirm_recovery", "discard_recovery")
                if recovery_open and not closed and (needs_confirm == (recovery_intent is not None)):
                    controls[key].grid()
                else:
                    controls[key].grid_remove()
        for key, w in controls.items():
            label_key = "consent" if key == "authorize" else key
            if key == "confirm_export" and export_target is not None and export_target.suffix == ".pdf":
                label_key = "confirm_pdf"
            if key == "recovery" and recovery_open:
                label_key = "close_recovery"
            w.configure(text=tr(label_key))
        enabled = ("language",)
        if not closed:
            if confirming:
                enabled += ("confirm_save", "discard_save")
            elif export_target is not None:
                enabled += ("export_technical", "confirm_export", "discard_export")
            elif recovery_open:
                enabled += ("recovery",)
                if recovery_intent is not None:
                    enabled += ("confirm_recovery", "discard_recovery")
                else:
                    enabled += ("backup_copy",)
                    if backup_ready or recovery_runtime.source_name is not None:
                        enabled += ("verify_copy", "restore_copy")
            elif not approved:
                enabled += ("authorize",)
            elif token is not None:
                if phase != "cancelling":
                    enabled += ("cancel",)
            else:
                enabled += ("analyze",)
                if counts is not None:
                    enabled += ("report", "understand", "plan")
                    if history_backend is not None and view == "plan":
                        enabled += ("follow_up",)
                if export_allowed and html is not None and locale in html:
                    enabled += ("export",)
                if pdf_allowed and html is not None and pdf_key(locale) in html:
                    enabled += ("export_pdf",)
                if history_backend is not None:
                    enabled += ("history",)
                    if retention_allowed and view=="history" and history is not None:
                        enabled += ("history_policy",)
                    if snapshot is not None and first.role == "admin":
                        enabled += ("save",)
        if recovery_allowed and not closed and token is None and not confirming and export_target is None:
            enabled += ("recovery",)
        for key, w in controls.items():
            w.configure(state="normal" if key in enabled else "disabled", takefocus=key in enabled)
        if pdf_allowed:
            if "export_pdf" in enabled:
                controls["export_pdf"].grid()
            else:
                controls["export_pdf"].grid_remove()
        if history_backend is not None:
            if "follow_up" in enabled:
                controls["follow_up"].grid()
            else:
                controls["follow_up"].grid_remove()
        if retention_allowed:
            if "history_policy" in enabled:
                controls["history_policy"].grid()
            else:
                controls["history_policy"].grid_remove()
        render()

    def revoke():
        nonlocal closed, phase, counts, details, approved, snapshot, history, confirming, html, export_target, last_export
        nonlocal recovery_open, recovery_intent, backup_ready
        if not closed:
            closed, approved, counts, details, phase = True, False, None, None, "denied"
            snapshot, history, confirming = None, None, False
            html, export_target, last_export = None, None, None
            technical_opt.set(False)
            recovery_open, recovery_intent, backup_ready = False, None, False
            if token is not None:
                token.set()
            progress.stop()
            if action_window is not None and action_window.winfo_exists():
                action_window.destroy()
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
            summary = None
            if history_backend is not None and first.role == "admin":
                try:
                    summary = _history_payload(doc)
                except ValueError:
                    pass  # A malformed aggregate is not saved; read-only analysis still available.
            report_bytes = None
            if export_allowed:
                try:
                    report_bytes = {lang: {technical: GeneratedReport(doc, language=lang, technical=technical)
                                           for technical in (False, True)} for lang in LABEL}
                except ValueError:
                    pass  # Preserve the existing in-app read-only report.
                if pdf_allowed:
                    try:
                        generated_pdf = {pdf_key(lang): {technical: GeneratedPdfReport(doc, language=lang, technical=technical)
                                                        for technical in (False, True)} for lang in LABEL}
                    except (ValueError, RuntimeError, ImportError):
                        pass  # Remain offline; PDF failure never blocks HTML or the preview.
                    else:
                        report_bytes = {**(report_bytes or {}), **generated_pdf}
            channel.put(("done", (_summary(doc), (_scopes(doc), _examples(doc), plans, _extra_observations(doc)),
                                  summary, report_bytes)))
        except collector.InventoryCancelled:
            channel.put(("cancelled", None))
        except Exception:
            channel.put(("error", None))

    def analyze():
        nonlocal token, queue, counts, details, phase, stage, view, snapshot, history, confirming, html, export_target, last_export
        if token is not None or not approved or not valid():
            return
        token, queue = Event(), SimpleQueue()
        counts, details, view = None, None, "understand"
        snapshot, history, confirming = None, None, False
        html, export_target, last_export = None, None, None
        technical_opt.set(False)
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
        nonlocal phase, counts, details, snapshot, history, html, export_target, last_export
        if token is not None and valid():
            token.set()
            phase, counts, details = "cancelling", None, None
            snapshot, history = None, None
            html, export_target, last_export = None, None, None
            redraw()

    def pick(mode):
        nonlocal view
        if counts is not None and valid():
            view = mode
            render()
            out.focus_set()

    def open_confirmation():
        nonlocal confirming
        if history_backend is not None and first.role == "admin" and snapshot is not None and token is None and valid():
            confirming = True
            redraw()
            controls["confirm_save"].focus_set()

    def dismiss_confirmation():
        nonlocal confirming
        if confirming and valid():
            confirming = False
            redraw()
            if snapshot is not None:
                controls["save"].focus_set()

    def show_history():
        nonlocal history, view, phase
        if history_backend is None or confirming or not approved or token is not None or not valid():
            return
        try:
            data = history_backend.scan_summary_history(first)
            _history_view(data, tr)  # Validate before placing it in UI state.
        except Exception:
            if valid():
                history, view, phase = None, "history", "history_error"
                redraw()
            return
        if valid():
            history, view = data, "history"
            phase = "done" if counts is not None else "armed"
            redraw()
            out.focus_set()

    def open_follow_up():
        nonlocal action_window
        if (history_backend is None or not approved or view != "plan" or counts is None or token is not None
                or confirming or export_target is not None or recovery_open or not valid()):
            return
        if action_window is not None and action_window.winfo_exists():
            action_window.lift()
            return
        from datetime import datetime, timezone
        from .desktop_review_04 import ReviewModel, attach_review
        candidate = None
        try:
            candidate = tk.Toplevel(frame)
            candidate.transient(frame.winfo_toplevel())
            candidate.title(tr("follow_up"))
            model = ReviewModel(history_backend, current_grant)
            review = attach_review(candidate, model, language=locale,
                clock=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
            review.pack(fill="both", expand=True)
            action_window = candidate
        except Exception:
            if candidate is not None:
                candidate.destroy()
            if valid():
                textvar.set(tr("history_error"))

    def configure_history():
        nonlocal phase
        if not retention_allowed or view!="history" or not approved or token is not None or confirming or not valid():
            return
        from tkinter import messagebox, simpledialog
        try:
            current=history_backend.scan_history_retention(first)
            keep=simpledialog.askinteger(tr("history_policy"),tr("history_choose"),parent=frame,
                                         minvalue=2,maxvalue=24,initialvalue=current)
            if keep is None or keep==current or not valid():
                return
            if not messagebox.askyesno(tr("history_policy"),tr("history_confirm").format(keep=keep),
                                       parent=frame,default="no") or not valid():
                return
            history_backend.initialize_scan_history(first,consent=True)
            history_backend.set_scan_history_retention(first,keep,consent=True)
        except Exception:
            if valid():
                phase="history_error"
                redraw()
            return
        show_history()

    def confirm_save():
        nonlocal confirming, snapshot, history, view, phase
        if history_backend is None or first.role != "admin" or not confirming or snapshot is None or not valid():
            return
        payload, snapshot, confirming = snapshot, None, False
        try:
            history_backend.initialize_scan_history(first, consent=True)
            if not valid():
                return
            data = history_backend.save_scan_summary(first, payload, consent=True)
            _history_view(data, tr)
        except Exception:
            if valid():
                history, view, phase = None, "report", "save_error"
                redraw()
            return
        if valid():
            history, view, phase = data, "history", "persisted"
            redraw()
            out.focus_set()

    def offer_export(pdf=False):
        nonlocal export_target, phase, view
        key = pdf_key(locale) if pdf else locale
        if not export_allowed or html is None or key not in html or confirming or not valid():
            return
        try:
            prepare = prepare_pdf_path if pdf else prepare_report_path
            target = prepare(history_backend, first, report_directory, language=locale)
        except Exception:
            if valid():
                phase = "export_error"
                redraw()
            return
        if valid():
            export_target = target
            view = "report"
            technical_opt.set(False)
            redraw()
            controls["export_technical"].focus_set()

    def cancel_export():
        nonlocal export_target
        if export_target is not None and valid():
            export_target = None
            technical_opt.set(False)
            redraw()
            controls["export"].focus_set()

    def confirm_export():
        nonlocal export_target, phase, last_export
        if not export_allowed or export_target is None or html is None or not valid():
            return
        target, export_target = export_target, None
        is_pdf = target.suffix == ".pdf"
        key = pdf_key(locale) if is_pdf else locale
        if key not in html:
            redraw()
            return
        report = html[key][technical_opt.get()]
        technical_opt.set(False)
        publish = publish_private_pdf if is_pdf else publish_private_html
        try:
            published = publish(
                history_backend, first, report_directory, target, report, consent=True
            )
        except Exception:
            if valid():
                phase, last_export = "export_error", None
                redraw()
            return
        if valid():
            phase, last_export = "export_done", published
            redraw()
            controls["export"].focus_set()

    def toggle_recovery():
        nonlocal recovery_open, recovery_intent, phase
        if not recovery_allowed or token is not None or confirming or export_target is not None or not valid():
            return
        recovery_open, recovery_intent = not recovery_open, None
        if recovery_open:
            phase = "recovery_choose"
        else:
            phase = "done" if counts is not None else "armed" if approved else "ready"
        redraw()
        controls["backup_copy" if recovery_open else "recovery"].focus_set()

    def request_recovery(operation):
        nonlocal recovery_intent
        if not recovery_allowed or not recovery_open or recovery_intent is not None or not valid():
            return
        if operation != "backup" and not (backup_ready or recovery_runtime.source_name is not None):
            return
        recovery_intent = operation
        redraw()
        controls["confirm_recovery"].focus_set()

    def dismiss_recovery():
        nonlocal recovery_intent, phase
        if recovery_intent is not None and valid():
            recovery_intent, phase = None, "recovery_choose"
            redraw()
            controls["backup_copy"].focus_set()

    def confirm_recovery():
        nonlocal recovery_intent, backup_ready, phase
        if not recovery_allowed or not recovery_open or recovery_intent is None or not valid():
            return
        operation, recovery_intent = recovery_intent, None
        try:
            recover(history_backend, first, recovery_runtime, operation, from_session=backup_ready, consent=True)
        except Exception:
            if valid():
                phase = "recovery_error"
                redraw()
                controls["recovery"].focus_set()
            return
        if valid():
            backup_ready = backup_ready or operation == "backup"
            phase = "recovery_" + operation + "_done"
            redraw()
            controls["recovery"].focus_set()

    def language_click():
        nonlocal locale, export_target
        export_target = None
        technical_opt.set(False)
        if not closed:
            valid()
        locale = "en" if locale == "fr" else "fr"
        redraw()

    def poll():
        nonlocal timer, token, queue, counts, details, phase, stage, snapshot, html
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
                    counts, details, snapshot, html = value if phase == "done" else (None, None, None, None)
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
        if confirming:
            dismiss_confirmation()
        elif export_target is not None:
            cancel_export()
        elif recovery_intent is not None:
            dismiss_recovery()
        elif recovery_open:
            toggle_recovery()
        else:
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
    commands = (
        ("language", 0, 2, language_click), ("authorize", 2, 0, authorize),
        ("analyze", 2, 1, analyze), ("cancel", 2, 2, cancel),
        ("understand", 3, 0, lambda: pick("understand")),
        ("plan", 3, 1, lambda: pick("plan")), ("report", 3, 2, lambda: pick("report")),
    )
    if history_backend is not None:
        commands += (("save", 7, 0, open_confirmation), ("history", 7, 1, show_history),
                     ("follow_up", 14, 1, open_follow_up),
                     ("confirm_save", 10, 0, confirm_save), ("discard_save", 10, 1, dismiss_confirmation))
    if retention_allowed:
        commands += (("history_policy",14,0,configure_history),)
    if export_allowed:
        commands += (("export", 7, 2, offer_export), ("export_technical", 10, 0, None),
                     ("confirm_export", 11, 0, confirm_export), ("discard_export", 11, 1, cancel_export))
    if pdf_allowed:
        commands += (("export_pdf", 12, 2, lambda: offer_export(True)),)
    if recovery_allowed:
        commands += (("recovery", 12, 0, toggle_recovery), ("backup_copy", 13, 0, lambda: request_recovery("backup")),
                     ("verify_copy", 13, 1, lambda: request_recovery("verify")),
                     ("restore_copy", 13, 2, lambda: request_recovery("restore")),
                     ("confirm_recovery", 13, 0, confirm_recovery),
                     ("discard_recovery", 13, 1, dismiss_recovery))
    for key, row, col, command in commands:
        if key == "export_technical":
            button = ttk.Checkbutton(frame, name=key, variable=technical_opt, takefocus=True)
            button.grid(row=row, column=col, columnspan=3, padx=3, pady=3, sticky="w")
        else:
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
    out.grid(row=9, column=0, columnspan=3, padx=3, sticky="nsew")
    scroll = ttk.Scrollbar(frame, command=out.yview, takefocus=False)
    scroll.grid(row=9, column=3, sticky="ns")
    out.configure(yscrollcommand=scroll.set)
    out.bind("<Escape>", escape)
    out.bind("<Tab>", next_focus)
    out.bind("<Shift-Tab>", prev_focus)
    out.bind("<ISO_Left_Tab>", prev_focus)

    if history_backend is not None:
        confirm_label = ttk.Label(frame, name="save_consent", wraplength=660)
        confirm_label.grid(row=8, column=0, columnspan=3, padx=3, pady=4, sticky="w")

    if export_allowed:
        export_label = ttk.Label(frame, name="export_consent", wraplength=660)
        export_label.grid(row=8, column=0, columnspan=3, padx=3, pady=4, sticky="w")

    def reflow(event):
        if event.widget is frame:
            width = max(150, event.width - 32)
            bound.configure(wraplength=width)
            status.configure(wraplength=width)
            help_keys.configure(wraplength=width)
            if history_backend is not None:
                confirm_label.configure(wraplength=width)
            if export_allowed:
                export_label.configure(wraplength=width)
    frame.bind("<Configure>", reflow)
    frame.bind("<Escape>", escape)
    frame.bind("<Destroy>", dispose)
    redraw()
    controls["authorize"].focus_set()
    timer = frame.after(70, poll)
    return frame
