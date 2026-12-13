"""FR/EN report bytes only. Does not authorize, persist or share a report."""
from html import escape
from .local_crypto_plan_ux02 import proposals

_STATES = ("observed", "unknown", "missing", "unsupported", "refused")
_LABELS = {
    "fr": ("Bilan cryptographique local", "Couverture", "Constats", "Inconnues",
           "Absences", "Non pris en charge", "Refus", "Prochaines actions",
           "Problème", "Importance", "Action proposée", "Comment vérifier",
           "Un élément présent ne prouve pas son utilisation. Aucun changement n’a été appliqué."),
    "en": ("Local cryptographic report", "Coverage", "Observed", "Unknown",
           "Missing", "Unsupported", "Refused", "Next actions",
           "Problem", "Importance", "Proposed action", "How to verify",
           "Presence does not prove use. No changes were made."),
}
_SOURCES = {
    "current_user_ca": ("Certificats intermédiaires utilisateur", "User intermediate certificates"),
    "local_machine_root": ("Racines machine", "Machine roots"),
    "windows_system_files": ("Fichiers système connus", "Known system files"),
    "windows_installed_apps": ("Inscriptions de désinstallation", "Uninstall registrations"),
    "qryptpath_process_modules": ("Modules chargés dans QryptPath", "Modules loaded in QryptPath"),
    "windows_runtime_configuration": ("Configuration Windows observée", "Observed Windows configuration"),
}


def render_report(inventory, *, language, technical=False):
    """Render approved metadata only, leaving consent and destination to the caller."""
    if language not in _LABELS or type(inventory) is not dict or type(technical) is not bool:
        raise ValueError("unsupported report language or inventory")
    labels = _LABELS[language]
    i = int(language == "en")
    summary = inventory.get("summary")
    if type(summary) is not dict or any(type(summary.get(k)) is not int or
                                       not 0 <= summary[k] <= 100_000_000 for k in _STATES):
        raise ValueError("invalid report summary")
    coverage = inventory.get("coverage")
    if type(coverage) is not list or len(coverage) > len(_SOURCES):
        raise ValueError("invalid coverage")
    states = dict(zip(_STATES, labels[2:7]))
    rows = []
    seen = set()
    for row in coverage:
        if type(row) is not dict:
            raise ValueError("invalid coverage row")
        source, state, count = [row.get(k) for k in ("scope", "status", "count")]
        if (type(source) is not str or source not in _SOURCES or source in seen or
                type(state) is not str or state not in states or
                (count is not None and (type(count) is not int or not 0 <= count <= 100_000_000))):
            raise ValueError("invalid source, state or count")
        seen.add(source)
        rows.append(f"<li>{escape(_SOURCES[source][i])} : {escape(states[state])}"
                    + (f" ({count})" if count is not None else "") + "</li>")
    plan = proposals(inventory, language)
    dep_label = "À vérifier d’abord" if i == 0 else "Verify first"
    titles = {step["id"]: step["title"] for step in plan}
    out = [f'<!doctype html><html lang="{language}"><head><meta charset="utf-8">',
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; base-uri \'none\'; form-action \'none\'">',
           f"<title>{escape(labels[0])}</title></head><body><main><h1>{escape(labels[0])}</h1>",
           f"<p>{escape(labels[-1])}</p><h2>{escape(labels[1])}</h2><ul>"]
    out.extend(f"<li>{escape(states[k])} : {summary[k]}</li>" for k in _STATES)
    out.extend(("</ul><ul>",*rows,"</ul>",f"<h2>{escape(labels[7])}</h2><ol>"))
    for row in plan:
        out.append(f"<li><h3>{escape(row['title'])}</h3><dl>")
        out.extend(f"<dt>{escape(label)}</dt><dd>{escape(row[key])}</dd>"
                   for label, key in zip(labels[8:12], ("problem","importance","action","verification")))
        if row["depends_on"]:
            prior = ", ".join(titles[key] for key in row["depends_on"])
            out.append(f"<dt>{escape(dep_label)}</dt><dd>{escape(prior)}</dd>")
        out.append("</dl></li>")
    out.append("</ol>")
    if technical:
        appendix, methodology = (
            ("Annexe technique", "Un compteur peut refléter des entrées répétées. Un résultat inconnu ne signifie pas zéro. La présence d’un fichier n’atteste ni son chargement ni l’usage d’un service.")
            if i == 0 else
            ("Technical appendix", "A counter can include repeated entries. Unknown does not mean zero. File presence does not prove module loading or service use.")
        )
        out.extend((f"<h2>{escape(appendix)}</h2>", f"<p>{escape(methodology)}</p>"))
    out.append("</main></body></html>")
    return ("\n".join(out)+"\n").encode("utf-8")
