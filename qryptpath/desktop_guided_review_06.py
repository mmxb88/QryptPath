"""Optional guided Desktop view over existing authorized encrypted evidence."""
from .desktop_windows_review_05 import WindowsRevocableReview
from .desktop_review_04 import KINDS, PAGE, ReviewModel
from .quality_dashboard_03 import INDEX_STATES, INDEX_TOKENS

STRINGS = {
    "fr": (
        "Analyser", "Comprendre", "Planifier", "Rapport", "Détails experts",
        "Autoriser cette lecture locale", "Filtre facultatif : identifiant exact ou SHA-256",
        "Je consens à lire les preuves déjà indexées de cette session. Aucune collecte, connexion réseau, modification ou export.",
        "Autorisation donnée. Analysez votre inventaire, avec ou sans filtre.",
        "Analyse locale en cours…", "Aucune observation. Vérifiez le filtre ou si votre inventaire a été alimenté.",
        "Choisissez une observation ; si une seule correspond, elle est sélectionnée automatiquement.",
        "Session changée ou révoquée. Les résultats ont été effacés ; reconnectez-vous.",
        "Confirmez d’abord la lecture locale.", "Saisissez un identifiant valide ; vérifiez ensuite la provenance.",
        "Problème", "Importance", "Action", "Vérification", "Priorité",
        "Observé : la présence d’une preuve dans l’index ne confirme pas le déploiement.",
        "Inconnu : les données manquantes ne sont pas remplacées par une supposition.",
        "Estimation : aucun coût ni délai estimé dans cette vue.",
        "Aucune recommandation dans ce périmètre. Cela ne confirme pas une migration.",
        "Rapport local, sans export. Aucun changement appliqué.",
        "Identifiant", "Preuves signalées, non réattestées par cette ouverture.",
        "Analyse de l’index existant uniquement. Aucun nouveau relevé.",
        "Page suivante", "Organisation autorisée",
    ),
    "en": (
        "Analyze", "Understand", "Plan", "Report", "Expert details",
        "Authorize this local read", "Optional filter: exact identifier or SHA-256",
        "I consent to reading evidence already indexed for this session. No collection, network connection, change, or export.",
        "Read authorized. Analyze your inventory, with or without a filter.",
        "Local analysis in progress…", "No observations. Check the filter or whether your inventory has been populated.",
        "Select an observation. A single match is selected automatically.",
        "Session changed or was revoked. Results cleared; sign in again.",
        "First confirm the local read.", "Enter a valid identifier, then check its provenance.",
        "Problem", "Importance", "Action", "Verification", "Priority",
        "Observed: evidence in the index does not confirm deployment.",
        "Unknown: missing data is not replaced by a guess.",
        "Estimate: this view does not estimate cost or duration.",
        "No recommendation in this scope. This does not confirm a migration.",
        "Local report, no export. No change applied.",
        "Identifier", "Reported evidence, not independently re-attested by this review.",
        "Analysis of the existing index only. No new collection.",
        "Next page", "Authorized organization",
    ),
}


class _GuidedWindowsBackend(WindowsRevocableReview):
    def inventory(self, grant, after):
        self._check(grant)
        if type(after) is not int or after < 0:
            raise ValueError("invalid inventory cursor")
        # The opened encrypted index is bound to one tenant; no cross-tenant join.
        rows = self.index.db.execute(
            "SELECT oid,kind,identity,fingerprint FROM observation WHERE oid>? ORDER BY oid LIMIT ?", (after, PAGE + 1)).fetchall()
        result = [{"oid": r[0], "kind": r[1], "identity": r[2],
                   "fingerprint": r[3]} for r in rows]
        self._check(grant)
        return result


class _GuidedModel(ReviewModel):
    def inventory(self, after=0):
        self.clear()
        grant = self._guard()
        rows = self.backend.inventory(grant, after)
        self._guard()
        prev = after
        for row in rows:
            if (type(row["oid"]) is not int or row["oid"] <= prev or
                    row["kind"] not in KINDS or type(row["identity"]) is not str):
                raise ValueError("invalid inventory row")
            prev = row["oid"]
        if len(rows) > PAGE + 1:
            raise ValueError("invalid inventory page")
        self.rows = rows[:PAGE]
        self.query = ("", "")
        self.next_after = self.rows[-1]["oid"] if len(rows) > PAGE else None
        return self.rows

    def more(self):
        self._guard()
        if self.query == ("", "") and self.next_after is not None:
            return self.inventory(self.next_after)
        return super().more()


def attach_guided_windows(parent, index, current_grant, *, clock, language="fr"):
    """Desktop integration entry point. Application must authenticate current_grant."""
    backend = _GuidedWindowsBackend(index, current_grant)
    return attach_guided_review(parent, _GuidedModel(backend, backend.scope),
                                clock=clock, language=language)


def attach_guided_review(parent, model, *, clock, language="fr"):
    import tkinter as tk
    from tkinter import ttk

    L = STRINGS[language]
    frame = ttk.Frame(parent, padding=12)
    frame.columnconfigure(0, weight=1)
    frame.rowconfigure(8, weight=1)
    status = tk.StringVar(frame, L[7])
    term = tk.StringVar(frame)
    state = {"authorized": False, "oid": None, "mode": None, "time": None, "poll": None}
    def scope_intro():
        if model.closed:
            return L[27]
        return f"{L[29]} : {model.scope.tenant}\n{L[27]}"

    intro = ttk.Label(frame, name="scope_info", text=scope_intro(), wraplength=740)
    intro.grid(row=0, column=0, sticky="w", pady=(0, 5))
    consent = ttk.Label(frame, text=L[7], wraplength=720)
    consent.grid(row=1, column=0, sticky="w")
    scope = ttk.Button(frame, name="authorize", text=L[5], command=lambda: safe(authorize))
    scope.grid(row=2, column=0, sticky="w", pady=(4, 8))
    entry_label = ttk.Label(frame, text=L[6])
    entry_label.grid(row=3, column=0, sticky="w")
    entry = ttk.Entry(frame, name="identifier", textvariable=term, width=58, state="disabled")
    entry.grid(row=4, column=0, sticky="ew")
    bar = ttk.Frame(frame, name="steps")
    bar.grid(row=5, column=0, sticky="w", pady=6)
    records = tk.Listbox(frame, name="matches", height=4, exportselection=False)
    records.grid(row=6, column=0, sticky="ew")
    ttk.Label(frame, textvariable=status, name="status", wraplength=730).grid(row=7, column=0, sticky="w")
    out = tk.Text(frame, name="result", height=14, width=72, wrap="word", state="disabled")
    out.grid(row=8, column=0, sticky="nsew")
    scrollbar = ttk.Scrollbar(frame, orient="vertical", command=out.yview)
    scrollbar.grid(row=8, column=1, sticky="ns")
    out.configure(yscrollcommand=scrollbar.set)
    frame.grid_columnconfigure(0, weight=1)
    ids = []

    def text(value=""):
        out.configure(state="normal")
        out.delete("1.0", "end")
        out.insert("1.0", value)
        out.configure(state="disabled")

    def wipe():
        ids.clear()
        records.delete(0, "end")
        state.update(oid=None, mode=None, time=None)
        text()

    def close_scope():
        wipe()
        term.set("")
        status.set(L[12])
        intro.configure(text=L[27])
        state["authorized"] = False
        scope.configure(state="disabled")
        entry.configure(state="disabled")
        for button in buttons.values():
            button.configure(state="disabled")

    def safe(fn):
        try:
            fn()
        except PermissionError:
            close_scope()
        except Exception:
            if model.closed:
                close_scope()
            else:
                wipe()
                for k in ("understand", "plan", "report", "expert", "more"):
                    buttons[k].configure(state="disabled")
                status.set(L[14])

    def authorize():
        if state["authorized"]:
            return
        model._guard()
        state["authorized"] = True
        entry.configure(state="normal")
        buttons["analyze"].configure(state="normal")
        scope.configure(state="disabled")
        status.set(L[8])
        entry.focus_set()

    def show(rows):
        records.delete(0, "end")
        ids.clear()
        for row in rows:
            ids.append(row["oid"])
            records.insert("end", row["identity"])
        buttons["more"].configure(state="normal" if model.next_after is not None else "disabled")
        if len(ids) == 1:
            records.selection_set(0)
            choose()
        elif not ids:
            status.set(L[10])
        else:
            status.set(L[11])
            records.focus_set()

    def analyze():
        if not state["authorized"]:
            status.set(L[13])
            return
        wipe()
        for k in ("understand", "plan", "report", "expert", "more"):
            buttons[k].configure(state="disabled")
        status.set(L[9])
        frame.update_idletasks()
        state["time"] = clock()
        show(model.search(term.get()) if term.get().strip() else model.inventory())

    def more():
        state["oid"] = None
        text()
        for k in ("understand", "plan", "report", "expert"):
            buttons[k].configure(state="disabled")
        show(model.more())

    def choose():
        if not records.curselection():
            return
        model._guard()
        state["oid"] = ids[records.curselection()[0]]
        for k in ("understand", "plan", "report", "expert"):
            buttons[k].configure(state="normal")
        render("understand")

    def render(mode):
        if state["oid"] is None:
            raise ValueError("no selected observation")
        recommendations = model.decisions(state["oid"], state["time"])
        row = next(x for x in model.rows if x["oid"] == state["oid"])
        lines = [L[{"understand": 1, "plan": 2, "report": 3, "expert": 4}[mode]],
                 f'{L[25]} : {row["identity"]}', L[20], L[21], L[22], ""]
        if not recommendations:
            lines.append(L[23])
        for reco in recommendations:
            lookup = lambda key: INDEX_TOKENS.get(reco[key], {}).get(language, L[21])
            lines.append(f'{L[15]} : {INDEX_STATES[language][reco["state"]]}')
            lines.append(f'{L[16]} : {L[19]} {reco["priority"]} · {lookup("why")}')
            if mode != "understand":
                lines.append(f'{L[17]} : {lookup("action")}')
                lines.append(f'{L[18]} : {lookup("verification")}')
            if mode == "expert":
                lines.append(L[26])
                for evidence in reco.get("evidence", ()):
                    lines.append(f'SHA-256 {evidence["source"]}')
            lines.append("")
        if mode == "report":
            lines.append(L[24])
        model._guard()
        text("\n".join(lines))
        status.set(L[{"understand": 1, "plan": 2, "report": 3, "expert": 4}[mode]])
        state["mode"] = mode

    def switch_language():
        nonlocal language, L
        language = "en" if language == "fr" else "fr"
        L = STRINGS[language]
        intro.configure(text=scope_intro())
        consent.configure(text=L[7])
        entry_label.configure(text=L[6])
        scope.configure(text=L[5])
        language_button.configure(text=("English" if language == "fr" else "Français"))
        for key, label_index in zip(("analyze", "understand", "plan", "report", "expert", "more"),
                                    (0, 1, 2, 3, 4, 28)):
            buttons[key].configure(text=L[label_index])
        if model.closed:
            close_scope()
        elif state["mode"] and state["oid"] is not None:
            render(state["mode"])
        else:
            status.set(L[8] if state["authorized"] else L[7])

    language_button = ttk.Button(frame, name="language", text=("English" if language == "fr" else "Français"),
                                 command=lambda: safe(switch_language))
    language_button.grid(row=2, column=1, sticky="e")
    buttons = {}
    for key, label, fn in (
        ("analyze", L[0], analyze), ("understand", L[1], lambda: render("understand")),
        ("plan", L[2], lambda: render("plan")), ("report", L[3], lambda: render("report")),
        ("expert", L[4], lambda: render("expert")), ("more", L[28], more),
    ):
        button = ttk.Button(bar, name=key, text=label, state="disabled", command=lambda f=fn: safe(f))
        button.pack(side="left", padx=(0, 5))
        buttons[key] = button
    entry.bind("<Return>", lambda _: safe(analyze))
    records.bind("<<ListboxSelect>>", lambda _: safe(choose))
    records.bind("<Return>", lambda _: safe(choose))

    def poll():
        if not model.closed:
            safe(model._guard)
            if not model.closed:
                state["poll"] = frame.after(500, poll)

    def cancel(event):
        if event.widget is frame:
            if state["poll"] is not None:
                frame.after_cancel(state["poll"])
            model.backend.close()
    frame.bind("<Destroy>", cancel)
    state["poll"] = frame.after(500, poll)
    return frame
