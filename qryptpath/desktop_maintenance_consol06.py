"""Local Desktop maintenance and evidence views; no activation or portable recovery."""
from datetime import datetime, timezone
import json
import secrets
from queue import Empty, SimpleQueue
from threading import Event, Thread

from .continuity_consol03 import Generation, _rows_hash
from .desktop_review_04 import ReviewModel, attach_review
from .desktop_windows_review_05 import WindowsRevocableReview
from .quality_cipher_index_04 import wrap_dpapi
from .quality_windows_index_05 import WindowsEncryptedQualityIndex
from .windows_guided_recovery_ux06 import WindowsRecoveryRuntime, _bounded, recover
from .windows_recovery_ux05 import _authorize, _free_target
from .windows_rotation_consol04 import _bytes, _new_bytes, stage_windows_generation

_BACKUP = "desktop-backup-06.qpi"
_BACKUP_KEY = "desktop-backup-06.dpapi"


class Maintenance:
    def __init__(self, review):
        self.review = review

    def _guard(self, grant, consent):
        _authorize(self.review, grant, consent)
        _bounded(self.review.index)
        return self.review.index

    def backup(self, grant, *, consent=False):
        index = self._guard(grant, consent)
        root = index.path.parent
        _free_target(root / _BACKUP)
        envelope = wrap_dpapi(secrets.token_bytes(32), grant.tenant, authorized=True)
        # Retain the key FIRST. A crash may leave an incomplete pair, which
        # remains fail-closed and cannot be silently replaced on retry.
        self._guard(grant, consent)
        _new_bytes(index._n, root / _BACKUP_KEY, envelope)
        # Unused restore fields are required by the C02 guided recovery API.
        runtime = WindowsRecoveryRuntime(backup_name=_BACKUP, backup_wrapped_key=envelope,
                                         restore_name="desktop-unused.qpi", restore_wrapped_key=envelope)
        return recover(self.review, grant, runtime, "backup", consent=True)

    def restore(self, grant, *, consent=False):
        index = self._guard(grant, consent)
        root = index.path.parent
        source = _bytes(index._n, root / _BACKUP_KEY, 65536)
        name = "restored-" + secrets.token_hex(12)
        out = wrap_dpapi(secrets.token_bytes(32), grant.tenant, authorized=True)
        _free_target(root / (name + ".qpi"))
        self._guard(grant, consent)
        _new_bytes(index._n, root / (name + ".dpapi"), out)
        runtime = WindowsRecoveryRuntime(backup_name=_BACKUP, backup_wrapped_key=source,
                                         restore_name=name + ".qpi", restore_wrapped_key=out,
                                         source_name=_BACKUP, source_wrapped_key=source)
        recover(self.review, grant, runtime, "restore", consent=True)
        return name

    def rotate(self, grant, *, consent=False):
        index = self._guard(grant, consent)
        # The independent authority has not been admitted. The only permitted
        # UI operation is a first isolated copy from the local baseline.
        # Its predecessor value is the logical rows digest, not a verified head.
        # The existing stage function refuses collisions and never selects it.
        previous = Generation(grant.tenant, 1, "0"*64, _rows_hash(index.db),
                              index.db.execute("PRAGMA user_version").fetchone()[0])
        return stage_windows_generation(self.review, grant, previous, consent=True)


def attach(parent, index, current_grant, *, language):
    from tkinter import messagebox, ttk
    from tkinter import StringVar, Text, Toplevel

    review = WindowsRevocableReview(index, current_grant)
    initial = review.scope()
    service = Maintenance(review)
    label = lambda fr, en: fr if language == "fr" else en
    win = None
    job = None
    cancel_signal = None

    def show():
        nonlocal win, job
        if win is not None and win.winfo_exists():
            win.lift()
            return
        if job is not None and job.is_alive():
            return
        job = None
        review._check(initial)
        win = Toplevel(parent, name="maintenance_view")
        win.title(label("Preuves et maintenance", "Evidence and maintenance"))
        notebook = ttk.Notebook(win)
        notebook.pack(fill="both", expand=True)
        evidence = attach_review(notebook, ReviewModel(review, review.scope), language=language,
                                 clock=lambda:datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
        notebook.add(evidence, text=label("Preuves et plan", "Evidence and plan"))
        tools = ttk.Frame(notebook, padding=12)
        notebook.add(tools, text=label("Maintenance locale", "Local maintenance"))
        status = StringVar(win)
        result = Text(tools, height=10, width=64, wrap="word", state="disabled")
        result.grid(row=6, column=0, columnspan=3, sticky="nsew")
        ttk.Label(tools, textvariable=status, wraplength=490).grid(row=7, column=0, columnspan=3)
        tools.rowconfigure(6, weight=1)
        for col in range(3):
            tools.columnconfigure(col, weight=1)

        def format_result(value):
            if isinstance(value, str):
                return value
            if isinstance(value, dict):
                return json.dumps(value, ensure_ascii=False, indent=2)
            return ""

        def execute(call, *, consent=False):
            try:
                review._check(initial)
                if consent and not messagebox.askyesno("QryptPath", label(
                    "Autoriser cette opération dans cet espace, sans remplacer la base active ?",
                    "Authorize this operation in this workspace without replacing the active index?"), parent=win):
                    return
                review._check(initial)
                data = call()
                review._check(initial)
                message = format_result(data)
                if not win.winfo_exists():
                    return
                result.config(state="normal")
                result.delete("1.0","end")
                result.insert("1.0",message)
                result.config(state="disabled")
                status.set(label("Terminé. Aucune base active remplacée.", "Done. Active index unchanged."))
            except Exception:
                if win.winfo_exists():
                    result.config(state="normal")
                    result.delete("1.0","end")
                    result.config(state="disabled")
                    status.set(label("Opération refusée ou copie incomplète. Aucun remplacement.",
                                     "Operation refused or copy incomplete. Nothing replaced."))

        def maintenance_click(operation):
            nonlocal job, cancel_signal
            if job is not None:
                return
            try:
                review._check(initial)
                if not messagebox.askyesno("QryptPath", label(
                        "Autoriser cette copie sans remplacer la base active ?",
                        "Allow this copy without replacing the active index?"), parent=win):
                    return
                review._check(initial)
                path = index.path
                wrapped = _bytes(index._n, path.parent / "key.dpapi", 65536)
                cancel_signal = signal = Event()
                channel = SimpleQueue()

                def live():
                    if signal.is_set() or current_grant() != initial:
                        raise PermissionError("operation cancelled or revoked")
                    return initial

                def worker():
                    try:
                        live()
                        with WindowsEncryptedQualityIndex(path, initial.tenant,
                                wrapped_key=wrapped, authorized=True) as own:
                            work = Maintenance(WindowsRevocableReview(own,live))
                            action = {"backup":work.backup,"restore":work.restore,"rotate":work.rotate}[operation]
                            value = action(initial,consent=True)
                            live()
                        channel.put(("ok",getattr(value,"generation",value)))
                    except Exception:
                        channel.put(("refused",None))

                def set_busy(busy):
                    for name in ("backup","restore","rotate","history_read","history_save"):
                        tools.nametowidget(name).config(state="disabled" if busy else "normal")
                    tools.nametowidget("cancel").config(state="normal" if busy else "disabled")

                def poll():
                    nonlocal job
                    try:
                        outcome, value = channel.get_nowait()
                    except Empty:
                        if win is not None and win.winfo_exists():
                            win.after(30,poll)
                        return
                    job = None
                    if win is None or not win.winfo_exists():
                        return
                    set_busy(False)
                    if outcome == "ok" and current_grant() == initial and not signal.is_set():
                        status.set(label("Copie terminée. Base active inchangée.",
                                         "Copy completed. Active index unchanged."))
                    else:
                        status.set(label("Arrêt ou refus. Une copie peut exister ; ne pas relancer sans vérifier.",
                                         "Stopped or refused. A copy may exist; check before retrying."))

                set_busy(True)
                status.set(label("Préparation de la copie…","Preparing copy…"))
                job = Thread(target=worker,name="qryptpath-maintenance",daemon=False)
                job.start()
                win.after(0,poll)
            except Exception:
                status.set(label("Opération refusée.","Operation refused."))

        def stop():
            if cancel_signal is not None:
                cancel_signal.set()

        def closing(event):
            nonlocal job
            if event.widget is win:
                stop()

        win.bind("<Destroy>",closing,add="+")
        ttk.Button(tools,name="cancel",text=label("Annuler la copie","Cancel copy"),
                   command=stop,state="disabled").grid(row=5,column=2,sticky="e")
        for i,(key,title) in enumerate((
            ("backup",label("Sauvegarder","Back up")),
            ("restore",label("Restaurer en copie","Restore to a copy")),
            ("rotate",label("Préparer une rotation","Stage a rotation")),
        )):
            ttk.Button(tools,name=key,text=title,command=lambda op=key:maintenance_click(op)
                       ).grid(row=0,column=i,sticky="ew")
        ttk.Label(tools, text=label(
            "Copie Windows de ce compte seulement (16 Mio max). Rotation locale sans activation.",
            "Same Windows account only (16 MiB max). Local key rotation, no activation."),
            wraplength=490).grid(row=1,column=0,columnspan=3)
        for i, (field, title) in enumerate((("fleet",label("Parc","Fleet")),("machine",label("Machine","Machine")))):
            ttk.Label(tools, text=title).grid(row=2+i,column=0,sticky="w")
            ttk.Entry(tools,name=field).grid(row=2+i,column=1,columnspan=2,sticky="ew")
        def identifiers():
            return tuple(tools.nametowidget(field).get() for field in ("fleet","machine"))
        ttk.Button(tools, name="history_read", text=label("Lire l’historique par actif","Read asset history"),
                   command=lambda:execute(lambda: review.read_asset_history(initial,*identifiers()))).grid(row=4,column=0)
        ttk.Button(tools, name="history_save", text=label("Conserver un instantané par actif","Save asset snapshot"),
                   command=lambda:execute(lambda: review.save_asset_snapshot(initial,*identifiers(),consent=True),
                                          consent=True)).grid(row=4,column=1,columnspan=2)
        ttk.Label(tools,text=label("Périmètre : preuves déjà dans l’index.", "Scope: evidence already in the index.")).grid(row=5,column=0,columnspan=2)

    return ttk.Button(parent, name="maintenance", text=label("Preuves et maintenance","Evidence and maintenance"),
                      command=show)
