"""Professional Desktop admission, separated from Windows-owned offline workspaces."""
from dataclasses import dataclass
from queue import Empty, SimpleQueue
import threading

from .professional_oauth_consol07 import KeycloakTLS, browser_login
from .professional_session_consol06 import HttpsProjection


@dataclass(frozen=True)
class Deployment:
    issuer: str
    client_id: str
    projection_host: str


# This is a build-time allowlist, not environment variables, user preferences or an
# arbitrary file found next to the executable. No provider is enabled by default.
PROFESSIONAL_DEPLOYMENT = None


def configured_login(deployment):
    if deployment is None:
        return None
    if type(deployment) is not Deployment:
        raise ValueError("invalid professional deployment")
    authority = KeycloakTLS(deployment.issuer)
    projection = HttpsProjection(deployment.projection_host)
    return lambda cancelled: browser_login(
        authority, deployment.client_id, projection, cancelled=cancelled)


class AdmissionWorker:
    """Transfer an ephemeral result to Tk without calling widgets off-thread."""
    def __init__(self):
        self.results = SimpleQueue()
        self.lock = threading.Lock()
        self.generation = 0
        self.cancelled = threading.Event()

    def reset(self):
        with self.lock:
            self.generation += 1
            self.cancelled.set()
            self.cancelled = threading.Event()
            discarded = []
            while not self.results.empty():
                discarded.append(self.results.get_nowait())
        for _, _, session in discarded:
            self.discard(session)

    @staticmethod
    def discard(session):
        if session is not None:
            # Local UI is locked immediately, even if a guarded endpoint is
            # finishing a bounded request on a different worker.
            threading.Thread(target=session.logout, daemon=True).start()

    def start(self, kind, action):
        with self.lock:
            generation, cancelled = self.generation, self.cancelled

        def run():
            try:
                value, session = action(cancelled)
            except Exception:
                value, session = None, None
            with self.lock:
                if generation == self.generation:
                    self.results.put((kind, value, session))
                    return
            self.discard(session)
        threading.Thread(target=run, daemon=True).start()

    def poll(self):
        try:
            return self.results.get_nowait()
        except Empty:
            return None


def mount(parent, *, locale, login, back):
    """Mount the professional account surface; grants no local workspace access."""
    import tkinter as tk
    from tkinter import ttk
    panel = ttk.Frame(parent, name="professional", padding=18)
    group, message = tk.StringVar(panel), tk.StringVar(panel)
    ctl = AdmissionWorker()
    session, timer = None, None

    def tr(fr, en):
        return fr if locale == "fr" else en

    def session_lost():
        nonlocal session
        ctl.reset()
        ctl.discard(session)
        session = None
        group.set("")
        org.configure(values=(), state="disabled")
        select.configure(state="disabled")
        signin.configure(state="normal" if login is not None else "disabled")
        for button in checks:
            button.configure(state="disabled")

    def leave():
        session_lost()
        if timer is not None:
            panel.after_cancel(timer)
        back()

    def signin_start():
        if login is None:
            return
        session_lost()
        signin.configure(state="disabled")
        message.set(tr("Terminez la connexion dans le navigateur.", "Complete sign-in in your browser."))

        def action(cancelled):
            new = login(cancelled)
            try:
                return new.organizations(), new
            except Exception:
                new.logout()
                raise
        ctl.start("login", action)

    def pick_org():
        target, current = group.get(), session
        if current is None or not target:
            return
        # Changing the selection invalidates the previous visible entitlement.
        for button in checks:
            button.configure(state="disabled")
        select.configure(state="disabled")
        org.configure(state="disabled")
        message.set(tr("Vérification de l’organisation…", "Verifying organization…"))
        ctl.start("organization", lambda _: (current.select(target) is None, None))

    def entitlement(feature):
        current = session
        if current is None:
            return
        for button in checks:
            button.configure(state="disabled")
        select.configure(state="disabled")
        org.configure(state="disabled")
        message.set(tr("Vérification des droits…", "Checking access…"))
        # This screen checks access only; it does not read or export any data.
        ctl.start("entitlement", lambda _: (current.guard(feature).role == "reviewer", None))

    def poll():
        nonlocal session, timer
        item = ctl.poll()
        if item is not None:
            kind, value, new = item
            if value is None or value is False or value == ():
                ctl.discard(new)
                session_lost()
                message.set(tr("Accès non confirmé. Reconnectez-vous.", "Access not confirmed. Sign in again."))
            elif kind == "login":
                session = new
                org.configure(values=value, state="readonly")
                group.set(value[0])
                select.configure(state="normal")
                message.set(tr("Sélectionnez une organisation.", "Select an organization."))
            elif kind in {"organization", "entitlement"}:
                if kind == "organization":
                    message.set(tr("Organisation sélectionnée.", "Organization selected."))
                else:
                    message.set(tr("Droit confirmé pour cette opération, à cet instant.",
                                   "Access confirmed for this operation at this time."))
                org.configure(state="readonly")
                select.configure(state="normal")
                for button in checks:
                    button.configure(state="normal")
        timer = panel.after(80, poll)

    def signout():
        session_lost()
        message.set(tr("Session locale verrouillée.", "Local session locked."))

    def org_changed(_):
        for button in checks:
            button.configure(state="disabled")
        message.set(tr("Confirmez l’organisation choisie.", "Confirm the chosen organization."))

    ttk.Label(panel, text=tr("Espace professionnel", "Professional access")).pack(anchor="w")
    signin = ttk.Button(panel, name="signin", text=tr("Se connecter dans le navigateur", "Sign in in browser"),
                        command=signin_start)
    signin.pack(anchor="w")
    org = ttk.Combobox(panel, name="organization", textvariable=group, state="disabled")
    org.pack(anchor="w")
    org.bind("<<ComboboxSelected>>", org_changed)
    select = ttk.Button(panel, name="select", text=tr("Choisir cette organisation", "Select this organization"),
                        command=pick_org)
    select.pack(anchor="w")
    checks = []
    for name, feature, label in (
        ("reports", "managed-reports", tr("Vérifier l’accès aux rapports", "Check report access")),
        ("fleet", "fleet-supervision", tr("Vérifier l’accès MSP", "Check MSP access")),
    ):
        button = ttk.Button(panel, name=name, text=label, command=lambda f=feature: entitlement(f))
        button.pack(anchor="w")
        checks.append(button)
    ttk.Label(panel, name="status", textvariable=message, wraplength=550).pack(anchor="w", pady=8)
    ttk.Button(panel, name="signout", text=tr("Verrouiller la session", "Lock session"), command=signout).pack(anchor="w")
    ttk.Button(panel, name="back", text=tr("Retour aux espaces locaux", "Return to local workspaces"),
               command=leave).pack(anchor="w")
    session_lost()
    if login is None:
        message.set(tr("Fournisseur professionnel non configuré sur cet assemblage.",
                       "No professional identity provider is configured in this build."))
    poll()
    return panel, session_lost
