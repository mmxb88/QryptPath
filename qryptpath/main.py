"""QryptPath Desktop: separate local workspace and professional admission."""
from contextlib import ExitStack, closing
from pathlib import Path
import ctypes as c
import os
import re
import secrets
import sys

_SLUG = re.compile(r"[a-z][a-z0-9-]{0,31}")
_RESERVED = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(10)),
             *(f"lpt{i}" for i in range(10))}
_PROFILE_CAP = 50


def organization_id(value):
    if type(value) is not str or not _SLUG.fullmatch(value) or value in _RESERVED:
        raise ValueError("invalid organization ID")
    return value


def _local_root():
    buf = c.create_unicode_buffer(260)
    fn = c.WinDLL("shell32").SHGetFolderPathW
    fn.argtypes = (c.c_void_p, c.c_int, c.c_void_p, c.c_ulong, c.c_wchar_p)
    fn.restype = c.c_long
    if fn(None, 0x001c, None, 0, buf) != 0 or not buf.value:
        raise OSError("Windows Local AppData unavailable")
    return Path(buf.value) / "QryptPath-Desktop-Review05"


class LocalProfiles:
    """Only the logged-in Windows account. A profile name is not a credential."""
    def __init__(self, root):
        from .quality_windows_index_05 import _local
        self.root = _local(root)

    def _root(self, stack, *, create=False):
        from .quality_windows_index_05 import _Native, _pin, create_windows_private_root
        native = _Native()
        if native.user != native.owner:
            raise PermissionError("start as a non-elevated Windows user with its own token")
        if create:
            try:
                create_windows_private_root(self.root, authorized=True)
            except FileExistsError:
                pass
        _pin(native, stack, self.root, include_root=True)
        native.ntfs(self.root)
        return native

    def list(self):
        with ExitStack() as stack:
            try:
                native = self._root(stack)
            except FileNotFoundError:
                return []
            result = []
            for item in self.root.iterdir():
                try:
                    slug = organization_id(item.name)
                    native.close(native.file(item, directory=True))
                except (ValueError, OSError):
                    continue
                try:
                    for basename in ("active.qpi", "key.dpapi"):
                        native.close(native.file(item / basename, directory=False))
                except (ValueError, OSError):
                    continue
                result.append(slug)
                if len(result) > _PROFILE_CAP:
                    raise ValueError("too many local profiles")
            return sorted(result)

    def open(self, name, *, initialize=False):
        from .quality_cipher_index_04 import wrap_dpapi
        from .quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
        import msvcrt
        slug = organization_id(name)
        if type(initialize) is not bool:
            raise ValueError("explicit profile mode required")
        resources = ExitStack()
        try:
            native = self._root(resources, create=initialize)
            folder = self.root / slug
            if initialize:
                if len(self.list()) >= _PROFILE_CAP:
                    raise ValueError("too many local profiles")
                create_windows_private_root(folder, authorized=True)  # exclusive, never reinitialize
            resources.callback(native.close, native.file(folder, directory=True))
            lock_path = folder / "session.lock"
            try:
                native.close(native.file(lock_path, directory=False, create=True))
            except FileExistsError:
                pass
            resources.callback(native.close, native.file(lock_path, directory=False))
            lock = resources.enter_context(lock_path.open("r+b"))
            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            key_path = folder / "key.dpapi"
            if initialize:
                blob = wrap_dpapi(secrets.token_bytes(32), slug, authorized=True)
                with key_path.open("xb") as out:
                    out.write(blob)
                    out.flush()
                    os.fsync(out.fileno())
            resources.callback(native.close, native.file(key_path, directory=False))
            with key_path.open("rb") as stream:
                blob = stream.read(65537)
            if not 0 < len(blob) <= 65536:
                raise ValueError("invalid key envelope")
            index = resources.enter_context(WindowsEncryptedQualityIndex(
                folder / "active.qpi", slug, wrapped_key=blob,
                create=initialize, authorized=True))
            index.verify_integrity()
            reports = folder / "reports"
            if initialize:
                create_windows_private_root(reports, authorized=True)
            resources.callback(native.close, native.file(reports, directory=True))
            return resources.pop_all(), index, reports
        except BaseException:
            resources.close()
            raise


def application(root, profiles, *, professional_login=None):
    import tkinter as tk
    from tkinter import messagebox, ttk
    from .desktop_guided_local_07 import attach_guided_windows_local
    from .desktop_review_04 import Grant
    from .desktop_maintenance_consol06 import attach as attach_maintenance

    from .professional_desktop_consol08 import mount as mount_professional

    root.title("QryptPath Desktop")
    root.geometry("930x720")
    root.minsize(680, 520)
    chooser = ttk.Frame(root, name="profiles", padding=18)
    chooser.pack(fill="both", expand=True)
    locale, picked, created = (tk.StringVar(root, x) for x in ("fr", "", ""))
    status = tk.StringVar(root)
    grant = session = panel = professional = None
    professional_lock = None

    def tr(fr, en):
        return fr if locale.get() == "fr" else en

    def active():
        return grant

    def forget(*, show=True):
        nonlocal grant, session, panel
        grant = None  # invalidate before destroying widgets and closing the pinned store
        try:
            if panel is not None:
                panel.destroy()
        finally:
            panel = None
            try:
                if session is not None:
                    session.close()
            finally:
                session = None
        if show:
            chooser.pack(fill="both", expand=True)
            refresh()

    def open_professional():
        nonlocal professional, professional_lock
        if session is not None or professional is not None:
            return

        def back():
            nonlocal professional, professional_lock
            professional.destroy()
            professional = professional_lock = None
            chooser.pack(fill="both", expand=True)
            refresh()

        professional, professional_lock = mount_professional(
            root, locale=locale.get(), login=professional_login, back=back)
        chooser.pack_forget()
        professional.pack(fill="both", expand=True)

    def close():
        if professional_lock is not None:
            professional_lock()
        try:
            forget(show=False)
        finally:
            root.destroy()

    def start(create=False):
        nonlocal grant, session, panel
        if grant is not None:
            return
        try:
            name = organization_id(created.get() if create else picked.get())
            if create and not messagebox.askyesno("QryptPath", tr(
                "Créer un espace local chiffré réservé à ce compte Windows ?",
                "Create an encrypted local workspace for this Windows account?"), parent=root):
                return
            session, index, reports = profiles.open(name, initialize=create)
            grant = Grant(name, "admin", secrets.token_hex(16))
            panel = ttk.Frame(root, name="desktop")
            ttk.Button(panel, name="lock", text=tr("Verrouiller et changer d’espace", "Lock and switch workspace"),
                       command=forget).pack(anchor="w", padx=12, pady=6)
            ttk.Label(panel, text=name).pack(anchor="w", padx=12)
            guided = attach_guided_windows_local(panel, index, active, language=locale.get(),
                                                  report_directory=reports)
            attach_maintenance(panel, index, active, language=locale.get()).pack(anchor="w", padx=12)
            guided.pack(fill="both", expand=True)
            chooser.pack_forget()
            panel.pack(fill="both", expand=True)
        except Exception:
            forget()
            status.set(tr("Ouverture refusée. Vérifiez l’espace choisi, sa clé ou une autre session en cours.",
                          "Opening refused. Check the selected workspace, its key, or another running session."))

    def refresh(event=None):
        heading.config(text=tr("Choisir un espace d’organisation local", "Choose a local organization workspace"))
        note.config(text=tr("Chiffrement lié à ce compte Windows. Aucun accès MSP ou compte en ligne.",
                            "Encryption bound to this Windows account. No MSP or online sign-in."))
        newlabel.config(text=tr("Nouvel identifiant (ex. atelier)", "New identifier (e.g. workshop)"))
        open_button.config(text=tr("Ouvrir", "Open"))
        new_button.config(text=tr("Créer un espace", "Create workspace"))
        pro_button.config(text=tr("Compte professionnel", "Professional account"))
        status.set("")
        try:
            names = profiles.list()
        except (OSError, ValueError):
            names = []
            status.set(tr("Impossible de vérifier les espaces locaux.", "Cannot verify local workspaces."))
        selector.config(values=names)
        if picked.get() not in names:
            picked.set(names[0] if names else "")
        open_button.config(state="normal" if names else "disabled")

    heading = ttk.Label(chooser, font=("TkDefaultFont", 15, "bold"))
    heading.pack(anchor="w")
    note = ttk.Label(chooser, wraplength=540)
    note.pack(anchor="w", pady=10)
    lang = ttk.Combobox(chooser, textvariable=locale, values=("fr", "en"), state="readonly", width=5)
    lang.pack(anchor="w", pady=4)
    lang.bind("<<ComboboxSelected>>", refresh)
    selector = ttk.Combobox(chooser, name="organization", state="readonly", textvariable=picked)
    selector.pack(anchor="w")
    open_button = ttk.Button(chooser, name="open", command=start)
    open_button.pack(anchor="w", pady=6)
    newlabel = ttk.Label(chooser)
    newlabel.pack(anchor="w", pady=(16, 4))
    ttk.Entry(chooser, name="new_id", textvariable=created).pack(anchor="w")
    new_button = ttk.Button(chooser, name="create", command=lambda: start(True))
    new_button.pack(anchor="w", pady=6)
    ttk.Label(chooser, textvariable=status, wraplength=540).pack(anchor="w", pady=8)
    pro_button = ttk.Button(chooser, name="pro", command=open_professional)
    pro_button.pack(anchor="w", pady=6)
    root.protocol("WM_DELETE_WINDOW", close)
    refresh()
    selector.focus_set()
    return close


def runtime_dependencies():
    import tkinter
    import cryptography
    import sqlcipher3
    import reportlab
    import PIL
    import charset_normalizer
    from .guided_report_pdf_consol02 import pdf_available
    if not pdf_available():
        raise RuntimeError("pinned PDF runtime not available")
    with closing(sqlcipher3.connect(":memory:")) as db:
        if not db.execute("PRAGMA cipher_version").fetchone():
            raise RuntimeError("SQLCipher unavailable")
    return tkinter


def main():
    if os.name != "nt":
        print("QryptPath Desktop requires native Windows NTFS and DPAPI.", file=sys.stderr)
        return 2
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk()
    try:
        runtime_dependencies()
        from .professional_desktop_consol08 import PROFESSIONAL_DEPLOYMENT, configured_login
        application(root, LocalProfiles(_local_root()),
                    professional_login=configured_login(PROFESSIONAL_DEPLOYMENT))
    except (ImportError, OSError, ValueError, RuntimeError):
        root.withdraw()
        messagebox.showerror("QryptPath", "Démarrage sécurisé impossible / Secure startup unavailable.", parent=root)
        root.destroy()
        return 3
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
