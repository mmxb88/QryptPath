"""Lightweight Windows smoke of the actual offline Planner Tk route."""
import tempfile
from pathlib import Path
import tkinter as tk
from tkinter import ttk

from qryptpath.offline_planner import TEMPLATE, build_desktop


def main():
    root = tk.Tk()
    root.withdraw()
    try:
        frame = build_desktop(root)
        menu = frame.menu
        index = menu.index("end")
        assert menu.entrycget(index, "label").startswith("TLS loopback")
        menu.invoke(index)
        assert frame.tls_lab_window is None
        with tempfile.TemporaryDirectory(prefix="qp-tls03-gui-") as d:
            p = Path(d) / "inventory.csv"
            p.write_text(TEMPLATE, encoding="utf-8")
            frame.session.analyze(p, (60, 120), "lab", authorized=True)
            menu.invoke(index)
            window = frame.tls_lab_window
            assert window is not None and window.winfo_exists()
            assert window.title() == "Observation TLS 1.3 locale"
            rows = window.winfo_children()[0].winfo_children()
            assert any(isinstance(w, ttk.Label) and w.cget("text") == "Périmètre : lab" for w in rows)
            assert any(isinstance(w, ttk.Button) and w.cget("text").startswith("Exporter")
                       and w.instate(["disabled"]) for w in rows)
            menu.invoke(index)
            assert frame.tls_lab_window is window
            frame.invalidate()
            assert frame.tls_lab_window is None and not window.winfo_exists()
        print("TLS03_DESKTOP_OK menu=true exact_tenant=true initial_export_disabled=true stale_dialog_closed=true")
    finally:
        root.destroy()


if __name__ == "__main__":
    main()
