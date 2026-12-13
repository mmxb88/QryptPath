"""Trusted synthetic Windows GUI check inside the installed portable Desktop."""
import json
import os
from pathlib import Path
import sys
import tempfile
import tkinter as tk
from unittest.mock import patch
import cryptography
from qryptpath import offline_planner


def main():
    rt=Path(sys.executable).resolve().parent
    pkg=rt.parent
    assert sys.flags.isolated and sys.flags.ignore_environment and sys.flags.no_user_site
    assert Path(tk.__file__).is_relative_to(rt)
    assert Path(cryptography.__file__).resolve().is_relative_to(pkg/"vendor")
    assert Path(offline_planner.__file__).resolve().is_relative_to(pkg/"app")
    root=tk.Tk()
    try:
        root.update()
        assert root.winfo_ismapped() and root.winfo_exists()
        tcl=root.tk.call("info","patchlevel")
        assert str(root.tk.call("info","library")).startswith("//zipfs:/")
        assert str(root.tk.globalgetvar("tk_library")).startswith("//zipfs:/")
        app=offline_planner.build_desktop(root)
        root.update()
        with tempfile.TemporaryDirectory(prefix="qryptpath-desktop-report-") as d:
            workspace=Path(d)
            source=workspace/"synthetic.csv"
            report=workspace/"report.json"
            offline_planner.write_template(source)
            app.file.set(str(source))
            app.tenant.set("setup-lab")
            app.authorized.set(True)
            app.analyze_button.invoke()
            root.update()
            assert len(app.tree.get_children())==5
            with patch("tkinter.messagebox.askyesno",return_value=True),                  patch("tkinter.filedialog.asksaveasfilename",return_value=str(report)):
                app.export_button.invoke()
            result=json.loads(report.read_text(encoding="utf-8"))
            assert result["inventory_size"]==5
            assert result["analysis"]["tenant"]=="setup-lab"
            print(f"mapped_window=true; Tcl={tcl}; Tk={root.tk.call('package','provide','Tk')}; bundled_crypto={cryptography.__version__}; assets=5; exported=true")
    finally:
        root.destroy()


if __name__=="__main__":
    main()
