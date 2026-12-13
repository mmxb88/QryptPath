"""Native Tk smoke: mock dialogs only (no backend, menu, export or widgets mocked)."""
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox
from unittest.mock import patch

from qryptpath.offline_planner import TEMPLATE, build_desktop


def main():
    root = tk.Tk()
    root.withdraw()
    try:
        frame = build_desktop(root)
        index = frame.menu.index("Scenarios PQC")
        frame.menu.invoke(index)
        assert frame.pqc_scenario_window is None
        with tempfile.TemporaryDirectory(prefix="qp-scenarios-") as temp:
            inventory, first, second, exported = (
                Path(temp) / name for name in ("test.csv", "first.json", "second.json", "comparison.json"))
            inventory.write_text(TEMPLATE, encoding="utf8")
            frame.file.set(str(inventory))
            frame.tenant.set("fictional")
            frame.authorized.set(True)
            frame.analyze()
            frame.menu.invoke(index)
            window = frame.pqc_scenario_window
            assert window is not None and window.winfo_exists()
            frm = window.winfo_children()[0]
            compare, export = frm.winfo_children()[3].winfo_children()
            view = frm.winfo_children()[4]
            assert export.instate(["disabled"])
            with patch.object(messagebox, "askyesno", return_value=False), patch.object(
                    filedialog, "askopenfilename") as choose:
                compare.invoke()
            choose.assert_not_called()
            base = dict(tenant="fictional", inventory_sha256=sha256(inventory.read_bytes()).hexdigest(),
                        estimates={})
            candidate = dict(base, estimates={"gateway": dict(
                target="lab-target", compatibility="reported-compatible", deadline_utc="2026-12-14T00:00:00Z",
                effort_hours=0, cost_minor=450, currency="CAD")})
            first.write_text(json.dumps(base), encoding="utf8")
            second.write_text(json.dumps(candidate | {"tenant": "other"}), encoding="utf8")
            def compare_files():
                with patch.object(messagebox, "askyesno", return_value=True), patch.object(
                        filedialog, "askopenfilename", side_effect=(str(first), str(second))):
                    compare.invoke()

            compare_files()
            assert export.instate(["disabled"]) and "Review refused" in view.get("1.0", "end")
            second.write_text(json.dumps(candidate), encoding="utf8")
            compare_files()
            assert not export.instate(["disabled"])
            contents = view.get("1.0", "end")
            assert "Dependencies: ca" in contents and "production-interop-not-verified" in contents

            with patch.object(messagebox, "askyesno", return_value=False), patch.object(
                    filedialog, "asksaveasfilename") as choose:
                export.invoke()
            choose.assert_not_called()
            with patch.object(messagebox, "askyesno", return_value=True), patch.object(
                    filedialog, "asksaveasfilename", return_value=str(exported)), patch.object(
                    messagebox, "showinfo") as info, patch.object(messagebox, "showerror") as error:
                export.invoke()
                info.assert_called_once()
                raw = exported.read_bytes()
                comparison = json.loads(raw)
                assert comparison["evidence"]["tenant"] == "fictional"
                assert not comparison["migration_authorized"]
                assert comparison["automatic_actions"] == []
                assert comparison["baseline_assumptions_sha256"] != comparison["candidate_assumptions_sha256"]
                export.invoke()
                error.assert_called_once()
                assert exported.read_bytes() == raw

            second.write_text('{"tenant":"a","tenant":"b"}', encoding="utf8")
            compare_files()
            assert export.instate(["disabled"]) and "gateway" not in view.get("1.0", "end")
            second.write_text(json.dumps(candidate), encoding="utf8")
            compare_files()
            with patch.object(messagebox, "askyesno", return_value=True), patch.object(
                    filedialog, "asksaveasfilename", side_effect=lambda **_: (frame.lock(), str(exported))[1]):
                export.invoke()
            assert frame.pqc_scenario_window is None and not window.winfo_exists()
            assert exported.read_bytes() == raw
        print("PQC_SCENARIOS_DESKTOP_OK platform=Windows native_tk=1 compare_consent=1 scope_refused=1 "
              "dependencies=1 save_consent=1 export=1 no_overwrite=1 stale_report_cleared=1 lock_revocation=1")
    finally:
        root.destroy()


if __name__ == "__main__":
    main()
