"""Native Tk for active-scope graph navigation and invalidation, fictional data."""
from pathlib import Path
import tempfile
import tkinter as tk
import unittest

from qryptpath.offline_planner import TEMPLATE, build_desktop


def children(parent, widget_class):
    for child in parent.winfo_children():
        if isinstance(child, widget_class):
            yield child
        yield from children(child, widget_class)


class DependencyDesktopNative(unittest.TestCase):
    def test_graph_search_navigation_and_lock(self):
        root = tk.Tk()
        root.update()
        self.addCleanup(root.destroy)
        app = build_desktop(root)
        app.open_dependencies()
        self.assertIsNone(app.dependency_window)
        with tempfile.TemporaryDirectory(prefix="qrypt-graph-") as scratch:
            p = Path(scratch) / "inventory.csv"
            p.write_text(TEMPLATE, encoding="utf-8")
            app.file.set(str(p))
            app.tenant.set("fictional-lab")
            app.authorized.set(True)
            app.analyze()
            asset = next(i for i in app.tree.get_children()
                         if app.tree.item(i, "values")[0] == "gateway")
            app.tree.selection_set(asset)
            app.dependency_button.invoke()
            root.update()
            win = app.dependency_window
            self.assertTrue(win.winfo_exists())
            upstream, center, downstream = tuple(children(win, tk.Listbox))
            self.assertEqual(upstream.get(0, tk.END), ("ca",))
            self.assertEqual(downstream.get(0, tk.END), ("legacy-vpn",))
            center.selection_clear(0, tk.END)
            center.selection_set(center.get(0, tk.END).index("ca"))
            center.event_generate("<<ListboxSelect>>")
            root.update()
            self.assertEqual(upstream.get(0, tk.END), ())
            self.assertEqual(downstream.get(0, tk.END), ("gateway",))
            app.authorized.set(False)
            self.assertFalse(win.winfo_exists())
            self.assertIsNone(app.dependency_window)
            self.assertTrue(app.dependency_button.instate(["disabled"]))
