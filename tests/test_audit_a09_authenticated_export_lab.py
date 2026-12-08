"""Local desktop authenticated report integration, no service key transfer."""
import tempfile
import unittest
import tkinter as tk
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_workspace_desktop import open_window
from qryptpath.msp_encrypted_workspace import generate_key
from qryptpath.msp_report_cli import _decode
from qryptpath.msp_report_manifest import verify_bundle

SOURCE=Path(__file__).resolve().parents[1]/'examples/synthetic.json'

class AuthenticatedExportTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.root=tk.Tk();self.root.withdraw();self.addCleanup(self.root.destroy)
        self.view=open_window(self.root)
        self.c=self.view.controller
        self.c.open(self.base/'workspace.db',True)
        self.c.save(SOURCE,'demo-only',[60,180],0)
        self.view.refresh()
        self.view.clients.selection_set(self.view.clients.get_children()[0])
        self.view.select_client()
        self.view.history.selection_set(self.view.history.get_children()[0])
        self.key=self.base/'report.key';generate_key(self.key)
        self.dst=self.base/'report.bundle.json'

    def export(self,source=SOURCE):
        return self.c.authenticated_export('demo-only',1,source,self.key,self.dst,generation=self.c.generation)

    def test_verified_bundle(self):
        self.assertEqual(self.export(),1)
        data,manifest=_decode(self.dst.read_bytes())
        r=verify_bundle(data,manifest,SOURCE.read_bytes(),'json','demo-only',1,[60,180],'html','fr',self.key.read_bytes())
        self.assertTrue(r['authenticated'])
        self.assertFalse(r['external_freshness_verified'])
        with self.assertRaises(FileExistsError):self.export()

    def test_wrong_source(self):
        source=self.base/'wrong.json';source.write_bytes(SOURCE.read_bytes()+b' ')
        with self.assertRaises(ValueError):self.export(source)
        self.assertFalse(self.dst.exists())

    def test_consultation_refuses(self):
        self.c.read_only=True
        with self.assertRaises(ValueError):self.export()
        self.assertFalse(self.dst.exists())

    def test_gui_export(self):
        with patch('tkinter.messagebox.askyesno',return_value=True),patch('tkinter.filedialog.askopenfilename',side_effect=[str(SOURCE),str(self.key)]),patch('tkinter.filedialog.asksaveasfilename',return_value=str(self.dst)):
            self.view.export_authenticated()
        self.assertTrue(self.dst.exists())
        self.assertIn('Conteneur authentifié',self.view.status.get())

    def test_gui_lock_during_dialog(self):
        def picker(**kwargs):
            self.view.lock()
            return str(self.dst)
        with patch('tkinter.messagebox.askyesno',return_value=True),patch('tkinter.filedialog.askopenfilename',side_effect=[str(SOURCE),str(self.key)]),patch('tkinter.filedialog.asksaveasfilename',side_effect=picker),patch('tkinter.messagebox.showerror') as error:
            self.view.export_authenticated()
            error.assert_called_once()
        self.assertFalse(self.dst.exists())

    def test_gui_cancel(self):
        with patch('tkinter.messagebox.askyesno',return_value=False),patch('tkinter.filedialog.askopenfilename') as picker:
            self.view.export_authenticated()
            picker.assert_not_called()
        self.assertFalse(self.dst.exists())
