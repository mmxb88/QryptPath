import json
import tempfile
import unittest
import tkinter as tk
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_cert_desktop import open_window
from msp_cert_desktop_lab import fixture

class CertificateWindowTests(unittest.TestCase):
    def setUp(self):
        self.root=tk.Tk()
        self.addCleanup(self.root.destroy)
        self.app=open_window(self.root)
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)
        self.src=self.path/'store.json'
        self.src.write_text(json.dumps(fixture()),encoding='utf-8')
        self.root.update()

    def test_import_export(self):
        with patch('tkinter.filedialog.askopenfilename',return_value=str(self.src)):
            self.app.import_button.invoke()
        self.assertEqual(len(self.app.tree.get_children()),1)
        self.assertIn('2 certificats',self.app.summary.cget('text'))
        dst=self.path/'report.html'
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(dst)):
            self.app.html.invoke()
        self.assertTrue(dst.is_file())
        self.app.store.set('CA')
        self.assertFalse(self.app.tree.get_children())
        self.assertTrue(self.app.html.instate(['disabled']))

    def test_consent_denial(self):
        with patch('qryptpath.msp_cert_desktop.sys.platform','win32'),patch('tkinter.messagebox.askyesno',return_value=False),patch('qryptpath.msp_cert_desktop.collect_windows') as collect:
            self.app.collect()
            collect.assert_not_called()
        self.assertFalse(self.app.busy)

    def test_stale_export_refused(self):
        with patch('tkinter.filedialog.askopenfilename',return_value=str(self.src)):
            self.app.import_button.invoke()
        dst=self.path/'stale.html'
        def change_scope(**kwargs):
            self.app.store.set('Root')
            return str(dst)
        with patch('tkinter.filedialog.asksaveasfilename',side_effect=change_scope):
            self.app.html.invoke()
        self.assertFalse(dst.exists())
        self.assertIsNone(self.app.session.report)

    def test_scope_change_during_consent(self):
        def change_scope(*args,**kwargs):
            self.app.store.set('Root')
            return True
        with patch('qryptpath.msp_cert_desktop.sys.platform','win32'),patch('tkinter.messagebox.askyesno',side_effect=change_scope),patch('qryptpath.msp_cert_desktop.collect_windows') as collect:
            self.app.collect()
            collect.assert_not_called()
        self.assertFalse(self.app.busy)

if __name__=='__main__': unittest.main()
