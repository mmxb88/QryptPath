"""Actual Tk widgets, synthetic input, automated dialogs under virtual display."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from qryptpath.msp_desktop import build

ROOT=Path(__file__).resolve().parents[1]

class DesktopTests(unittest.TestCase):
    def setUp(self):
        self.root=tk.Tk()
        self.addCleanup(self.root.destroy)
        self.app=build(self.root)
        self.root.update()
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out=Path(tmp.name)

    def select(self,name):
        with patch('tkinter.filedialog.askopenfilename',return_value=str(ROOT/'examples'/name)):
            self.app.choose()
        self.root.update()

    def test_csv_to_report(self):
        self.select('msp-pilot.csv')
        self.app.tenant.set('demo-only')
        self.app.analyze_button.invoke()
        self.root.update()
        self.assertEqual(len(self.app.tree.get_children()),5)
        self.assertIn('2 vulnérables',self.app.summary.cget('text'))
        self.app.language.set('en')
        p=self.out/'report.html'
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(p)):
            self.app.html_button.invoke()
        self.assertIn('Post-quantum migration plan',p.read_text(encoding='utf-8'))
        self.app.lo.set('90')
        self.assertFalse(self.app.tree.get_children())
        self.assertTrue(self.app.html_button.instate(['disabled']))
        self.assertIsNone(self.app.session.report)

    def test_json_and_invalid_horizon(self):
        self.select('synthetic.json')
        self.assertTrue(self.app.tenant_entry.instate(['disabled']))
        self.app.analyze_button.invoke()
        self.assertEqual(len(self.app.tree.get_children()),5)
        p=self.out/'report.json'
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(p)):
            self.app.json_button.invoke()
        self.assertTrue(p.is_file())
        self.app.lo.set('999')
        with patch('tkinter.messagebox.showerror') as error:
            self.app.analyze_button.invoke()
        error.assert_called_once()
        self.assertFalse(self.app.tree.get_children())
        self.assertTrue(self.app.json_button.instate(['disabled']))

if __name__=='__main__': unittest.main()
