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

    def test_certificate_import_and_switch(self):
        import json
        from msp_cert_inventory_lab import fixture
        src=self.out/'cert.json'
        src.write_text(json.dumps(fixture()),encoding='utf-8')
        with patch('tkinter.filedialog.askopenfilename',return_value=str(src)):
            self.app.certificates()
        self.assertEqual(len(self.app.tree.get_children()),4)
        self.assertIn('3 certificats',self.app.summary.cget('text'))
        self.assertEqual(self.app.tree.heading('criticality','text'),'Nombre')
        dst=self.out/'cert.html'
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(dst)):
            self.app.html_button.invoke()
        self.assertIn('Inventaire cryptographique Windows',dst.read_text(encoding='utf-8'))
        self.select('synthetic.json')
        self.assertEqual(self.app.tree.heading('criticality','text'),'Criticité')
        self.assertTrue(self.app.html_button.instate(['disabled']))
        self.app.analyze_button.invoke()
        self.assertEqual(len(self.app.tree.get_children()),5)

    def test_direct_collection_and_failure(self):
        import json
        from msp_cert_inventory_lab import fixture
        from qryptpath.msp_cert_inventory import assess_store
        r=assess_store(json.dumps(fixture()).encode())
        with patch('qryptpath.msp_desktop.collect_windows',return_value=r) as collector:
            self.app.collect_scope('CurrentUser','Root')
            collector.assert_called_once_with('CurrentUser','Root')
        self.assertEqual(len(self.app.tree.get_children()),4)
        self.assertIn('3 certificats',self.app.summary.cget('text'))
        with patch('qryptpath.msp_desktop.collect_windows',side_effect=OSError), patch('tkinter.messagebox.showerror'):
            self.app.collect_scope('CurrentUser','Root')
        self.assertFalse(self.app.tree.get_children())
        self.assertTrue(self.app.html_button.instate(['disabled']))
        self.assertIsNone(self.app.session.report)

if __name__=='__main__': unittest.main()
