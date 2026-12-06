import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from qryptpath.msp_workspace_desktop import open_window

ROOT=Path(__file__).resolve().parents[1]

class WorkspaceUITests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path=Path(t.name)
        self.root=tk.Tk()
        self.addCleanup(self.root.destroy)
        self.view=open_window(self.root)
        self.root.update()

    def create(self):
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(self.path/'pilot.sqlite')):
            self.view.choose_workspace(True)

    def save(self,tenant,expected,path):
        self.view.tenant.set(tenant)
        self.view.expected.set(str(expected))
        with patch('tkinter.filedialog.askopenfilename',return_value=str(path)),patch('tkinter.messagebox.askyesno',return_value=True):
            self.view.save_inventory()

    def test_history_comparison_export(self):
        self.create()
        self.save('demo-only',0,ROOT/'examples/synthetic.json')
        self.save('demo-only',1,ROOT/'examples/synthetic.json')
        self.assertEqual(len(self.view.clients.get_children()),1)
        self.assertEqual(len(self.view.history.get_children()),2)
        self.view.compare()
        self.assertIn('Actifs conservés : 5',self.view.output.get('1.0','end'))
        self.view.history.selection_set(self.view.history.get_children()[0])
        output=self.path/'report.html'
        with patch('tkinter.filedialog.asksaveasfilename',return_value=str(output)):
            self.view.export()
        self.assertIn('Plan de migration post-quantique',output.read_text(encoding='utf-8'))

    def test_client_switch_and_reopen(self):
        self.create()
        self.save('a',0,ROOT/'examples/msp-pilot.csv')
        self.save('b',0,ROOT/'examples/msp-pilot.csv')
        self.assertEqual(len(self.view.clients.get_children()),2)
        with patch('tkinter.filedialog.askopenfilename',return_value=str(self.path/'pilot.sqlite')):
            self.view.choose_workspace(False)
        self.assertEqual(len(self.view.clients.get_children()),2)
        self.view.clients.selection_set(self.view.clients.get_children()[0])
        self.view.select_client()
        self.assertEqual(self.view.tenant.get(),'a')
        self.assertEqual(len(self.view.history.get_children()),1)

    def test_failed_open_clears_view(self):
        self.create()
        self.save('a',0,ROOT/'examples/msp-pilot.csv')
        with patch('tkinter.filedialog.askopenfilename',return_value=str(self.path/'missing.sqlite')),patch('tkinter.messagebox.showerror'):
            self.view.choose_workspace(False)
        self.assertIsNone(self.view.controller.workspace)
        self.assertFalse(self.view.clients.get_children())
        self.assertFalse(self.view.history.get_children())

if __name__=='__main__': unittest.main()
