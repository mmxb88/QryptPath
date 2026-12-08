"""Native desktop layout and report navigation regression."""
import tkinter as tk
from tkinter import ttk
import unittest
import msp_windows_client_desktop_lab as base
from qryptpath.msp_windows_client_desktop import Client,Desktop

class LayoutTests(unittest.TestCase):
    def setUp(self):
        self.root=tk.Tk();self.root.withdraw()
        self.addCleanup(self.root.destroy)
        self.f=base.Fixture();self.c=Client(base.NAME,base.OWNER,self.f)
        self.d=Desktop(self.root,self.c)

    def connect(self):
        self.c.login('analyst','fictional-password')
        self.d.tenant.set('alpha');self.d.sync()

    def test_scrollbars_connected(self):
        for widget in (self.d.tree,self.d.report,self.d.progress_text,self.d.account_tree,self.d.discovery_tree,self.d.tls_text):
            bars=[w for w in widget.master.winfo_children() if isinstance(w,ttk.Scrollbar)]
            self.assertEqual(len(bars),1)
            self.assertTrue(widget.cget('yscrollcommand'))
            self.assertTrue(bars[0].cget('command'))

    def test_scope_visible_and_cleared(self):
        self.assertIn('Aucune entreprise',self.d.scope_label.cget('text'))
        self.connect()
        self.assertIn('alpha',self.d.scope_label.cget('text'))
        self.assertIn('2',self.d.scope_label.cget('text'))
        self.c.tenants['alpha']=3;self.d.sync()
        self.assertIn('3',self.d.scope_label.cget('text'))
        self.c.logout();self.d.clear_session_view();self.d.sync()
        self.assertIn('Aucune entreprise',self.d.scope_label.cget('text'))
        self.assertNotIn('alpha',self.d.scope_label.cget('text'))

    def test_repeated_presentation_replaces_rows(self):
        self.connect()
        self.d.present(base.REPORT,'alpha')
        self.d.present(base.REPORT,'alpha')
        self.assertEqual(len(self.d.tree.get_children()),5)
        self.assertEqual(len(self.d.rows),5)
        self.assertIn('5 actifs',self.d.metrics.cget('text'))

    def test_tabs_and_minimum_geometry(self):
        self.assertEqual(len(self.d.tabs.tabs()),7)
        self.assertEqual(tuple(self.root.minsize()),(860,600))
        for tab in self.d.tabs.tabs():
            self.d.tabs.select(tab)
            self.assertEqual(self.d.tabs.select(),tab)
