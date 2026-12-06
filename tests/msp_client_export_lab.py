import tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import msp_windows_client_desktop_lab as base
from qryptpath.msp_windows_client_desktop import Client,Refused
from qryptpath.msp_client_export import export_inventory

class ExportTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.p=Path(self.tmp.name)/'report.html'
        self.f=base.Fixture();self.c=Client(base.NAME,base.OWNER,self.f)
        self.c.login('analyst','fictional-password')
    def test_report(self):
        self.assertEqual(self.c.export('alpha',self.p),2)
        s=self.p.read_text(encoding='utf-8')
        self.assertIn('Révision d’inventaire: 2',s)
        self.assertIn('non vérifié',s);self.assertIn('Content-Security-Policy',s)
        self.assertEqual(self.f.calls,['login','clients','read'])
    def test_no_overwrite(self):
        self.p.write_bytes(b'keep')
        with self.assertRaises(FileExistsError):self.c.export('alpha',self.p)
        self.assertEqual(self.p.read_bytes(),b'keep')
    def test_revoked(self):
        self.f.refuse='read'
        with self.assertRaises(Refused):self.c.export('alpha',self.p)
        self.assertFalse(self.p.exists())
    def test_scope(self):
        with self.assertRaises(Refused):self.c.export('beta',self.p)
        self.assertFalse(self.p.exists())
    def test_language(self):
        export_inventory(base.REPORT,'alpha',2,self.p,'en')
        self.assertIn('Inventory revision: 2',self.p.read_text(encoding='utf-8'))
    def test_consent_and_widget(self):
        import time,tkinter as tk
        from qryptpath.msp_windows_client_desktop import Desktop
        root=tk.Tk();root.withdraw();d=Desktop(root,self.c);d.tenant.set('alpha');d.sync()
        try:
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=False),patch('qryptpath.msp_windows_client_desktop.filedialog.asksaveasfilename') as picker:
                d.export_button.invoke();picker.assert_not_called()
            self.assertFalse(self.p.exists())
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True),patch('qryptpath.msp_windows_client_desktop.filedialog.asksaveasfilename',return_value=str(self.p)):
                d.export_button.invoke()
                end=time.monotonic()+5
                while d.pending and time.monotonic()<end:root.update();time.sleep(.01)
                self.assertFalse(d.pending);self.assertTrue(self.p.exists())
        finally:root.destroy()

if __name__=='__main__':unittest.main()
