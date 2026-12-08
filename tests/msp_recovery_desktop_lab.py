"""Actual Tk widgets and synthetic native SQLCipher administration."""
import time,tkinter as tk,unittest
import msp_recovery_admin_lab as admin
from qryptpath.msp_recovery_desktop import RecoveryDesktop
from qryptpath.msp_recovery_admin import execute

class DesktopTests(unittest.TestCase):
    def setUp(self):
        admin.AdminTests.setUp(self)
        self.root_widget=tk.Tk();self.root_widget.withdraw()
        self.calls=[];self.synthetic_errors=[]
        def runner(*a,**kw):
            self.calls.append(a[0])
            try:return execute(*a,**kw)
            except Exception as exc:
                self.synthetic_errors.append((type(exc).__name__,str(exc)))
                raise
        self.d=RecoveryDesktop(self.root_widget,runner)
        self.addCleanup(self.cleanup)
        self.fill('backup',self.src,self.copy)
    put=admin.AdminTests.put
    def cleanup(self):
        if not self.d.closed:
            self.wait()
            self.d.close()
    def fill(self,op,source,destination):
        self.d.operation.set(op)
        for k,v in dict(source=source,destination=destination,key_directory=self.keyroot,recovery_key=self.recoveryfile).items():
            self.d.fields[k].set(str(v))
    def authorize(self):
        self.d.offline.set(True);self.d.synthetic.set(True)
    def wait(self):
        end=time.monotonic()+30
        while self.d.pending and time.monotonic()<end:
            self.root_widget.update();time.sleep(.01)
        self.assertFalse(self.d.pending)
    def test_worker_start_failure_requires_new_confirmation(self):
        from unittest.mock import patch
        self.authorize()
        with patch('qryptpath.msp_recovery_desktop.threading.Thread.start',side_effect=RuntimeError('synthetic refusal')):
            self.d.run_button.invoke()
        self.assertFalse(self.d.pending)
        self.assertFalse(self.d.offline.get())
        self.assertFalse(self.d.synthetic.get())
        self.assertEqual(str(self.d.run_button.cget('state')),'normal')
        self.assertIn('non démarrée',self.d.status.cget('text'))
        self.assertEqual(self.calls,[])
        self.d.run_button.invoke()
        self.assertEqual(self.calls,[])

    def test_real_backup_and_restore(self):
        self.authorize();self.d.run_button.invoke();self.wait()
        self.assertIn('Opération terminée',self.d.status.cget('text'),self.synthetic_errors)
        self.assertFalse(self.d.offline.get());self.assertFalse(self.d.synthetic.get())
        self.fill('restore',self.copy,self.dst)
        self.authorize();self.d.run_button.invoke();self.wait()
        self.assertIn('Opération terminée',self.d.status.cget('text'),self.synthetic_errors)
        self.assertEqual(self.calls,['backup','restore'])
        self.assertEqual(admin.fixtures.RecoveryTests.hashes(self,self.src),admin.fixtures.RecoveryTests.hashes(self,self.dst))
    def test_confirmation_refusal(self):
        self.d.offline.set(True);self.d.run_button.invoke()
        self.assertIn('Refus',self.d.status.cget('text'))
        self.assertFalse(self.calls);self.assertFalse(self.copy.exists())
    def test_missing_path(self):
        self.authorize();self.d.fields['source'].set('')
        self.d.run_button.invoke()
        self.assertIn('Refus',self.d.status.cget('text'))
        self.assertFalse(self.calls)
    def test_failure_and_no_overwrite(self):
        self.copy.mkdir(mode=0o700)
        marker=self.copy/'marker';marker.write_bytes(b'keep')
        self.authorize();self.d.run_button.invoke();self.wait()
        self.assertIn('Opération refusée',self.d.status.cget('text'))
        self.assertEqual(marker.read_bytes(),b'keep')
        self.assertNotIn(str(self.copy),self.d.status.cget('text'))

if __name__=='__main__':unittest.main()
