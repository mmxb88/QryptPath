"""Real Tk widgets and real verification/staging of inert synthetic bytes.

No executable is launched, no SCM or privileges are used. Dialog responses
alone are controlled by the test harness.
"""
import hashlib,json,sys,tempfile,time,unittest
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from tkinter import ttk
from package_assistant import Assistant
from stage_local_build import LOCK_SHA,verify
from local_build import SOURCE_SHA

class AssistantTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name)
        self.pkg=self.base/'source';self.pkg.mkdir()
        (self.pkg/'QryptPath-MSP-Server.exe').write_bytes(b'INERT TEST DATA NOT AN EXECUTABLE')
        (self.pkg/'resource').mkdir()
        (self.pkg/'resource'/'data.txt').write_bytes(b'fictional')
        self.files={p.relative_to(self.pkg).as_posix():dict(bytes=len(p.read_bytes()),
                     sha256=hashlib.sha256(p.read_bytes()).hexdigest())
                     for p in self.pkg.rglob('*') if p.is_file()}
        self.report=self.base/'receipt.json'
        self.report.write_text(json.dumps(dict(schema=1,kind='unsigned-local-synthetic-build',
            source_sha256=SOURCE_SHA,wheel_lock_sha256=LOCK_SHA,files=self.files)),encoding='utf-8')
        self.digest=hashlib.sha256(self.report.read_bytes()).hexdigest()
        self.dst=self.base/'staged'
        self.root=tk.Tk()
        self.addCleanup(self.destroy)
        self.ui=Assistant(self.root)
        self.root.update()
        for k,v in dict(package=self.pkg,receipt=self.report,digest=self.digest,destination=self.dst).items():
            self.ui.fields[k].set(str(v))
        self.errors=[]
        p=patch('package_assistant.messagebox.showerror',side_effect=lambda *a,**k:self.errors.append(a))
        p.start();self.addCleanup(p.stop)

    def destroy(self):
        try:self.root.destroy()
        except tk.TclError:pass

    def click(self,label):
        button=next(c for c in self.ui.controls if isinstance(c,ttk.Button) and c.cget('text')==label)
        button.invoke()

    def await_result(self):
        deadline=time.monotonic()+15
        while self.ui.busy and time.monotonic()<deadline:
            self.root.update();time.sleep(.01)
        self.assertFalse(self.ui.busy,'worker did not finish')
        self.root.update()
        self.assertTrue(all(str(c.cget('state'))=='normal' for c in self.ui.controls))

    def test_verify_actual_files_and_invalidate_status(self):
        self.click('Verify package')
        self.assertTrue(self.ui.busy)
        self.assertTrue(all(str(c.cget('state'))=='disabled' for c in self.ui.controls))
        self.ui.close()
        self.assertTrue(self.root.winfo_exists())
        self.await_result()
        self.assertIn('Verified 2 files',self.ui.status.get())
        self.assertEqual(verify(self.pkg,self.report,self.digest),self.files)
        self.assertFalse(self.dst.exists())
        self.ui.fields['digest'].set('0'*64)
        self.assertIn('Inputs changed',self.ui.status.get())
        self.click('Verify package');self.await_result()
        self.assertIn('receipt digest mismatch',self.ui.status.get())
        self.assertNotIn('partial staging',self.ui.status.get())
        self.assertTrue(self.errors)

    def test_stage_requires_explicit_confirmation_and_reverifies(self):
        with patch('package_assistant.messagebox.askyesno',return_value=False):
            self.click('Stage verified package')
        self.assertFalse(self.ui.busy);self.assertFalse(self.dst.exists())
        with patch('package_assistant.messagebox.askyesno',return_value=True):
            self.click('Stage verified package')
        self.await_result()
        self.assertIn('Staged and reverified 2 files',self.ui.status.get())
        self.assertEqual(verify(self.dst,self.report,self.digest),self.files)
        self.assertEqual(verify(self.pkg,self.report,self.digest),self.files)
        with patch('package_assistant.messagebox.askyesno',return_value=True):
            self.click('Stage verified package')
        self.await_result()
        self.assertIn('Operation refused',self.ui.status.get())
        self.assertEqual(verify(self.dst,self.report,self.digest),self.files)

    def test_wrong_digest_and_tamper_refuse_without_destination(self):
        self.ui.fields['digest'].set('x'*64)
        self.click('Verify package')
        self.assertFalse(self.ui.busy);self.assertTrue(self.errors)
        self.ui.fields['digest'].set(self.digest)
        (self.pkg/'resource'/'data.txt').write_bytes(b'tampered')
        with patch('package_assistant.messagebox.askyesno',return_value=True):
            self.click('Stage verified package')
        self.await_result()
        self.assertIn('package inventory mismatch',self.ui.status.get())
        self.assertFalse(self.dst.exists())

    def test_worker_start_failure_restores_controls(self):
        with patch('package_assistant.threading.Thread.start',side_effect=RuntimeError('synthetic refusal')):
            self.click('Verify package')
        self.assertFalse(self.ui.busy)
        self.assertTrue(all(str(c.cget('state'))=='normal' for c in self.ui.controls))
        self.assertIn('could not start',self.ui.status.get())
        self.assertFalse(self.dst.exists())
        self.assertEqual(verify(self.pkg,self.report,self.digest),self.files)

if __name__=='__main__':
    if sys.platform!='win32':
        raise SystemExit('native Windows widget qualification only')
    result=unittest.main(verbosity=2,exit=False).result
    if not result.wasSuccessful():raise SystemExit(1)
    print('ALPHA56_GUI_ACCEPTED tests='+str(result.testsRun)+' real_widgets=true inert_fixture=true service_installed=false')
