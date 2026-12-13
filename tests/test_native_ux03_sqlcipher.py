"""Windows integration: previous index stays encrypted and the scan never writes to it."""
import os
from pathlib import Path
import platform
import secrets
import statistics
import tempfile
import time
import unittest

from qryptpath.desktop_guided_local_07 import attach_guided_windows_local
from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root


@unittest.skipUnless(os.name == "nt", "Disposable native Windows runner")
class NativeUX03SqlCipher(unittest.TestCase):
    def test_native_scan_and_search_use_same_encrypted_candidate_without_writing(self):
        import tkinter as tk
        from test_windows_quality_index05 import set_runner_private_token_owner

        set_runner_private_token_owner()
        self.assertIn(platform.machine().upper(), ("AMD64", "X86_64"))
        tenant = "ux03-lab"
        grant = [Grant(tenant, "reviewer", "native-run")]
        with tempfile.TemporaryDirectory() as d:
            private = create_windows_private_root(Path(d)/"Private", authorized=True)
            key = wrap_dpapi(secrets.token_bytes(32), tenant, authorized=True)
            with WindowsEncryptedQualityIndex(private/"ux03.qpi", tenant, wrapped_key=key,
                                              create=True, authorized=True) as index:
                self.assertTrue(index.cipher_version.startswith("4."))
                for start in range(0, 10_000, 1000):
                    raw = encode(dict(schema="qryptpath-public-certificates-1", total=1000, rows=[
                        dict(sha256=f"{i:064x}",public_key_oid="1.2.840.113549.1.1.1",
                             signature_oid="1.2.840.113549.1.1.11")
                        for i in range(start,start+1000)]))
                    index.add_source("fixture","machine",raw,tenant=tenant,authorized=True)
                size = lambda: index.db.execute("SELECT COUNT(*) FROM observation").fetchone()[0]
                self.assertEqual(size(), 10_000)
                before = index.db.total_changes
                review = WindowsRevocableReview(index, lambda: grant[0])
                timings=[]
                for i in range(1,10_000,199):
                    fp=f"{i:064x}"
                    start=time.perf_counter()
                    rows=review.search(grant[0],fp,"",0,41)
                    timings.append((time.perf_counter()-start)*1000)
                    self.assertEqual([r["fingerprint"] for r in rows],[fp])
                root=tk.Tk()
                try:
                    root.geometry("1024x768")
                    f=attach_guided_windows_local(root,index,lambda:grant[0],language="fr")
                    f.pack(fill="both",expand=True)
                    root.update()
                    w=f.nametowidget
                    self.assertTrue(w("analyze").instate(["disabled"]))
                    w("authorize").invoke()
                    clock=time.perf_counter()
                    w("analyze").invoke()
                    while w("report").instate(["disabled"]) and time.perf_counter()-clock<75:
                        root.update()
                        time.sleep(.012)
                    native_ms=(time.perf_counter()-clock)*1000
                    self.assertFalse(w("report").instate(["disabled"]))
                    w("report").invoke()
                    self.assertGreater(len(w("result").get("1.0","end").strip()),60)
                    self.assertEqual(size(), 10_000)
                    self.assertEqual(index.db.total_changes,before)
                    self.assertEqual(sorted(p.name for p in private.iterdir()),
                        sorted(p.name for p in private.iterdir() if p.name.startswith("ux03.qpi")))
                    grant[0]=Grant("another-tenant","reviewer","revoked")
                    stop=time.perf_counter()+3
                    while index.db is not None and time.perf_counter()<stop:
                        root.update()
                        time.sleep(.02)
                    self.assertIsNone(index.db)
                    self.assertTrue(w("report").instate(["disabled"]))
                    self.assertFalse(w("result").get("1.0","end").strip())
                    q=sorted(timings)
                    print(f"UX03_ENCRYPTED existing_synthetic_rows=10000 lookups={len(q)} median_ms={statistics.median(q):.3f} "
                          f"p95_ms={q[(len(q)*95+99)//100-1]:.3f} native_scan_ms={native_ms:.1f} "
                          "index_write_delta=0 revoked_report=cleared",flush=True)
                finally:
                    root.destroy()
