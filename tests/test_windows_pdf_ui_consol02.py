"""Use the actual Desktop Tk PDF panel and NTFS publication boundary."""
import io
import os
from pathlib import Path
import secrets
import tempfile
import time
import unittest
from unittest.mock import patch

from qryptpath.desktop_guided_local_07 import attach_guided_windows_local
from qryptpath.desktop_review_04 import Grant
from qryptpath.guided_report_pdf_consol02 import pdf_available
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from test_guided_report_pdf_consol02 import fixture


@unittest.skipUnless(os.name=="nt","native Windows PDF UI and NTFS")
class NativeConsol02PdfUI(unittest.TestCase):
    def test_confirmed_pdf_emits_private_fr_with_optional_appendix(self):
        from pypdf import PdfReader
        from test_windows_quality_index05 import set_runner_private_token_owner
        import tkinter as tk

        self.assertTrue(pdf_available(),"approved PDF renderer required for native UI qualification")
        set_runner_private_token_owner()
        tenant="pdf-consol02-fixture"
        grant=Grant(tenant,"admin","pdf-test")
        with tempfile.TemporaryDirectory() as folder:
            work=Path(folder)
            private=create_windows_private_root(work/"Index",authorized=True)
            export=create_windows_private_root(work/"Reports",authorized=True)
            key=wrap_dpapi(secrets.token_bytes(32),tenant,authorized=True)
            with WindowsEncryptedQualityIndex(private/"lab.qpi",tenant,wrapped_key=key,create=True,authorized=True) as index:
                with patch("qryptpath.local_crypto_inventory_ux02.collect_local",lambda **_:fixture()):
                    root=tk.Tk()
                    try:
                        root.geometry("1024x768")
                        f=attach_guided_windows_local(root,index,lambda:grant,language="fr",report_directory=export)
                        f.pack(fill="both",expand=True)
                        root.update()
                        w=f.nametowidget
                        w("authorize").invoke()
                        w("analyze").invoke()
                        limit=time.monotonic()+10
                        while w("export_pdf").instate(["disabled"]) and time.monotonic()<limit:
                            root.update()
                            time.sleep(.015)
                        self.assertFalse(w("export_pdf").instate(["disabled"]))
                        w("report").invoke()
                        self.assertEqual(list(export.iterdir()),[])
                        w("export_pdf").invoke()
                        self.assertIn(".pdf",w("export_consent").cget("text"))
                        self.assertEqual(list(export.iterdir()),[])
                        w("discard_export").invoke()
                        self.assertEqual(list(export.iterdir()),[])
                        w("export_pdf").invoke()
                        w("export_technical").invoke()
                        w("confirm_export").invoke()
                        reports=list(export.glob("*.pdf"))
                        self.assertEqual(len(reports),1)
                        self.assertEqual(list(export.iterdir()),reports)
                        reader=PdfReader(io.BytesIO(reports[0].read_bytes()),strict=True)
                        self.assertGreaterEqual(len(reader.pages),2)
                        text=" ".join(p.extract_text() for p in reader.pages)
                        self.assertIn("Bilan cryptographique local",text)
                        self.assertIn("Annexe technique",text)
                        self.assertNotIn("CUSTOMER-NAME-PRIVATE",text)
                        self.assertFalse(reader.is_encrypted)
                    finally:
                        root.destroy()
        print("CONSOL02_PDF_UI preview_no_write=1 cancelled_no_write=1 fr_appendix=1 private_ntfs=1 format=plaintext",flush=True)
