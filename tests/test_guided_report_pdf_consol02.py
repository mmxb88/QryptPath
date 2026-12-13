import importlib.util
import io
import unittest
from unittest.mock import patch

from qryptpath import guided_report_pdf_consol02 as pdf
from qryptpath.windows_guided_report_pdf_consol02 import publish_private_pdf


def fixture():
    return dict(
        schema="qryptpath-local-crypto-inventory-ux02",
        summary=dict(observed=100000000, unknown=1, missing=1, unsupported=1, refused=1),
        coverage=[dict(scope=key, status="observed", count=100000000)
                  for key in ("current_user_ca", "local_machine_root", "windows_system_files",
                              "windows_installed_apps", "qryptpath_process_modules", "windows_runtime_configuration")],
        observations=[dict(kind="certificate", label="RSA / HISTORICAL-CUSTOMER",
                           subject="CUSTOMER-NAME-PRIVATE"),
                      dict(kind="application", label="PRIVATE-KIT-API-KEY",
                           endpoint="https://redact-me.invalid/customer")],
        location="C:\\Private\\Finance",
        email="sensitive-operator@example.invalid",
    )


class OfflinePdfTests(unittest.TestCase):
    def test_absent_backend_and_permission_fail_before_publication(self):
        with patch.object(pdf, "pdf_available", return_value=False):
            with self.assertRaises(RuntimeError):
                pdf.render_report_pdf(fixture(), language="fr")
        with self.assertRaises(PermissionError):
            publish_private_pdf(None, None, None, None, None, consent=1)

    def test_summary_bounds_and_unexpected_markup(self):
        d = fixture()
        d["summary"]["observed"] = 100000001
        with self.assertRaises(ValueError):
            pdf.render_report_pdf(d, language="fr")
        for markup in ('<a href="file:///secret">x</a>', '<img src="https://example.invalid/a"/>',
                       '<p onclick="f()">non</p>', '<p><b>outside model</b></p>'):
            with patch.object(pdf, "render_report", return_value=("<main><h1>Report</h1>" + markup + "</main>").encode()):
                with self.assertRaises(ValueError):
                    pdf.render_report_pdf(fixture(), language="fr")

    @unittest.skipUnless(pdf.pdf_available() and importlib.util.find_spec("pypdf"),
                         "approved ReportLab and independent pypdf parser needed")
    def test_french_english_multipage_no_attachments_links_or_identifying_data(self):
        from pypdf import PdfReader
        for language, title, recommendation, appendix in (
            ("fr", "Bilan cryptographique local", "Relier applications et dépendances", "Annexe technique"),
            ("en", "Local cryptographic report", "Link applications to dependencies", "Technical appendix"),
        ):
            with self.subTest(language=language):
                normal = pdf.render_report_pdf(fixture(), language=language)
                expanded = pdf.render_report_pdf(fixture(), language=language, technical=True)
                for blob, include_appendix in ((normal, False), (expanded, True)):
                    reader = PdfReader(io.BytesIO(blob), strict=True)
                    self.assertFalse(reader.is_encrypted)  # plaintext, private destination/firewall owned by publisher
                    self.assertGreaterEqual(len(reader.pages), 2)
                    self.assertLessEqual(len(reader.pages), pdf.MAX_PAGES)
                    self.assertFalse(set(reader.trailer["/Root"]) & {"/AcroForm", "/Names", "/OpenAction", "/AA"})
                    strings = []
                    for index, page in enumerate(reader.pages, 1):
                        self.assertNotIn("/Annots", page)
                        text = page.extract_text()
                        self.assertIn(f"Page {index}", text)
                        strings.append(text)
                    s = "\n".join(strings)
                    self.assertIn(title, s)
                    self.assertIn(recommendation, s)
                    self.assertEqual(appendix in s, include_appendix)
                    for marker in ("HISTORICAL-CUSTOMER", "CUSTOMER-NAME-PRIVATE", "PRIVATE-KIT-API-KEY",
                                   "redact-me.invalid", "Private", "sensitive-operator"):
                        self.assertNotIn(marker, s)
                        self.assertNotIn(marker.encode(), blob)
                self.assertEqual(normal, pdf.render_report_pdf(fixture(), language=language))

    @unittest.skipUnless(pdf.pdf_available(), "approved ReportLab needed")
    def test_page_and_byte_limits(self):
        with patch.object(pdf, "MAX_PAGES", 1):
            with self.assertRaisesRegex(ValueError, "page limit"):
                pdf.render_report_pdf(fixture(), language="fr")
        with patch.object(pdf, "MAX_PDF", 2):
            with self.assertRaisesRegex(ValueError, "output bound"):
                pdf.render_report_pdf(fixture(), language="fr")


if __name__ == "__main__":
    unittest.main()
