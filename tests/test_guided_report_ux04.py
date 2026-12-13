import unittest
from qryptpath.guided_report_ux04 import render_report
from qryptpath.local_crypto_plan_ux02 import SCHEMA


class GuidedReportUX04(unittest.TestCase):
    def fixture(self):
        return {
            "schema": SCHEMA,
            "summary": {"observed": 1, "unknown": 1, "missing": 0, "unsupported": 0, "refused": 0},
            "coverage": [{"scope": "local_machine_root", "status": "unknown", "count": None}],
            "observations": [{"kind": "certificate", "label": "RSA / ?", "raw": "<script>unexpected-priv</script>"}],
            "tenant": "private-org-name",
        }

    def test_two_languages_semantic_headings_no_raw_data_or_remote_links(self):
        for lang,title in (("fr","Bilan cryptographique local"),("en","Local cryptographic report")):
            raw=render_report(self.fixture(),language=lang).decode()
            self.assertIn(f'<html lang="{lang}">',raw)
            self.assertIn(f"<h1>{title}</h1>",raw)
            self.assertIn("<dl>",raw)
            self.assertIn("default-src 'none'",raw)
            for prohibited in ("<script", "http:", "https:", "private-org-name","unexpected-priv"):
                self.assertNotIn(prohibited,raw)

    def test_refuse_unapproved_source_and_malformed_language(self):
        inv=self.fixture()
        inv["coverage"][0]["scope"]="a private task"
        with self.assertRaises(ValueError): render_report(inv,language="fr")
        with self.assertRaises(ValueError): render_report(self.fixture(),language="other")

    def test_appendix_is_opt_in_safe_and_dependencies_are_explained(self):
        for lang,title,dependency in (("fr","Annexe technique","À vérifier d’abord"),
                                      ("en","Technical appendix","Verify first")):
            basic=render_report(self.fixture(),language=lang).decode()
            complete=render_report(self.fixture(),language=lang,technical=True).decode()
            self.assertNotIn(title,basic)
            self.assertIn(f"<h2>{title}</h2>",complete)
            self.assertIn(dependency,complete)
            self.assertNotIn("unexpected-priv",complete)
        with self.assertRaises(ValueError):
            render_report(self.fixture(),language="fr",technical=1)
