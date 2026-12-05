import base64
import hashlib
import json
import unittest
from html.parser import HTMLParser
from pathlib import Path
from qryptpath.msp_bilingual import build_bilingual, report, SCRIPT_V3
from qryptpath.msp_interactive import scenarios

LOG = (Path(__file__).parent/'fixtures'/'r4c-targeted.log').read_bytes()


class Scan(HTMLParser):
    def __init__(self):
        super().__init__(); self.ids=[]; self.refs=[]; self.payload=[]; self.template=False
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if 'id' in a: self.ids.append(a['id'])
        if 'for' in a: self.refs.append(a['for'])
        if a.get('href','').startswith('#'): self.refs.append(a['href'][1:])
        if tag=='template' and a.get('id')=='report-data': self.template=True
    def handle_endtag(self,tag):
        if tag=='template': self.template=False
    def handle_data(self,data):
        if self.template: self.payload.append(data)


class BilingualTests(unittest.TestCase):
    def test_views(self):
        html=build_bilingual(LOG); p=Scan(); p.feed(html)
        self.assertEqual(len(p.ids),len(set(p.ids))); self.assertTrue(set(p.refs)<=set(p.ids))
        self.assertIn('id="view-fr" lang="fr">',html); self.assertIn('id="view-en" lang="en" hidden>',html)
        self.assertEqual(html.count('data-scenario='),40)
        self.assertIn('No customer infrastructure examined. No migration authorized.',html)
        self.assertIn('Production — not qualified',html); self.assertIn('Production — non qualifiée',html)
        self.assertIn('Export scenario (JSON)',html); self.assertIn('Exporter le scénario (JSON)',html)

    def test_exports(self):
        p=Scan(); p.feed(build_bilingual(LOG)); records=json.loads(''.join(p.payload)); cases=scenarios(LOG)
        self.assertEqual(records,{f'{b}-{s}':report(d) for (b,s),d in cases.items()})
        for key,r in records.items():
            self.assertTrue(r['fictional']); self.assertFalse(r['migration_ready']); self.assertFalse(r['recovery_verified'])
            self.assertFalse(r['production_evidence_verified']); self.assertEqual(r['tenant'],'demo-msp')
            self.assertEqual(r['objective'],None if r['budget']<100 else [5,5,100] if r['staff']==1 else [3,3,100])
            if r['budget']<100: self.assertIsNone(r['schedule'])
            self.assertEqual(len(r['inventory']),5)

    def test_security(self):
        html=build_bilingual(LOG); sha=base64.b64encode(hashlib.sha256(SCRIPT_V3.encode()).digest()).decode()
        self.assertIn("script-src 'sha256-"+sha+"'",html); self.assertEqual(html.count('<script>'),1)
        self.assertIn('<script>'+SCRIPT_V3+'</script>',html); self.assertNotIn('https://',html)
        self.assertNotIn('innerHTML',SCRIPT_V3); self.assertNotIn('fetch(',SCRIPT_V3)
        with self.assertRaises(ValueError): build_bilingual(LOG+b'!')
