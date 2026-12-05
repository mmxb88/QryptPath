import base64
import hashlib
import unittest
from html.parser import HTMLParser
from pathlib import Path
from qryptpath.msp_interactive import BUDGETS, STAFF, SCRIPT, build, scenarios

LOG = (Path(__file__).parent/'fixtures'/'r4c-targeted.log').read_bytes()


class Scan(HTMLParser):
    def __init__(self):
        super().__init__(); self.panels={}; self.ids=[]
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if 'id' in a: self.ids.append(a['id'])
        if 'data-scenario' in a: self.panels[a['data-scenario']]='hidden' in a


class InteractiveTests(unittest.TestCase):
    def test_scenarios(self):
        cases=scenarios(LOG); self.assertEqual(len(cases),20)
        for (b,s),d in cases.items():
            r=d['result']; c=r['candidate']
            self.assertFalse(r['migration_ready'])
            self.assertEqual(c['objective'],None if b<100 else [5,5,100] if s==1 else [3,3,100])

    def test_panels(self):
        html=build(LOG); parser=Scan(); parser.feed(html)
        self.assertEqual(parser.panels,{f'{b}-{s}':(b,s)!=(120,1) for b in BUDGETS for s in STAFF})
        self.assertEqual(len(parser.ids),len(set(parser.ids)))
        self.assertIn('Production — non qualifiée',html)
        self.assertEqual(html.count('Aucun calendrier admis'),8)

    def test_script_scope(self):
        html=build(LOG)
        sha=base64.b64encode(hashlib.sha256(SCRIPT.encode()).digest()).decode()
        self.assertIn("script-src 'sha256-"+sha+"'",html)
        self.assertEqual(html.count('<script>'),1)
        self.assertIn('<script>'+SCRIPT+'</script>',html)
        self.assertNotIn('https://',html)
        with self.assertRaises(ValueError): build(LOG+b'!')
