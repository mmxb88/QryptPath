import copy
import unittest
from pathlib import Path
from qryptpath.msp_demo import demo, render

LOG = (Path(__file__).parent/'fixtures'/'r4c-targeted.log').read_bytes()


class MSPDemoTests(unittest.TestCase):
    def test_default_and_parallel(self):
        d=demo(LOG); c=d['result']['candidate']; self.assertEqual(c['objective'],[5,5,100]); self.assertFalse(d['result']['migration_ready'])
        self.assertEqual(demo(LOG,staff=2)['result']['candidate']['objective'],[3,3,100])
        self.assertEqual(len(d['inventory']['assets']),5)

    def test_budget_block(self):
        d=demo(LOG,budget=99); self.assertIsNone(d['result']['candidate']['schedule']); self.assertIn('Aucun calendrier admis',render(d))

    def test_guards(self):
        for log,budget,staff in [(LOG+b'!',120,1),(LOG,True,1),(LOG,120,0)]:
            with self.assertRaises(ValueError): demo(log,budget,staff)

    def test_render(self):
        d=demo(LOG); before=copy.deepcopy(d); html=render(d); self.assertEqual(d,before)
        self.assertIn('Aucune migration autorisée',html); self.assertIn('Production — non qualifiée',html)
        self.assertIn('X25519MLKEM768',html); self.assertNotIn('<script',html); self.assertNotIn('https://',html)
        d['result']['status']='<img src=x onerror=alert(1)>'; self.assertIn('&lt;img',render(d)); self.assertNotIn('<img',render(d))
