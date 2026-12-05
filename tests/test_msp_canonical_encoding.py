"""R5.53 canonical encoding compatibility and concurrency."""
import concurrent.futures
import json
import random
import unittest
from qryptpath.msp_sqlite import encode


def reference(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'),
                      ensure_ascii=True, allow_nan=False)


class CanonicalEncodingTests(unittest.TestCase):
    def test_audit_rows(self):
        rng = random.Random(53)
        for i in range(1024):
            row = (i, 10**12, 'read', 'ok', 'alice', 'tenant',
                   ''.join(rng.choices('abcdef0123456789', k=64)))
            self.assertEqual(encode(row), reference(row))

    def test_nested_and_unicode(self):
        for value in (None, True, False, -1, 0, 2**63-1, 1.5, -0.0,
                      '', 'é\ud800', {}, [], [1,2], {1:'one',2:'two'},
                      {'b':[None,True,-1,1.5,'é\ud800'],'a':{'q':0}},
                      {'line':'\n\t\u0000','emoji':'🌐'}):
            self.assertEqual(encode(value), reference(value))

    def test_rejection_parity(self):
        cycle = []
        cycle.append(cycle)
        for value in (float('nan'),float('inf'),-float('inf'),cycle,
                      {'x':object()}, {1:'x','a':'y'}):
            try:
                reference(value)
            except (ValueError,TypeError) as exc:
                with self.assertRaises(type(exc)):
                    encode(value)
            else:
                self.fail('reference accepted invalid input')
        self.assertEqual(encode({'a':1}), reference({'a':1}))

    def test_concurrent_calls(self):
        values = [{'i':i,'v':[i, None, 'é', {'b':2,'a':1}]}
                  for i in range(2048)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(list(pool.map(encode,values)),
                             list(map(reference,values)))
