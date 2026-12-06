import unittest
import v8_install_compensation as c


class Adapter:
    def __init__(self, fail=None, after=False, undo_fail=None):
        self.states = dict.fromkeys(c.STEPS, c.ABSENT)
        self.fail, self.after, self.undo_fail = fail, after, undo_fail
        self.log = []
        self.digest = 'a'*64
    def private_digest(self):
        return self.digest
    def state(self, step):
        return self.states[step]
    def apply(self, step):
        self.log.append(('apply', step))
        if step == self.fail and not self.after:
            raise OSError('before mutation')
        self.states[step] = c.OWNED
        if step == self.fail:
            raise OSError('after mutation')
    def undo(self, step):
        self.log.append(('undo', step))
        if step == self.undo_fail:
            raise OSError('undo refused')
        self.states[step] = c.ABSENT


class Tests(unittest.TestCase):
    def test_success(self):
        a = Adapter()
        self.assertEqual(c.install(a, authorized=True), dict(status='installed-synthetic', installation_authorized=False))
        self.assertEqual(list(a.states.values()), [c.OWNED]*4)
    def test_authorization(self):
        a = Adapter()
        for value in (False, 1, None):
            with self.assertRaises(PermissionError): c.install(a, authorized=value)
        self.assertEqual(a.log, [])
    def test_existing(self):
        for step in c.STEPS:
            a = Adapter(); a.states[step] = c.OTHER
            with self.assertRaises(ValueError): c.install(a, authorized=True)
            self.assertEqual(a.log, [])
    def test_before_each_action(self):
        for i, step in enumerate(c.STEPS):
            a = Adapter(fail=step)
            self.assertEqual(c.install(a, authorized=True)['status'], 'rolled-back')
            self.assertEqual(a.log[i+1:], [('undo', s) for s in reversed(c.STEPS[:i])])
            self.assertEqual(list(a.states.values()), [c.ABSENT]*4)
    def test_after_each_action(self):
        for i, step in enumerate(c.STEPS):
            a = Adapter(fail=step, after=True)
            self.assertEqual(c.install(a, authorized=True)['status'], 'rolled-back')
            self.assertEqual(a.log[i+1:], [('undo', s) for s in reversed(c.STEPS[:i+1])])
            self.assertEqual(list(a.states.values()), [c.ABSENT]*4)
    def test_undo_failure_stops(self):
        a = Adapter(fail='start', after=True, undo_fail='register')
        self.assertEqual(c.install(a, authorized=True)['status'], 'blocked-rollback')
        self.assertEqual(a.log[-2:], [('undo', 'start'), ('undo', 'register')])
        self.assertEqual(a.states['stage'], c.OWNED)
    def test_ambiguous_identity(self):
        a = Adapter()
        def apply(step):
            a.states[step] = c.OTHER
            raise OSError('ambiguous')
        a.apply = apply
        self.assertEqual(c.install(a, authorized=True)['status'], 'blocked-rollback')
        self.assertEqual(a.log, [])
    def test_private_changed(self):
        a = Adapter()
        def apply(step):
            a.states[step] = c.OWNED
            a.digest = 'b'*64
            raise OSError('private changed')
        a.apply = apply
        self.assertEqual(c.install(a, authorized=True)['status'], 'blocked-private-changed')
        self.assertEqual(a.log, [])
    def test_invalid_digest(self):
        a = Adapter(); a.digest = None
        with self.assertRaises(ValueError): c.install(a, authorized=True)
        self.assertEqual(a.log, [])
    def test_readback_refusal(self):
        a = Adapter(); a.apply = lambda step: None
        self.assertEqual(c.install(a, authorized=True)['status'], 'rolled-back')
        self.assertEqual(a.log, [])


if __name__ == '__main__':
    unittest.main(verbosity=2)
