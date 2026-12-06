import unittest
from qryptpath.msp_windows_scm import Lifecycle,START_PENDING,RUNNING,STOP_PENDING,STOPPED

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.states=[]
        self.life=Lifecycle(lambda s:self.states.append((s.state,s.controls,s.win32_exit,s.service_exit,s.checkpoint,s.wait_hint)))
    def test_start_stop(self):
        self.life.transition(START_PENDING)
        self.life.transition(RUNNING)
        self.assertEqual(self.life.control(1),0)
        self.assertTrue(self.life.stop.is_set())
        self.life.transition(STOPPED)
        self.assertEqual([s[0] for s in self.states],[2,4,3,1])
        self.assertEqual([s[1] for s in self.states],[0,5,0,0])
        self.assertEqual([s[4] for s in self.states],[1,0,1,0])
    def test_shutdown(self):
        self.life.transition(START_PENDING)
        self.life.transition(RUNNING)
        self.assertEqual(self.life.control(5),0)
        self.assertTrue(self.life.stop.is_set())
    def test_duplicate_stop(self):
        self.life.transition(START_PENDING);self.life.transition(RUNNING)
        self.life.control(1);self.life.control(1)
        self.assertEqual(len(self.states),3)
    def test_initial_failure(self):
        self.life.transition(START_PENDING);self.life.transition(STOPPED,1)
        self.assertEqual(self.states[-1][2:4],(1066,1))
    def test_invalid_transition(self):
        with self.assertRaises(ValueError):self.life.transition(RUNNING)
        self.life.transition(START_PENDING)
        with self.assertRaises(ValueError):self.life.transition(STOP_PENDING)
        self.assertEqual(self.life.control(1),1061)
    def test_unsupported_controls(self):
        self.life.transition(START_PENDING);self.life.transition(RUNNING)
        self.assertEqual(self.life.control(4),0)
        self.assertEqual(self.life.control(2),120)
        self.assertFalse(self.life.stop.is_set())
        self.assertEqual(len(self.states),2)

if __name__=='__main__':unittest.main()
