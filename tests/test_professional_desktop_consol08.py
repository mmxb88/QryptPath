import threading
import time
import unittest

from qryptpath.professional_desktop_consol08 import AdmissionWorker, configured_login, mount


class Session:
    def __init__(self):
        self.closed = threading.Event()
        self.org = None
    def organizations(self):
        return ("alpha", "beta")
    def select(self, org):
        assert org in self.organizations()
        self.org = org
    def guard(self, action):
        if self.closed.is_set() or self.org != "beta" or action != "managed-reports":
            raise PermissionError
        from qryptpath.desktop_review_04 import Grant
        return Grant("beta", "reviewer", "temporary")
    def logout(self):
        self.closed.set()


class TestWorker(unittest.TestCase):
    def test_default_no_network(self):
        self.assertIsNone(configured_login(None))
        with self.assertRaises(ValueError):
            configured_login({"issuer": "https://example.com"})

    def test_late_login_discarded_on_reset(self):
        worker = AdmissionWorker()
        entered, release = threading.Event(), threading.Event()
        session = Session()
        def run(cancelled):
            entered.set()
            release.wait(2)
            self.assertTrue(cancelled.is_set())
            return ("alpha",), session
        worker.start("login", run)
        self.assertTrue(entered.wait(2))
        worker.reset()
        release.set()
        self.assertTrue(session.closed.wait(2))
        self.assertIsNone(worker.poll())

    def test_queued_login_discarded_on_reset(self):
        worker = AdmissionWorker()
        session = Session()
        worker.start("login", lambda _: (("alpha",), session))
        end = time.monotonic() + 2
        while worker.results.empty() and time.monotonic() < end:
            time.sleep(.01)
        self.assertFalse(worker.results.empty())
        worker.reset()
        self.assertTrue(session.closed.wait(2))
        self.assertIsNone(worker.poll())


class TestDesktop(unittest.TestCase):
    def test_widgets(self):
        import tkinter as tk
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            if "no display" in str(exc):
                self.skipTest("Native Tk requires a display")
            raise
        self.addCleanup(root.destroy)
        s = Session()
        pane, lock = mount(root, locale="en", login=lambda _: s, back=lambda: None)
        pane.pack()
        signin, org, select, reports, fleet, status, logout = (
            pane.children[k] for k in ("signin", "organization", "select", "reports", "fleet", "status", "signout"))
        def wait(test):
            end = time.monotonic() + 3
            while time.monotonic() < end:
                root.update()
                if test():
                    return
                time.sleep(.01)
            self.fail("expected UI state not reached")
        def message():
            return root.getvar(status.cget("textvariable"))
        self.assertEqual(reports.cget("state").string if hasattr(reports.cget("state"),"string") else str(reports.cget("state")), "disabled")
        signin.invoke()
        wait(lambda: str(org.cget("state")) == "readonly")
        org.set("beta")
        select.invoke()
        wait(lambda: str(reports.cget("state")) == "normal")
        reports.invoke()
        wait(lambda: "Access confirmed" in message())
        fleet.invoke()
        wait(lambda: "Access not confirmed" in message())
        self.assertTrue(s.closed.wait(2))
        logout.invoke()
        self.assertIn("locked", message())
        lock()


if __name__ == "__main__":
    unittest.main()
