"""Host Tk regression lane; the native scheduler contract lives in native.py."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCHEDULER = "test_offline_planner.PlannerTests.test_native_scheduled_inventory_start_and_cooperative_exit"
ROOT = Path(__file__).resolve().parents[3]


def cases(tree):
    for case in tree:
        if isinstance(case, unittest.TestSuite):
            yield from cases(case)
        else:
            yield case


def worker():
    import tkinter
    import cryptography
    print(f"Host Python {sys.version.split()[0]}, Tk {tkinter.TkVersion}, crypto {cryptography.__version__}", flush=True)
    loader = unittest.TestLoader()
    patterns = ("test_offline_planner.py", "test_tls_evidence*.py", "test_evidence_graph.py", "test_unified_graph.py")
    # Discovered test modules reside in the existing checked-out tests directory.
    full = [test for pattern in patterns for test in cases(loader.discover(str(ROOT / "tests"),
            pattern=pattern))]
    deferred = [test for test in full if test.id() == SCHEDULER]
    if len(deferred) != 1:
        raise RuntimeError("expected precisely one original native scheduler test")
    print(f"Deferred to embedded interpreter: {SCHEDULER}", flush=True)
    selected = unittest.TestSuite(test for test in full if test.id() != SCHEDULER)
    print(f"Explicit host tests={selected.countTestCases()}", flush=True)
    return int(not unittest.TextTestRunner(verbosity=2).run(selected).wasSuccessful())


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--stage", type=Path)
    p.add_argument("--internal-worker", action="store_true")
    args = p.parse_args()
    if args.internal_worker:
        return worker()
    if not args.stage or not (args.stage / "READY").is_file():
        p.error("completed standalone stage required")
    sys.path.insert(0, str(ROOT / "tests"))
    from run_regression_recovery_01 import stage_verified_vendor
    with tempfile.TemporaryDirectory(prefix="qryptpath-runtime-tk-vendor-") as d:
        count = stage_verified_vendor(args.stage, args.stage / "SHA256SUMS", Path(d))
        print(f"Host verified vendor files={count}", flush=True)
        env = dict(os.environ, PYTHONPATH=os.pathsep.join((d, str(ROOT))),
                   PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1")
        return subprocess.run([sys.executable, "-B", __file__, "--internal-worker"], cwd=ROOT, env=env).returncode


if __name__ == "__main__":
    raise SystemExit(main())
