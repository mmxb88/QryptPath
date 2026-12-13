import platform
import sys
import unittest

print("Runtime:", platform.system(), platform.python_version())
patterns = ("test_tls_evidence*.py", "test_evidence_graph.py", "test_unified_graph.py")
suite = unittest.TestSuite(unittest.defaultTestLoader.discover("tests", pattern=p) for p in patterns)
sys.exit(not unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite).wasSuccessful())
