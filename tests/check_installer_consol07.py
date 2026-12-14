"""Reopen the unchanged encrypted fixture from the installed application."""
import os
from pathlib import Path
import runpy
from qryptpath.main import LocalProfiles, _local_root
if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_OS") != "Windows":
    raise SystemExit("Hosted Windows fixture only")
runner=Path(os.environ["RUNNER_TEMP"])
runpy.run_path(str(runner/"qualify-c06.py"))["normalize_disposable_owner"]()
ctx,index,_ = LocalProfiles(_local_root()).open("c07-installer-fixture")
with ctx:
    assert index.verify_integrity()
print("C07 reopened NTFS/DPAPI/SQLCipher workspace")
