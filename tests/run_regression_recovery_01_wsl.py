"""Stage the current tracked commit via stdin; no WSL host mount needed."""
import base64
import hashlib
import os
from pathlib import Path
import subprocess


PREFIX = b"""set -eu
stage=$(mktemp -d /tmp/qrypt-regression-XXXXXX)
printf 'Disposable stage: %s\\n' "$stage"
base64 -d <<'QRYPT_STAGE_ARCHIVE' | tar -xf - -C "$stage"
"""
SUFFIX = b"""QRYPT_STAGE_ARCHIVE
cd "$stage"
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH="$PWD:$PWD/tests"
python3 --version
python3 -c "import cryptography; print(f'cryptography={cryptography.__version__}')"
s=0
python3 -m unittest -v \\
 test_offline_planner.PlannerTests.test_crypto_component_inventory \\
 test_offline_planner.PlannerTests.test_inventory_supervisor_authenticates_latest_pair \\
 test_offline_planner.PlannerTests.test_windows_logon_task_export || s=$?
python3 tests/run_tls_evidence_02.py || s=$?
exit "$s"
"""


def main():
    if os.name != "nt":
        raise SystemExit("Run from the attached Windows checkout")
    repo = Path(__file__).resolve().parents[1]
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, text=True).strip()
    archive = subprocess.check_output(["git", "archive", "--format=tar", commit], cwd=repo)
    print(f"Tracked commit={commit}; archive_sha256={hashlib.sha256(archive).hexdigest()}", flush=True)
    result = subprocess.run(
        ["wsl.exe", "-d", "Debian", "--cd", "/tmp", "--", "sh", "-s"],
        cwd=repo, input=PREFIX + base64.encodebytes(archive) + SUFFIX
    )
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
