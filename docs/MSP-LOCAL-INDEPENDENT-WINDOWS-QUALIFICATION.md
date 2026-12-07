# Independent Windows workstation qualification — source build

This procedure evaluates the exact previously qualified source revision
`c78f3c0aaa89136de55a70b22ec264bbe13de1af` on an independent workstation.
It does not install a Windows service, change system security settings,
publish binaries, or imply commercial distribution approval.

## Preconditions

A disposable trusted Windows x64 test environment, Git, CPython 3.14.10 x64,
a compatible Microsoft VC v14 x64 runtime, and access to official PyPI for
wheel acquisition. Confirm the Python version and architecture before starting.
Do not use production/customer data. If a prerequisite is missing, stop;
do not silently use a different interpreter or disable security controls.

## Automated independent qualification (preferred)

Download the reviewed [standalone helper](../packaging/windows/qualify_security_r1_workstation.py) from commit 6d32a38422056cbd5ef325900c20e70d4ff18088. Inspect it before running. It requires Git and CPython 3.14.10 x64 already installed and an interactive non-elevated Windows session. Choose an existing private local parent directory with reviewed ACLs; the output folder itself must not exist.

```powershell
py -3.14 .\qualify_security_r1_workstation.py
py -3.14 .\qualify_security_r1_workstation.py --run --output "$env:LOCALAPPDATA\QryptPath-Security-R1-qualification"
```

The first command is a read-only prerequisite check. The second fetches the exact source, installs only hash-locked wheels into a fresh virtual environment, builds the original local test application, checks the native window and synthetic diagnostic, and saves `qualification.json` plus the file inventory in `build-evidence/build-evidence.json` under the chosen directory. No administrator elevation, global package installation, service installation, deletion of existing folders or publication. Stop on any failure; preserve partial evidence and choose a new directory for any explicitly authorized retry. The helper is published but has not yet executed on an independent Windows computer. It does not qualify the trimmed public ZIP or replace the manual GUI checks below.

## Build from the verified security refresh source

Cryptography 51.0.1 / OpenSSL 4.1.1 was qualified in run 47909232113. The separate cross-version recovery test 47909527743 passed using Cryptography 46.0.4 and 51.0.1 on hosted Windows. These do not establish compatibility on this independent workstation.

Run in PowerShell from a new working directory. The commands stop on explicit
native command failure; do not proceed after an error.

```powershell
$ErrorActionPreference = 'Stop'
function Check-Native {
    if ($LASTEXITCODE -ne 0) { throw "Native command failed: $LASTEXITCODE" }
}
git clone https://github.com/mmxb88/QryptPath.git QryptPath-local-qualification
Check-Native
Set-Location QryptPath-local-qualification
git checkout --detach c78f3c0aaa89136de55a70b22ec264bbe13de1af
Check-Native
if ((git rev-parse HEAD) -ne 'c78f3c0aaa89136de55a70b22ec264bbe13de1af') {
    throw 'Source revision mismatch'
}
py -3.14 -c "import sys,sysconfig; assert sys.version_info[:3]==(3,14,10) and sysconfig.get_platform()=='win-amd64'"
Check-Native
$env:PIP_CONFIG_FILE = 'NUL'
py -3.14 -I -m pip --isolated --disable-pip-version-check download --index-url https://pypi.org/simple --only-binary=:all: --no-deps --require-hashes -r packaging/windows/local-suite-requirements-security-r1.txt -d wheelhouse
Check-Native
if (@(Get-ChildItem wheelhouse -File).Count -ne 11) { throw 'Wheel count mismatch' }
py -3.14 -m venv build-env
Check-Native
$python = '.\build-env\Scripts\python.exe'
& $python -I -m pip --isolated --disable-pip-version-check install --no-index --find-links wheelhouse --only-binary=:all: --no-deps --require-hashes -r packaging/windows/local-suite-requirements-security-r1.txt
Check-Native
& $python -m pip check
Check-Native
& $python -I -m PyInstaller --noconfirm --clean --onedir --console --noupx --name QryptPath-MSP-Local --paths . --collect-all sqlcipher3 --copy-metadata rotki-pysqlcipher3 --add-data 'collectors/msp_windows_certificates_v2.ps1:collectors' packaging/windows/msp_local_suite_launcher.py
Check-Native
& $python -B tests/windows_frozen_local_suite_smoke.py dist/QryptPath-MSP-Local/QryptPath-MSP-Local.exe
Check-Native
& $python -B tests/windows_frozen_local_suite_diagnostic.py dist/QryptPath-MSP-Local build-evidence 'c78f3c0aaa89136de55a70b22ec264bbe13de1af'
Check-Native
Get-FileHash -Algorithm SHA256 dist/QryptPath-MSP-Local/QryptPath-MSP-Local.exe
```

This builds the original full local test package, not the public system-runtime
derivative. The existing hosted-only derivation safeguards remain unchanged.
Do not redistribute the output. A fresh build may produce a different binary
hash from hosted evidence: compare its own recorded file inventory, not an old
hash as a universal expected output.

## Manual qualification

Launch the locally built executable with `--synthetic-only`.
Follow [the evaluation guide](MSP-LOCAL-WINDOWS-PREVIEW.md) using separate
private test directories and fictional inventory only. Record Windows version,
architecture, interpreter version, diagnostic result, and whether the first-run
wizard, login/import, backup, restore and reopened portfolio worked.
Do not capture passwords, recovery keys, private path names or real inventory.
If any check fails, stop and retain the isolated test evidence.

The commands above are derived from the successful hosted workflow, but this
independent workstation procedure itself has not yet been executed. No clean
machine compatibility or redistribution clearance is claimed.
