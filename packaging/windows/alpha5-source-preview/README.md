# QryptPath MSP — Alpha 5.3 source preview

Copyright (c) 2026 Maher Daoud-Brikci. QryptPath source is MIT licensed; see LICENSE.

**Synthetic evaluation only. Not a customer-data product or an autonomous installer.**
Alpha 5.2 passed real Windows SCM registration/removal recovery, two service cycles
and receipt verification. This source preview is not a signed binary release.

## Rebuild on Windows x64

Use a disposable Windows VM and CPython 3.14.10 x64. The preview contains only
QryptPath source, the exact SQLCipher requirement, and build/test instructions.
No third-party wheels, DLLs, executable, databases, credentials, keys, or
service state are included. Verify MANIFEST.json using the included verifier,
with the ZIP SHA-256 retained independently from the download.

From the extracted source directory, in a normal non-administrator PowerShell:
```powershell
py -3.14 -m venv .build-env
$python = ".\.build-env\Scripts\python.exe"
& $python -c "import sys,struct; assert sys.version_info[:3]==(3,14,10) and struct.calcsize('P')==8 and sys.platform=='win32'"
if ($LASTEXITCODE -ne 0) { throw 'Python version refused' }
& $python -m pip install --only-binary=:all: --require-hashes --no-deps -r requirements-sqlcipher-lts-win-cp314-x64.txt
if ($LASTEXITCODE -ne 0) { throw 'SQLCipher dependency refused' }
& $python -m pip install --only-binary=:all: --no-deps -r requirements-alpha5-build.txt
if ($LASTEXITCODE -ne 0) { throw 'Build dependency refused' }
& $python -m pip check
if ($LASTEXITCODE -ne 0) { throw 'Dependency mismatch' }
& $python -m PyInstaller --noconfirm --clean --onedir --console --noupx --name QryptPath-MSP-Server --paths . --collect-all sqlcipher3 --copy-metadata rotki-pysqlcipher3 packaging/windows/msp_alpha5_lab_launcher.py
if ($LASTEXITCODE -ne 0) { throw 'Build failed' }
```

The build tool versions are pinned, but their wheels are not yet hash-pinned;
do not interpret this recipe as a bit-reproducible or supply-chain-attested
build. The result is a local unsigned synthetic service executable, not a
redistributable release. The hosted-only provisioning/registration test scripts
are included for inspection; they deliberately refuse ordinary machines.
Do not remove their guards, elevate the build, or run the service on real data.

## Release gates

- Alpha 5.2 evidence: https://github.com/mmxb88/QryptPath/actions/runs/47753586685
- CPython, PyInstaller bootloader, Python wrapper, statically linked SQLCipher
  and OpenSSL, and all other bundled components require exact-version notice
  inventory before binary redistribution.
- Operational keys are ACL-protected raw files in this pilot; DPAPI protects
  the installation recovery key only.
- Account/ACL provisioning, general-purpose installation, signing and
  independent key/anchor custody remain separate gates.

The source archive is a reproducible packaging of the exact qualified source
overlay (not a new native build qualification). No deployment or installation
is performed by creating or verifying this archive.
