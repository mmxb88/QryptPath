# Windows redistribution review — not clearance

QryptPath authored source remains MIT. Bundled third-party material keeps its own licenses. The exact upstream notices in this directory were retrieved from tagged sources:

- SQLCipher 4.20.0: https://github.com/sqlcipher/sqlcipher/blob/v4.20.0/LICENSE.txt (Git blob 3f71443161b6ff424ca4f335e910469f46ed4c44).
- sqlcipher3 0.6.5: https://github.com/coleifer/sqlcipher3/blob/0.6.5/LICENSE (17014989f9494d0e90cfab0dcb74f61e39325844).
- PyInstaller 6.22.3: https://github.com/pyinstaller/pyinstaller/blob/v6.22.3/COPYING.txt (d6caec5ab5778c36bd7e26d8d7a48eba1ac23dee).
- OpenSSL 3.6.0: https://github.com/openssl/openssl/blob/openssl-3.6.0/LICENSE.txt (49cc83d2ee29d13453188217f0e4edd70c7f842f). The sqlcipher3 tag specifies OpenSSL 3.6.0 in conanfile.py; confirm the installed binary's actual provider version before distribution. CPython may bundle a different OpenSSL version.

SQLCipher Community attribution: SQLCipher is Copyright (c) 2008-2026, ZETETIC, LLC and is used under the terms of the BSD-style license. https://www.zetetic.net/sqlcipher/community/

Release gates: inspect actual frozen file inventory, confirm both crypto versions and their applicable notices, collect Python/Tcl/Tk and all other bundled runtime notices, verify any compiler/runtime redistributable terms, and assess Inno Setup commercial-use licensing (https://jrsoftware.org/inno-setup/purchase). The publisher requests purchase for commercial use; no purchase or commercial license is claimed. The test compiler may be used only within the applicable terms. No commercial publication approved by this document. A source reference and hash are not proof of wheel build provenance. The portable candidate and installer remain experimental, unsigned and not independently audited.

## Exact archive review, 5 December 2026 (Toronto)

GitHub Actions run 47604385518 independently downloaded artifact 15968661012, verified its outer digest and inner payload digest, and compared all 1,018 paths, lengths and SHA-256 values. SQLCipher reports OpenSSL 3.6.0; Python reports OpenSSL 3.0.16. The separate 3.0.16 upstream license was retrieved from https://github.com/openssl/openssl/blob/openssl-3.0.16/LICENSE.txt (blob 49cc83d2ee29d13453188217f0e4edd70c7f842f). The verified historical archive predates that second notice. Native files also include SQLite, Tcl/Tk, libffi, zlib, CPython extension modules (bz2, lzma, decimal), VCRUNTIME140, UCRT and Windows API-set DLLs. Exact version identification and redistribution review for these components remain open. The CPython distribution license may incorporate other notices, but their actual coverage must be inspected; do not infer completeness from filenames. No release or license clearance follows from file integrity alone.

To minimize redistribution of system components, evaluate a distinct Windows 10+ portable profile omitting only the Windows API-set forwarders and ucrtbase.dll. Verify its actual behavior after extraction on Windows; preserve original candidate unchanged. Do not remove VCRUNTIME140.dll without a separately demonstrated prerequisite or redistribution review. A hosted Windows runner is not a clean Windows 10 install.

## System-runtime derivative accepted

Run 47604575102, artifact 15968223978, verifies the 14,530,008-byte portable archive SHA-256 b1513829771c85cae659390769a4ec6fb50b2423a86504672028a31611d96249. Removed 44 Microsoft DLLs, retained 974 original files byte-for-byte, added two files. Windows NT 10.0.26100.0 with system VCRUNTIME 14.52.37029.0 and UCRT 10.0.26100.33648 passed frozen smoke and local certificate collection. No Microsoft binaries are newly redistributed in this profile. Windows 10 clean installation remains unqualified.

CPython 3.12.10 was recorded by setup-python in the original build. Its exact tagged PCbuild/get_externals.bat (https://github.com/python/cpython/blob/v3.12.10/PCbuild/get_externals.bat, blob 32bb5bf0f77d2596d97f08858cac4a7c280e13b4) declares SQLite 3.49.1.0, Tcl/Tk 8.6.15.0, libffi 3.4.4, bzip2 1.0.8, xz 5.2.5, zlib 1.3.1 and OpenSSL 3.0.16. Added exact CPython license and corresponding source dependency notices from python/cpython-source-deps at those tags. These are declared build inputs, not independently established embedded binary versions. SQLite public-domain dedication and any PyInstaller runtime-hook Apache notices, bundled CPython third-party notices, and exact binary provenance still require review. This commit adds notices to source only, not the previously qualified archive. No release approval or paid installer license is implied.
