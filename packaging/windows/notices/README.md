# Windows redistribution review — not clearance

QryptPath authored source remains MIT. Bundled third-party material keeps its own licenses. The exact upstream notices in this directory were retrieved from tagged sources:

- SQLCipher 4.20.0: https://github.com/sqlcipher/sqlcipher/blob/v4.20.0/LICENSE.txt (Git blob 3f71443161b6ff424ca4f335e910469f46ed4c44).
- sqlcipher3 0.6.5: https://github.com/coleifer/sqlcipher3/blob/0.6.5/LICENSE (17014989f9494d0e90cfab0dcb74f61e39325844).
- PyInstaller 6.22.3: https://github.com/pyinstaller/pyinstaller/blob/v6.22.3/COPYING.txt (d6caec5ab5778c36bd7e26d8d7a48eba1ac23dee).
- OpenSSL 3.6.0: https://github.com/openssl/openssl/blob/openssl-3.6.0/LICENSE.txt (49cc83d2ee29d13453188217f0e4edd70c7f842f). The sqlcipher3 tag specifies OpenSSL 3.6.0 in conanfile.py; confirm the installed binary's actual provider version before distribution. CPython may bundle a different OpenSSL version.

SQLCipher Community attribution: SQLCipher is Copyright (c) 2008-2026, ZETETIC, LLC and is used under the terms of the BSD-style license. https://www.zetetic.net/sqlcipher/community/

Release gates: inspect actual frozen file inventory, confirm both crypto versions and their applicable notices, collect Python/Tcl/Tk and all other bundled runtime notices, verify any compiler/runtime redistributable terms, and assess Inno Setup commercial-use licensing (https://jrsoftware.org/inno-setup/purchase). The publisher requests purchase for commercial use; no purchase or commercial license is claimed. The test compiler may be used only within the applicable terms. No commercial publication approved by this document. A source reference and hash are not proof of wheel build provenance. The portable candidate and installer remain experimental, unsigned and not independently audited.
