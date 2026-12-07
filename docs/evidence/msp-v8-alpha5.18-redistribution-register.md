# Alpha 5.18 — redistribution review register

Status: **candidate; no redistribution approval**. The actual downloaded Alpha5.14 R1 artifact 16048554870 (ZIP SHA256 0c293ec5a0bb0272f94b565b9d82c4898d467d86a1c129738f06b57c9ddc8e7e) was independently opened and its inventory examined. Its 141-file pair contains 128 native files. Applying the subsequent Alpha5.16 exact path selection to the historical inventory excludes 89 Microsoft-runtime-named files, leaving 52 files: 39 native and 13 nonnative. This is a cross-reference, not a claim of identical bytes in subsequent rebuilds.

| Retained native group | Observed origin candidates | Existing notice candidates |
| --- | --- | --- |
| 36 CPython runtime files across both roles | Exact byte matches to CPython 3.14.10 runner files | CPython, OpenSSL, libffi, bzip2, mpdecimal, XZ, zlib-ng, zstd, SQLite, Tcl, Tk, LibTomMath |
| 1 SQLCipher extension | Exact wheel match: rotki-pysqlcipher3 2026.12.1, sqlcipher3/_sqlite3.cp314-win_amd64.pyd | wheel license, SQLCipher Community, bundled OpenSSL and other applicable obligations |
| 2 generated executables | No exact source binary match expected | QryptPath MIT, PyInstaller bootloader exception and runtime obligations |

The 36 runtime-file matches include client and server copies of python314.dll, libcrypto-3.dll, libssl-3.dll, libffi-8.dll, and Python extension modules. The client additionally carries Tcl/Tk, LibTomMath and zlib1.dll. The server carries sqlite3.dll, _sqlite3.pyd and the distinct SQLCipher extension. Native byte matches alone do not prove underlying upstream versions or complete notices.

The 13 nonnative files in the historical derivative include two base_library.zip archives, collector script, project LICENSE in the client, SQLCipher Python modules and metadata/notice files. Embedded modules in the executables and archives still require review. All eight locked wheels contain notice candidates (24 records), but build-only dependencies are not automatically runtime obligations.

## Dossier preparation

notice_dossier.py requires the native review and derivative to refer to the same original pair digest. It validates both original and derivative via the existing gates, checks every native row against exact original hashes, retains the origin candidates of the delivered subset, copies the root MIT LICENSE and 17 existing third-party notice texts into a separate review dossier, records their hashes, and leaves every release-authorization flag false. No application files are altered. Do not reuse the historical review for a different rebuild.

Outstanding: exact upstream/transitive licenses, embedded module inventory, completeness of notices and corresponding-source obligations where applicable, system runtime prerequisites, independent review and release approval. The preparation script is not yet qualified. The Alpha5.17 native lifecycle remains a separate gate; no concurrent build triggered.
