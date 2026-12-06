# V8 client distribution notice review (2026-12-06)

Status: **experimental archive only — distribution review incomplete**.

The retained client ZIP (artifact 15976021156) has SHA-256 f0d61d2e0dc32ae5491f604b72eec42a06f880b02bbf4a12d046885dda8bac60, 73 members including its manifest, and no license/notice-named files. Keep these original bytes unchanged.

## Attribution

Include the repository root LICENSE verbatim (MIT, Copyright (c) 2026 Maher Daoud-Brikci) in the eventual distribution candidate.

## Source-based notice inventory

Reference: [CPython 3.15.2 Windows external dependencies](https://github.com/python/cpython/blob/5e58eaad7c58df58dfa8ea549c87996e01dd1077/PCbuild/get_externals.bat). The version declarations are evidence of source-build dependencies, not proof of the exact provenance of every archived DLL.

The adjacent THIRD-PARTY-CANDIDATE.txt contains eleven upstream license texts pinned to commit and Git blob IDs: CPython, PyInstaller (including its bootloader exception), OpenSSL, bzip2, libffi, mpdecimal, Tcl, Tk, XZ Utils, zlib-ng and Zstandard. This collection must not be described as a complete set of distribution notices.

## Remaining admission items

- Map each delivered native binary and embedded module to its actual upstream version and license. Confirm the Python Windows installer/binary dependency notices, including Expat and LibTomMath, and whether Tcl/Tk and XZ carry additional component-specific notices.
- Verify applicable Microsoft UCRT and Visual C++ redistribution terms for the packaged API-set DLLs, ucrtbase.dll and VCRUNTIME140.dll; do not treat them as MIT.
- Verify PyInstaller runtime hooks and any bundled third-party components, including the exact hooks-contrib release where relevant.
- Determine if any included component requires additional notices, corresponding source or other distribution obligations, and satisfy those obligations.
- Include the project LICENSE and reviewed third-party notices in a separate candidate artifact. Record its source, manifest and SHA-256; requalify it. Do not modify or relabel the original V8 ZIP.
- Complete frozen V8/V7 native Windows interoperability with the original security acceptance criteria. The existing hosted-only SCM laboratory must not be run by impersonating a hosted runner on a personal PC.

No release approval, paid action, build, production deployment or interoperability assertion is made by this preparatory notice collection.
