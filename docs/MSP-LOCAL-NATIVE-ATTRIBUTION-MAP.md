# Security R1 — native distribution attribution map

Technical review, 2026-12-07. Applies to the 48-file runtime inventory of source c78f3c0aaa89136de55a70b22ec264bbe13de1af. The notice-bearing candidate 47916018847 contained 164 files but its binary was not retained. This is a proposed attribution map, not legal advice or distribution approval.

| Native file(s), relative to _internal unless stated | Attribution candidate | Evidence / limitation |
|---|---|---|
| QryptPath-MSP-Local.exe (root) | MIT project + PyInstaller 6.22.3 COPYING, Apache-2.0 hooks | Generated executable; bootloader and loader exception; 3 observed pyi_rth_* hooks. No standalone uncombined bootloader distributed. |
| _bz2.pyd | CPython + bzip2 1.0.8 | CPython runtime exact match; upstream build pin |
| _cffi_backend.cp314-win_amd64.pyd | cffi 2.1.1 + libffi notice candidate | Exact wheel match; check static dependencies of wheel separately |
| _ctypes.pyd, libffi-8.dll | CPython + libffi 3.4.4 | Runtime matches; build pin and import |
| _decimal.pyd | CPython + mpdecimal 4.0.0 | Runtime match, build pin |
| _hashlib.pyd, _ssl.pyd, libcrypto-3.dll, libssl-3.dll | CPython + OpenSSL 3.5.9 | Runtime matches; CPython build pin |
| _lzma.pyd | CPython + XZ 5.2.5 COPYING | Runtime match; liblzma public domain declared; not XZ command tools; compiler-added code review remains |
| _queue.pyd, _socket.pyd, select.pyd, unicodedata.pyd, python3.dll, python314.dll | CPython 3.14.10 license | Runtime matches |
| _sqlite3.pyd, sqlite3.dll | CPython + SQLite 3.50.4 | Runtime matches, CPython source dependency 3.50.4.0 |
| _tkinter.pyd, tcl90.dll, tcl9tk90.dll, libtommath.dll, zlib1.dll | CPython + Tcl/Tk 9.0.4 + LibTomMath + zlib classic | Runtime matches; CPython binary dependency tcltk-9.0.4.0; both DLLs exactly match official CPython binary dependency bytes; zlib embedded strings identify 1.3.2 |
| _zstd.pyd | CPython + zstd 1.5.7 | Runtime match, build pin |
| cryptography/hazmat/bindings/_rust.pyd | cryptography 51.0.1, OpenSSL 4.1.1, 33 Rust registry crate notices | Exact wheel match and runtime OpenSSL report; upstream SBOM; choose Apache-2.0 option for self_cell subject to review |
| sqlcipher3/_sqlite3.cp314-win_amd64.pyd | rotki-pysqlcipher3 2026.12.1, SQLCipher 4.21.0, SQLite, OpenSSL 3.5.10 | Exact wheel match; native versions from previous qualification, not independent current wheel source reconstruction |

All 27 native paths are covered by the candidate map. The other 21 paths are the generated base_library.zip, two sqlcipher3 Python files, project PowerShell collector and dist-info metadata/licenses/SBOM files. The 34 third-party-name PYZ entries belong to cryptography (32) and sqlcipher3 (2). Standard library and project-name classifications are not independent source provenance. Build-only wheels' notices were retained conservatively; their presence does not imply that their GPL terms apply to the generated combined executable.

## Additional findings

- CPython v3.14.10 [PCbuild/get_externals.bat](https://github.com/python/cpython/blob/v3.14.10/PCbuild/get_externals.bat), blob bc187e7d5653e89ac5818903dedb22bff5c34a7b, confirms the listed source/binary dependency pins, including zlib-ng 2.2.4 and Tcl/Tk binary package tcltk-9.0.4.0. The standalone zlib1.dll in that package must not be equated with CPython's zlib-ng dependency.
- [Tcl source dependency](https://github.com/python/cpython-source-deps/tree/tcl-9.0.4.0) includes zlib 1.3.2 header (blob a57d336134217efeddab550ed53df4b89adeca5d), and its exact LICENSE (blob b7a69d058e616651eae27b3f90c0b7fd36c099b2). Independent byte matching and embedded version strings now identify the retained DLL as zlib 1.3.2. Its license and that of vendored LibTomMath (blob b23b3c8672b1937923c7f800b5f1d0ddd1c6cc28) were copied to local-suite-notice-review; the LibTomMath DLL matches the official binary dependency, but its precise internal upstream version has not been established.
- CPython's Tcl/Tk 9 can embed its script libraries in DLLs; a hosted GUI smoke without external Tcl files does not itself establish clean Windows 10 compatibility. See [CPython issue 150836](https://github.com/python/cpython/issues/150836).
- The legacy pilot ATTRIBUTION.txt refers to old relative notice names and WINDOWS-PREREQUISITES.txt. Do not reuse as the final release attribution index. SQLCipher copyright must reproduce its exact license rather than infer a year.
- Microsoft runtime binaries remain excluded (45 files); require compatible system VC++ x64 runtime. Do not distribute the excluded files.

## Exact binary association — verified

Both AMD64 DLLs were fetched in base64 from python/cpython-bin-deps tag tcltk-9.0.4.0, decoded and independently SHA-256 hashed. The SHA-256 implementation passed the standard abc test vector. Both sizes and digests match the retained runtime inventory.

| DLL | Git blob | Bytes | SHA-256 |
|---|---|---:|---|
| zlib1.dll | d628bdb8ba2025d41cb7406206af39d82346bb89 | 102912 | f07195206534ebb1fe75093d4ec6c54a7a9227281b0c09d2113465b71da9e900 |
| libtommath.dll | 856af88d7e51af58d705d9b187a0b151880bafee | 81408 | 2d760fefb452665b6af8c8d9d29f3a8378f10fc0847cdd9938ea0cb5edf1d573 |

The zlib binary contains deflate/inflate version 1.3.2 and 1995–2026 copyright strings consistent with the collected source license. The LibTomMath binary matches the official dependency; its exact upstream source release and build provenance remain unverified. No DLL was executed or redistributed. No new CI run.

Next: incorporate supplemental notices and a corrected attribution index into a final approved candidate; qualify and retain the actual final bytes. Do not publish the discarded archive digest as a download. No signing, clean workstation test or production clearance.
