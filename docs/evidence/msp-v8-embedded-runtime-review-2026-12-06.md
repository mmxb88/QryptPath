# V8 native library and embedded-resource review — 2026-12-06

Original client artifact 15976021156, SHA-256 f0d61d2e0dc32ae5491f604b72eec42a06f880b02bbf4a12d046885dda8bac60. Verified again locally: 73 ZIP members, no CRC errors, all 72 manifest files match their recorded sizes and digests, source 3bb423ea5712e9b775a6308719d8d628cbbf8d29.

## File ownership review (73/73 outer members classified by filename, not fully authenticated component provenance)

| Family | Outer members |
|---|---:|
| Microsoft runtime (43 API-set DLLs, ucrtbase.dll, VCRUNTIME140.dll) | 45 |
| CPython runtime and extension modules (including base_library.zip; transitive licenses pending) | 18 |
| OpenSSL DLLs | 2 |
| libffi DLL | 1 |
| Tcl/Tk and LibTomMath DLLs | 3 |
| zlib-family DLL | 1 |
| Application/PyInstaller executable | 1 |
| Project collector and manifest | 2 |

## Tcl/Tk 9 embedded data confirmed

No external _tcl_data/_tk_data directories occur in the original archive. This is not evidence of a missing GUI dependency: PyInstaller 6.22.3's pinned runtime hook explicitly supports Tcl/Tk 9 on Windows with DLL-embedded ZIP data: https://github.com/pyinstaller/pyinstaller/blob/ecd7993d65c43b254f4e3f718e36d5b4a70a3ed5/PyInstaller/hooks/rthooks/pyi_rth__tkinter.py.

Local inspection with Python zipfile of the two DLL byte streams, without executing them:

- tcl90.dll: 839 embedded ZIP entries, zero CRC errors; tcl_library/init.tcl requires Tcl 9.0.4 exactly. Embedded tcl_library/license.terms SHA-256 41613eabfc08921a7da9c4bfd7f3ce5d5406f55214b253d89f392ed86eebeb8f.
- tcl9tk90.dll: 90 embedded ZIP entries, zero CRC errors; tk_library/tk.tcl requires Tk 9.0.4 exactly. Embedded tk_library/license.terms SHA-256 0d1e4405f6273f091732764ed89b57066be63ce64869be6c71ea337dc4f2f9b5.
- The executable CArchive includes the Tk runtime hook and no separate Tcl/Tk data. The DLL resources explain this layout.

Correction to earlier notice review: there are no license-named outer ZIP members; Tcl and Tk notices ARE present inside the DLL resources. Do not describe the package as wholly license-free. Preserve the embedded notices. Their exact bytes differ from the previously collected source texts; full redistribution clearance remains pending. Static ZIP validation is not native Tk window initialization or SCM interoperability qualification.

## Microsoft runtime

Official references consulted: https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files ; https://learn.microsoft.com/en-us/cpp/windows/determining-which-dlls-to-redistribute ; https://learn.microsoft.com/en-us/cpp/windows/universal-crt-deployment ; https://learn.microsoft.com/en-us/visualstudio/releases/2026/redistribution .

Microsoft documents app-local and central deployment, recommends central deployment for servicing, and conditions redistributing individual Visual C++ runtime binaries on the applicable license terms. This does not prove the project's entitlement or each DLL's source. Keep original binaries unchanged; evaluate an installer with official central prerequisites, no automatic download or installation without authorization, and qualify any modified distribution package separately.

No native execution, build, payment or release. No active interoperability workflow restored.
