# Native Installer R5 compatibility audit
Source baseline 6dca0930438ca3970bfd80b0fbd4dcc81abffc64. Separate Windows lab; no live installer, GUI, task registration or system trust changes. Use an isolated Python with cryptography and run: python -I -B packaging/windows/installer-r5-compat-lab/native_compat.py . The script expects the existing R7 and R8 local ZIPs at the user-relative locations in EXPECTED, verifies fixed payload SHA-256 and all inventoried files, launches their packaged runtime without host Python on PATH, and cleans only its disposable fixture. Hash pinning binds payload bytes but is not a publisher signature.

R7 collects an actual encrypted inventory. R8 opens it and publishes a second generation including real TLS 1.2 and 1.3 synthetic loopback negotiations with authenticated three-certificate chains. Switch only the code to R7: its packaged reader opens that history/new generation but does not display R8-specific TLS observations. Switching back to R8 restores their visibility; compare encrypted ledger and DPAPI bytes/mtime through each read-only switch.

Negative control on a *separate* same-user disposable clone: R7 can publish a third generation, and R8 no longer shows TLS evidence in that current head. The original gen 2 envelope is preserved. This does not prove removal from old pages/history; do not allow write-capable rollback between these exact versions. Read-only compatibility is not approval to write.

This harness performs two directory renames while quiescent, not crash-atomic publication or an Installer EXE upgrade. Existing R8 Setup publishes app before shortcuts and initial scan, and same-version repair makes two directory moves with exception-only compensation. A process death in that window is not recovered by current setup. Real upgrade needs a single durable app pointer with recovery receipt, a lifecycle lease observed by launcher/scheduler/collector and proof on a clean VM, separately from Authenticode.

## Read-only recovery of a retired R8 snapshot

Run rollback-readonly-native.py with the absolute path to native_compat.py as
its only argument using the staged isolated CPython and cryptography bundle.
The input encrypted state is restricted to the previous retired R8 lab.
Only copies in a new isolated temporary directory get the NTFS read-only
attribute. It is restored on the copy before cleanup. No live tasks, installed
profiles, encrypted registers or permission lists are modified.

With exact R7/R8 payloads, R7 read the same generation and history (exit 0),
R7 collection was refused (exit 4), R7 still read the same state after refusal,
and both copies and the original state were unchanged. The sibling R8 reader
still saw the two real historical lab TLS observations. This qualifies an
offline recovery view of a snapshot, not an application rollback. A same-user
writer could clear the attribute; it is not a privilege boundary. Writable
downgrade remains blocked. Neither a crash-safe installer switch nor a
preventive restriction on the live registrar was tested here.
