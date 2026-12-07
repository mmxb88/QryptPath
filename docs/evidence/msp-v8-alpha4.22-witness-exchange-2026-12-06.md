# Alpha 4.22 detached checkpoint exchange — 2026-12-06 (Toronto)

PASS for authenticated detached custody import on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: 4167e05e8195330a86bb8d566b07d8bead39b461
- Laboratory: d4ddfb994ea9d59dce89a69b265bfc454eccc381
- Workflow: 0d0863346023fa7f011fa05b15675ac16c63b0d0
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47738356885
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47738356885/job/146363587268
- All seven recorded steps succeeded; CPython 3.14.10 x64 and hash-pinned SQLCipher. UTC execution December 7, Toronto December 6.

Actual execution markers:
```
DETACHED_CUSTODY_OK separate_process=true operational_files_unavailable=true publication=2
Ran 9 tests in 4.719s
WITNESS_EXCHANGE_NATIVE_ACCEPTED tests=9 detached_process=1 cleanup=true
```

All nine tests passed: detached child process import, duplicate/stale packet refusal, tampered packet, wrong key and duplicate fields and oversized payload, wrong prior receipt, wrong prior tag, source rollback refused at export, pending intent refused at export, and explicit authorization. The child received only custody keys, stream, prior receipt and packet; the three operational database paths were renamed during import and restored afterward. The resulting record was authenticated against the reopened source at its exact head. Repeated identical publication with the current receipt did not advance or alter custody.

Scope: same machine and account, distinct process; no OS privilege boundary or network service was established. Renaming source paths proves importer does not require those paths, not that all source bytes were inaccessible to the account. The packet contains a trusted exporter's authenticated attestation, not an independently verifiable proof of complete history. A compromised shared witness key holder could forge a higher-count attestation; external custodian cannot independently verify source chain from metadata. Expected receipt must be retained separately. No production deployment, remote transport, power-loss claim or executable rebuild. Next: measure and optimize full authenticated scans without weakening MAC checks, pending intent validation or local authority rechecks. Keep custody isolation and key-management hardening separately gated.
