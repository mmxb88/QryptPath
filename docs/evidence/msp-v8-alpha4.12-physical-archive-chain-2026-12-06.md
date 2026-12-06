# Alpha 4.12 physical archive admission — 2026-12-06

PASS for native SQLCipher physical archive admission on hosted Windows NTFS.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Corrected implementation: a27cae8d54de0d08bc3c30113ab4b58e6c311311
- Laboratory: c8cbd29c49b5a7b9bb83ba7e181865bd1508b6d8
- Workflow: c23b508424d2f8d8af71e2246a9b0028d9b53bfc
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47715552292
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47715552292/job/146290867727
- All seven recorded steps succeeded, CPython 3.14.10 x64, hash-pinned SQLCipher.

Verified log markers:
```
NATIVE_ARCHIVE_IDENTITY_OK same_handle_identity=true distinct_file_identity=true stable_digest=true
PHYSICAL_ARCHIVE_CHAIN_OK archives=3 events=100120 full_segment=100000
Ran 12 tests in 9.319s
OK
PHYSICAL_ARCHIVE_NATIVE_ACCEPTED tests=12 cleanup=true
```

All twelve cases passed: authenticated database edit, mutation during verification, independent key, missing/reordered archives, native handle identity, full three-archive chain, duplicate archive, same-size mutation, sidecar refusal, valid substitute archive, unauthorized admission and incorrect anchor. The earlier run https://github.com/mmxb88/QryptPath/actions/runs/47715281390 had six errors and one assertion failure from the initial fingerprint comparison. The corrected implementation consistently obtains native file ID, size, link count and write/change timestamps from handles. The original root-cause hypothesis was inconsistent path-stat and handle-stat representations; the precise mismatched field was not logged. Regression tests verify matching identities for separate handles to the same file and distinct identities for a copy.

Limits: independently generated synthetic segments; physical catalog authentication does not establish continuous live journal history. Caller must enforce exclusive offline directory access and retain trusted external anchors. No live rotation, crash-safe activation, customer data, executable rebuild, or external freshness witness. Nonfatal Node punycode warning during cleanup.

Next gate: authenticated successor preparation tied to the predecessor's verified audit head and catalog checkpoint. Keep original files and forbid activation until durable admission and recovery have been independently qualified.
