# Alpha 4.10 native encrypted audit archive — 2026-12-06

PASS for non-destructive source-level archival on hosted Windows NTFS with actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Archive implementation: dfd127ff13139f368a7b4bc8dd982afbdd667571
- Corrected laboratory: 85eebb24ea67299eb9198c994087498625e80ed8
- Workflow: 1a70e34cad9dfcc6e6a9843b02c86053d7b10e29
- Passing run: https://github.com/mmxb88/QryptPath/actions/runs/47714062445
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47714062445/job/146286112337
- All seven job steps succeeded, CPython 3.14.10 x64, hash-pinned SQLCipher.

Verified markers:
```
AUDIT_ARCHIVE_FULL_OK events=100000 source_unchanged=true exact_rows=true
test_existing_destination_and_authorization ... ok
test_full_capacity_preserve_exact_rows ... ok
test_hardlink_refused ... ok
test_history_tampering ... ok
test_incomplete_archive_refused ... ok
test_independent_anchor_after_source_advances ... ok
test_keys_and_plaintext_refused ... ok
test_manifest_tampering ... ok
test_unresolved_source_refused ... ok
Ran 9 tests in 5.075s
OK
AUDIT_ARCHIVE_NATIVE_ACCEPTED tests=9 limit=100000 cleanup=true
```

The full-capacity fixture preserved all 100,000 rows exactly, including original MACs, and the source file SHA-256 was unchanged. Verification required original audit key, distinct archive encryption key, and independently supplied event count and chain head. Wrong key and plaintext read probes were refused. SQLCipher diagnostic errors during the deliberate wrong-key test were expected; the test passed. Existing destinations, source hardlinks, incomplete archives, modified manifest/history and unresolved source journals were refused.

Previous run https://github.com/mmxb88/QryptPath/actions/runs/47713023297 failed with one cleanup error (WinError 32): the standard-library SQLite context manager did not close the plaintext probe. The corrected test explicitly closes the connection and uses read-only URI mode. No archive engine change or test weakening. Nonfatal Node punycode warning during final cleanup.

Limits: no archive rotation, restore, deletion, crash-atomic publication, external freshness witness, production ACL qualification, or distribution build. Independent anchors must be trusted and retained outside the archived database. No customer data or executable rebuild. Next gate: authenticate segment succession without modifying existing archives, qualify ordering, gap and substitution refusal, and only then design activation/recovery of a successor journal.
