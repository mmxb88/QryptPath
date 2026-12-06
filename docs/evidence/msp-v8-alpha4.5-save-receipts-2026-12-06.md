# Alpha 4.5 atomic SQLCipher save receipts — 2026-12-06

PASS for native Windows NTFS source-level experimental save receipts.
- Server base: ceb4df085d28572859039fb3003364a175bd8a97
- Receipt implementation: a18f3d46a14d617bac9aad3157a93c357e997f19
- Laboratory: d162f1977f7afc9534127eb95971226c365510c2
- Workflow: 630082f77eee4700846c76e73247616d4c07d1fa
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47696114413
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47696114413/job/146229358109
- All seven recorded job steps succeeded; CPython 3.14.10 x64 and hash-pinned SQLCipher wheel.

Verified logs:
```
RECEIPT_ATOMIC_COMMIT revision=2 receipt=verified duplicate=false
RECEIPT_ATOMIC_ROLLBACK revision=1 receipt=absent
test_correlation_conflict_and_binding ... ok
test_legacy_audit_still_blocked ... ok
test_revision_conflict_no_receipt ... ok
test_schema_requires_authorization ... ok
test_snapshot_mismatch_refused ... ok
test_tampered_mac_refused ... ok
Ran 8 tests in 2.164s
OK
SQLCIPHER_SAVE_RECEIPTS_ACCEPTED tests=8 process_interruptions=2 legacy_audit_blocked=true cleanup=true
```

The actual SQLCipher transaction atomically preserved both the revision and authenticated receipt after commit, and rolled back both on an abrupt process exit before commit. Repeating the same correlation and context did not create a duplicate. Changed context, conflicting revision, modified receipt MAC and mismatched snapshot were refused. Legacy unresolved audit remained blocked. The schema is explicitly opt-in; no automatic migration, production dispatcher integration, verified audit binding derivation, automatic reconciliation, external anti-replay, power-loss assurance or frozen executable proof. No executable rebuilt. Node punycode deprecation warning during post-job cleanup was nonfatal.

Next gate: derive authenticated binding from the exact audit intent, pass it through the authorized save path and reconcile only provably committed receipts, preserving legacy or missing-receipt cases as blocked. Use local tests wherever possible; native Actions only for indispensable platform or SQLCipher evidence.
