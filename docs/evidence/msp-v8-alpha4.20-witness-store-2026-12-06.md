# Alpha 4.20 durable witness custody — 2026-12-06 (Toronto)

PASS for encrypted single-generation witness custody on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Qualified laboratory and source tree: d25cb8138ca2171dc1e17527fb5f4775b196b7b2
- Witness store source blob: 4db7e8d8042e2dc05dae1b7302dc6c154dffc3e3
- Test blob: d13fa5fff854f9bb13a423bd137fcf94abe4b112
- Workflow: fee2095d99ed99756a293db4252f2788848e8a3e
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47734361109
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47734361109/job/146350816484
- All seven steps succeeded; CPython 3.14.10 x64 and hash-pinned SQLCipher. UTC execution December 7, Toronto December 6.

Actual execution markers:
```
WITNESS_CUSTODY_OK publications=2 reopen=true exact_head=true
WITNESS_CAS_OK competing_publishers=2 winners=1
WITNESS_CUSTODY_CRASH_OK stage=before sequence=2
WITNESS_CUSTODY_CRASH_OK stage=after sequence=2
Ran 8 tests in 2.981s
OK
WITNESS_CUSTODY_NATIVE_ACCEPTED tests=8 abrupt_exits=2 cleanup=true
```

All eight tests passed: durable enrollment and advance, competing publishers, source rollback, custody rollback compared to latest retained receipt, modified record, explicit enrollment and distinct keys, abrupt exit before commit and abrupt exit after commit. The latter test retained the receipt in an observer fixture before exiting; loss of the receipt after commit but before delivery is NOT covered. A single committed publication wins concurrent compare-and-swap; stale receipt is rejected. A valid older custody copy can be detected only using a newer independently retained receipt. SQLCipher schema 206 records an authenticated publication chain and head.

Scope: trusted single-generation local custody adapter, separate laboratory directory on the same hosted machine, not an independently hosted remote witness. No external transport, hardware monotonic counter, immutable service, or proof against simultaneous rollback of custody and observer. Key independence beyond the directly checked keys is an operator requirement. No service integration, production data, distribution executable or deployment. No power-loss test. Next: bounded receipt-loss reconciliation with independent prior receipt and verified source, then independent custody operational separation and performance work.
