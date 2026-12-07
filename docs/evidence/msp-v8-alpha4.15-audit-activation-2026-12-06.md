# Alpha 4.15 audit activation — 2026-12-06 (Toronto)

PASS for source-level local successor activation on hosted Windows NTFS with actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Initial implementation: 42bea62deee0e51f1823113beff3dfb4c8be635b
- Rollback admission correction: 6522b21c2ca9d9d0be6b9a61079fbae14a61fc48
- Activation correction: 43558d64a4ca00d98f43b715104b181f1ef592d4
- Laboratory: 1d5eff6341b77fa764f7d464c5286a9975b22611
- Workflow: dba24298ef83f43e7decd64cc7078c73e233fdb2
- Successful run: https://github.com/mmxb88/QryptPath/actions/runs/47727479884
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47727479884/job/146328972600
- All seven recorded steps succeeded; CPython 3.14.10 x64, hash-pinned rotki-pysqlcipher3 2026.12.1. UTC execution December 7, Toronto December 6.

Verified actual log markers:
```
AUDIT_ACTIVATION_OK events=2 cumulative=102 genesis_bound=true legacy_refused=true archive_unchanged=true
AUDIT_ACTIVATION_CRASH_OK stage=claim recovery=active events=2
AUDIT_ACTIVATION_ROLLBACK_PRESENT true
AUDIT_ACTIVATION_CRASH_OK stage=transaction recovery=active events=2
AUDIT_ACTIVATION_CRASH_OK stage=committed recovery=active events=2
Ran 14 tests in 11.768s
OK
AUDIT_ACTIVATION_NATIVE_ACCEPTED tests=14 abrupt_exits=3 cleanup=true
```

All 14 tests passed: activation and genesis, premature activation refusal, competing candidate, cloned candidate after claim, event validation, altered history, altered claim, unauthorized activation, unclaimed rollback sidecar, unexpected WAL, linked rollback journal, and three abrupt exit boundaries. The first run https://github.com/mmxb88/QryptPath/actions/runs/47726415475 passed 10/11 and failed transaction interruption recovery because the strict archive sidecar check refused the real SQLCipher rollback journal. The correction limits recovery allowance to a bounded ordinary single-link rollback journal after an authenticated physical activation claim. SQLCipher performs recovery; no manual deletion. Strict archive fingerprint admission remains unchanged. Genuine rollback file presence and absence after recovery were asserted. Three new refusal tests passed.

Limits: synthetic source-level laboratory only. No service RPC integration, no automatic repeat rotation, no active-segment archival, no frozen executable or distribution, no customer data. The local authority does not detect rollback of the whole trusted directory. ActiveJournal scans the entire local chain on every append; scalability has not been qualified. Local activation claim tampering is tested on reopen, not continuous external authority enforcement. Exclusive trusted maintenance and independent checkpoints remain required. No physical power-loss claim. Nonfatal Node punycode warning in cleanup.

Next gate: qualify the active journal interface against the existing receipt-aware dispatcher (including pending_receipt recovery, scope refusal, and authenticated durable save) and ensure it can be opened only through authorized activation. Follow with bounded performance and external freshness safeguards before any production service integration.
