# Alpha 4.14 audit retirement — 2026-12-06 (Toronto)

PASS for source-level transactional predecessor retirement on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: 64ec1f0887673eabc4b740871fd3768d9079a2e5
- Laboratory: 84ce6a58142d0e56f95f1bb5ac3ad154e03b3753
- Workflow: 1b4fbcdd2a15327a6c77549307eba02a9de83f25
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47725580832
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47725580832/job/146322973041
- All seven recorded steps succeeded; CPython 3.14.10 x64, hash-pinned rotki-pysqlcipher3 2026.12.1. UTC execution date December 7, Toronto date December 6.

Verified markers:
```
AUDIT_RETIREMENT_OK old_writer_refused=true winner_stable=true original_rows_preserved=true successor_inactive=true
AUDIT_RETIREMENT_CRASH_OK before_commit=rolled_back recovery=retired
AUDIT_RETIREMENT_CRASH_OK after_commit=preserved recovery=idempotent
Ran 8 tests in 1.832s
OK
AUDIT_RETIREMENT_NATIVE_ACCEPTED tests=8 abrupt_exits=2 cleanup=true
```

Eight tests passed: legacy writer and reopen refusal, competing successors using two threads, abrupt process exit before and after commit, tampered fence, advanced predecessor, unauthorized retirement, and tampered candidate. The predecessor changed schema to 204 and received nine SQL triggers and a single authenticated retirement record in one transaction. Existing historical rows and both archive and successor file digests remained unchanged. The competing successor was refused; repeat retirement for the chosen sealed candidate was idempotent. Before-commit exit rolled back retirement; after-commit exit preserved it. No executable rebuilt. Nonfatal Node punycode warning in cleanup.

Limits: the local retired database is the authority; restoring a pre-retirement copy or a privileged actor altering schema is outside the demonstrated threat model. Exclusive offline maintenance and independently retained checkpoints are required. This is not a production SCM activation, live rotation or proof of external freshness. The successor remains sealed and inactive. No customer data, no physical power-loss test. Next gate: activate only the exact selected successor, verify the retirement seal and fences, preserve the derived genesis in subsequent event MACs, and prove crash recovery plus refusal of competing candidates before integrating the service.
