# Alpha 4.16 active successor receipt RPC — 2026-12-06 (Toronto)

PASS for source-level receipt-aware RPC dispatcher with actual SQLCipher on hosted Windows NTFS.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: 1fc2190c2c67d4dd425c6d9b4f7f3a4916ac4843
- Laboratory: 04e4e65b21b3b314827d6c9ebf75cfd3a0d236a7
- Workflow: fb9e7bb38fc11192a7bf91cebee55fcef94600ec
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47729106853
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47729106853/job/146334101442
- All seven steps succeeded. CPython 3.14.10 x64, hash-pinned rotki-pysqlcipher3 2026.12.1. UTC execution December 7, Toronto December 6.

Actual execution markers:
```
RPC_RECEIPT_RECOVERED committed=true duplicate=false reply_not_claimed=true
ACTIVE_RECEIPT_RPC_OK cumulative=6 archive_unchanged=true
ACTIVE_RECEIPT_RPC_CRASH_OK exit=71 revision=2 duplicate=false pending=0
Ran 11 tests in 13.439s
OK
ACTIVE_RECEIPT_RPC_NATIVE_ACCEPTED tests=11 abrupt_exits=1 cleanup=true
```

All eleven tests passed: changed head, injected terminal audit failure and reconciliation, cumulative history, explicit authorization, legacy intent refusal, live authority refusal, missing receipt, normal RPC, cross-tenant permission refusal, real child process exit immediately after a committed save receipt, and wrong binding refusal. Recovery authenticated the pending receipt and recorded the terminal event without duplicating the committed revision; no successful response is claimed for the interrupted RPC. Live authority validation refused a modified claim before a new save. Archive bytes were preserved in the cumulative-history test.

Scope and limitations: direct encoded/decoded RPC dispatcher calls, not a named-pipe transport or SCM service. Synthetic tenants and local trusted operator. The complete retired authority and archive are checked at admission; subsequent scans recheck authority identity, head, seal, fences and claim, not every historical predecessor row. No external freshness witness, no full-directory rollback detection, no successive rotations, no active-segment archive qualification, and no scalability measurement. No executable rebuilt, no deployment. Nonfatal Node punycode warning during post-job cleanup.

Next: explicit service composition for the active receipt journal, with no legacy fallback; verify dedicated identity, private ACL, authorized recovery before endpoint creation, and end-to-end named-pipe and SCM lifecycle.
