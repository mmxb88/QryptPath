# Alpha 4.7 native receipt service restart — 2026-12-06

PASS for the frozen, synthetic-only receipt-enabled Windows SCM service on hosted NTFS.
- Server base: ceb4df085d28572859039fb3003364a175bd8a97
- Laboratory: fd3d46b7e4eda28dd0654dca8a981ea175e692f1
- Workflow: 63394cc43f491907695f23e100d3ef03fd99ddd9
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47697678854
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47697678854/job/146234304353
- All seven recorded job steps succeeded. CPython 3.14.10 x64, hash-pinned SQLCipher dependency; only the server was rebuilt.

Verified log markers:
```
SCM_RPC_CRASH_OK response_absent=true
SCM_RECEIPT_INSPECT_OK phase=pending events=5 unresolved=1 recovered=0 integrity=3 receipt=verified
SCM_RPC_RESTART_OK revision=2 duplicate=false tenant_isolated=true
SCM_RPC_STOP_OK frozen_server=true audit_events=18 denied=1 unresolved=0 alpha=2 beta=1 gamma=0
SCM_RECEIPT_INSPECT_OK phase=recovered events=18 unresolved=0 recovered=1 integrity=3 receipt=verified
SCM_RPC_RESTART_OK revision=2 duplicate=false tenant_isolated=true
SCM_RPC_STOP_OK frozen_server=true audit_events=30 denied=2 unresolved=0 alpha=2 beta=1 gamma=0
SCM_RECEIPT_INSPECT_OK phase=repeated events=30 unresolved=0 recovered=1 integrity=3 receipt=verified
SCM_RECEIPT_RESTART_ACCEPTED abrupt_exit=1 restarts=2 recovered_events=1 keys_unchanged=3 revisions=2,1,0
LAB_SERVICE_LOGON_RIGHT_REVOKE_OK
SCM_RECEIPT_LAB_ACCEPTED abrupt_exits=1 restarts=2 recovered_events=1 cleanup=true
```

A real frozen SCM process exited abruptly after atomic workspace commit and before terminal audit append. The synthetic client confirmed no response. Independent inspection verified the authenticated receipt and pending audit. Two externally initiated service restarts exercised automatic reconciliation before opening the named pipe. A single recovered-commit record was retained; the original RPC was not reported as a delivered success, the revision was not duplicated, and all three key hashes remained unchanged. Three encrypted stores passed integrity checks at each stopped phase. Two post-restart client operations attempting out-of-scope reads were denied. Service and test-account cleanup succeeded.

Limits: synthetic-only launcher includes deliberately armed lab fault injection; not a distribution build. Automatic reconciliation is proven for a committed save with a valid receipt, not all operations or missing-receipt recovery. Restarts were initiated by the laboratory, not by an autonomous SCM restart policy. No customer database migration, external anti-replay, power-loss assurance or performance qualification. No retained executable or commercial installation authorization. Nonfatal Node punycode deprecation warning in post-job cleanup.

Next gate: measure actual audit scanning at up to 100,000 events using the prepared benchmark, then design a safe upgrade and recovery admission boundary. Do not reduce audit verification merely to improve latency.
