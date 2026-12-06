# Alpha 4.4 native SQLCipher write interruption — 2026-12-06

PASS for hosted Windows NTFS source-level SQLCipher interruption and dispatcher admission.
- Server: ceb4df085d28572859039fb3003364a175bd8a97
- Laboratory: 1701ef3bb5deec4e06d433aa44aa1cb8cae95a3f
- Workflow: c3394d28641b776f56e1c93266f8b039bf6133db
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47693530282
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47693530282/job/146221202059
- All seven recorded steps succeeded. Three tests in 1.219 seconds.
- Exact pinned SQLCipher dependency; CPython 3.14.10 x64.

Verified log markers:
```
SQLCIPHER_WRITE_CRASH mode=committed exit=71
SQLCIPHER_WRITE_RECOVERY revision=2 unresolved=1 keys_unchanged=2 dispatcher_blocked=True
SQLCIPHER_WRITE_CRASH mode=pending exit=71
SQLCIPHER_WRITE_RECOVERY revision=1 unresolved=1 keys_unchanged=2 dispatcher_blocked=True
SQLCIPHER_WRITE_CRASH mode=uncommitted exit=71
SQLCIPHER_WRITE_RECOVERY revision=1 unresolved=0 keys_unchanged=2 dispatcher_blocked=False
Ran 3 tests in 1.219s
OK
SQLCIPHER_WRITE_CRASH_ACCEPTED scenarios=3 process_interruptions=3 repeated_checks=6 audit_gaps_blocked=2 cleanup=true
```

Three separate Python processes executed real encrypted workspace writes and terminated abruptly via os._exit(71). The interrupted uncommitted save rolled back; the acknowledged database commit survived. Old and new inventory digests were distinguished and checked. Both pending-audit variants retained the authentic unresolved intent and refused dispatcher admission; no audit terminal state was invented. Each state was checked twice using new database connections. Two keys per fixture remained unchanged. No frozen executable rebuild or SCM process interruption in this lab. This does not establish automatic reconciliation, full RPC fault injection, initial provisioning recovery, protection from replay of an entire valid database, or power-loss durability. The runner emitted a non-fatal Node punycode deprecation warning during cleanup.

Next gate: explicit conservative recovery of ambiguous save intents. A durable operation receipt must be bound to the same atomic workspace commit before automated reconciliation is considered; legacy unresolved records lacking sufficient evidence must remain blocked. No retry or synthetic success receipt for ambiguous state.
