# Alpha 5.0 startup admission — 2026-12-06 (Toronto)

PASS for existing encrypted stores and reopen-only third-generation startup admission on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Reopen-only activation: b3b942d1e6b3d1d193ccbf17b10c709849eb2057
- Startup composition: 74caa5abdf3bbbb22df269fbae2fded06b470ecb
- Laboratory: 659d8a8f94b431a0387ea84b05dffb5b54763e3b
- Workflow: 2cd4fc4e11ff0700f5be33fc4febb85a2cd82243
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47751014307
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47751014307/job/146403597560
- All seven recorded job steps succeeded. CPython 3.14.10 x64, hash-pinned SQLCipher. UTC December 7, Toronto December 6.

Actual execution markers:
```
COLD_RETIREMENT_OK stage=before new_process=true repeated=true preserved=4
COLD_RETIREMENT_OK stage=after new_process=true repeated=true preserved=4
Ran 6 tests in 4.876s
THIRD_GENERATION_ACTIVE_OK prior_events=100100 cumulative=100102 new_events=2 cold_reopen=true
THIRD_ACTIVATION_CRASH_OK stage=claim cold_recovery=true events=2
THIRD_ACTIVATION_CRASH_OK stage=transaction cold_recovery=true events=2
THIRD_ACTIVATION_CRASH_OK stage=committed cold_recovery=true events=2
Ran 9 tests in 19.669s
ALPHA5_STARTUP_OK stores=7 readback_unchanged=true rpc_events=2 reopened=true
Ran 6 tests in 5.014s
ALPHA5_STARTUP_NATIVE_ACCEPTED tests=21 new_tests=6 cleanup=true
```

All 21 tests passed (six cold retirement, nine third-generation activation, six new startup admission). Seven pre-provisioned files were unchanged by successful admission before the synthetic dispatcher login. Login produced two authenticated journal events and the next admission retained those events. Sealed and unretired predecessor configurations were refused without file mutation. Pending receipts were refused for explicit offline recovery. Wrong keys, workspace/registry mismatch and absent stores were refused. No new database was created in the missing-store test. Startup only reopens an existing active generation; it does not implicitly create an activation claim or activate a sealed successor. Native SQLCipher rollback recovery may still update files when required; no blanket read-only guarantee.

Limits: the new six tests use the in-process receipt dispatcher, not actual SCM or a named-pipe client. No new executable, package or installer was built. Dedicated service identity, ACL provisioning, independently retained anchors, protected key storage, explicit offline maintenance and installation/uninstallation integration remain to be qualified as a coherent distribution. Three generations only; no generalized automatic rotation, power-loss or production-security guarantee. Next priority: freeze a bounded synthetic-only Windows Alpha 5 launcher and exercise actual SCM startup and RPC with the pre-provisioned stores, before releasing any installable package.
