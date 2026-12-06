# Alpha 4.3 committed SQLCipher service crash recovery — 2026-12-06

PASS for hosted Windows NTFS, actual frozen server process termination after acknowledged RPCs.
- Server: ceb4df085d28572859039fb3003364a175bd8a97
- Laboratory: e8a3e4a17e4ae5b3c6a5eb6da3764fd2dfd20c88
- Workflow: 5f6e691e4380f2ec19b44a9c4a793696adc60e76
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47692968533
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47692968533/job/146219432896
- All seven reported steps succeeded. Server rebuilt independently; no client rebuild.
- CPython 3.14.10 x64; pinned SQLCipher wheel.

Verified log:
```
SCM_RPC_OUTSIDER_OK files_refused=6 pipe_refused=true
SCM_RPC_OLD_DEFAULT_REFUSED
SCM_RPC_CLIENT_OK files_refused=6 revision=1
SQLCIPHER_SERVICE_ABRUPT_EXIT_OK committed_rpc=true graceful_report=false
SQLCIPHER_RECOVERY_INTEGRITY_OK stores=3 revisions=2,1,0 events=18 unresolved=0
SCM_RPC_RESTART_OK files_refused=6 revision=2
SCM_RPC_STOP_OK frozen_server=true audit_events=30 denied=6 unresolved=0 alpha=2 beta=1 gamma=0
SQLCIPHER_RECOVERY_INTEGRITY_OK stores=3 revisions=2,1,0 events=30 unresolved=0
SQLCIPHER_RESTART_ACCEPTED stores=3 keys_unchanged=3 events=30 denied=6 unresolved=0 alpha=2 beta=1
LAB_SERVICE_LOGON_RIGHT_REVOKE_OK
SQLCIPHER_CRASH_LAB_ACCEPTED abrupt_exits=1 restarts=1 integrity_checks=6 keys_unchanged=3 cleanup=true
```

Three actual encrypted databases were independently opened with their original keys and checked with SQLite integrity_check and SQLCipher cipher_integrity_check after abrupt termination and after restart. Audit chain and revision counts verified. The process was terminated after acknowledged requests and logout, not during an in-flight write or initial provisioning. Three key hashes preserved. The surrounding laboratory controlled restart and cleanup; no automatic installer orchestration was demonstrated. No original distributed ZIP, production data, power-loss durability or commercial installation approval. The runner emitted a Node punycode deprecation warning during post-job cleanup, without failing the job.

Next gate: qualify interruption during an uncommitted SQLCipher transaction and distinguish it from the separate cross-store audit intent/commit gap. Never silently resolve an ambiguous audit intent as a success or retry a write without checking its state.
