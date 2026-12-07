# Alpha 4.17 active receipt SCM — 2026-12-06 (Toronto)

PASS for frozen synthetic Windows service with active successor journal, real SQLCipher, SCM and native Named Pipe on hosted NTFS.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Runtime: 2e49ac4696d13b83076d33a9a82982ef70607512
- Launcher: 5142a0a0fc2ffca465da89dc31c79c7beae6fe30
- Inspector: 65fc5d1896ed1f1cd874b8bcbdbde33de83acb98
- Client: 58ced7f9e27da08e4e556b3ab1a0d607424af64f
- Laboratory: 684ede163d3d755957830352c029d8a70fe19476
- Workflow: e15f2441719897debca645bd06dc151b0239eac2
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47730143343
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47730143343/job/146337390206
- All seven recorded steps succeeded. CPython 3.14.10 x64; hash-pinned SQLCipher; PyInstaller 6.22.3. UTC execution December 7, Toronto December 6.

Actual log markers:
```
SCM_INSTALL_DUPLICATE_REFUSED
SCM_RPC_CONFIGURED_ACCOUNT_OK local_sid_verified=true
SCM_RPC_BOOTSTRAP_CONSUMED
SCM_RPC_CRASH_OK response_absent=true
SCM_RECEIPT_INSPECT_OK phase=pending events=5 unresolved=1 recovered=0 integrity=3 receipt=verified active=true archived_events=2
SCM_RPC_RESTART_OK revision=2 duplicate=false tenant_isolated=true
SCM_RPC_STOP_OK frozen_server=true audit_events=18 denied=1 unresolved=0 alpha=2 beta=1 gamma=0
SCM_RECEIPT_INSPECT_OK phase=recovered events=18 unresolved=0 recovered=1 integrity=3 receipt=verified active=true archived_events=2
SCM_RPC_RESTART_OK revision=2 duplicate=false tenant_isolated=true
SCM_RPC_STOP_OK frozen_server=true audit_events=30 denied=2 unresolved=0 alpha=2 beta=1 gamma=0
SCM_RECEIPT_INSPECT_OK phase=repeated events=30 unresolved=0 recovered=1 integrity=3 receipt=verified active=true archived_events=2
SCM_RECEIPT_RESTART_ACCEPTED abrupt_exit=1 restarts=2 recovered_events=1 private_hashes_unchanged=9 revisions=2,1,0
SCM_ACTIVE_RECEIPT_LAB_ACCEPTED abrupt_exits=1 restarts=2 recovered_events=1 cleanup=true
```

The executable was compiled and launched under a dedicated nonadministrator service account. The native client exercised actual RPC transport and refused access to twelve private files in each of three invocations, as asserted by the pinned client. Two predecessor events were retained, giving cumulative counts of 7, 20 and 32 at the three inspections. One abrupt process exit after a committed save produced no response. Two externally requested SCM restarts recovered exactly one committed receipt; alpha revision remained 2, beta 1, gamma absent. Nine private file hashes remained unchanged. Each inspection verified integrity of three active stores and authenticated the archived predecessor. Service registration and temporary accounts were removed. Nonfatal Node punycode warning during cleanup.

Limits: synthetic frozen laboratory server, not a released distribution. No retained executable, customer data or deployment. Restarts requested by harness, not an autonomous SCM recovery policy. Rotation checkpoint stored locally; full-directory rollback resistance not proven. No repeated rotation or active-segment archive support, no throughput qualification at scale. No actual power-loss test. Next priority: bounded active-journal performance measurement and explicit independent anti-rollback checkpoint, before further product distribution.
