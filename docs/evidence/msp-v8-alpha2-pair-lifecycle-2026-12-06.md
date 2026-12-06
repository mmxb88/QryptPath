# Alpha 2 installed pair lifecycle — 2026-12-06

PASS for disposable hosted Windows laboratory, not production installation.

- Run: https://github.com/mmxb88/QryptPath/actions/runs/47683188181
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47683188181/job/146188718874
- Workflow: a4234ee0224e4c90261bdb4fda58212f13a0df1a
- Client: fbbec5dc73883f11d403f8cad9cd5f7dddacbd56
- Server: ceb4df085d28572859039fb3003364a175bd8a97
- Admission and lifecycle: 025879920dce6afd18fd2362cf347b017ee4edc1
- All 13 recorded steps succeeded.
- 8 native admission tests passed in 1.509 seconds.
- Canonical manifest reconstructed from the same job's per-file logs and verified after GitHub readback: SHA-256 184f0454401bdbfb208e966db402fb01064763468cc88553c4821792892b8d58. [Manifest](msp-v8-alpha2-pair-manifest-2026-12-06.json), commit c1b7757307dd6ebc1ee9e4d23a9f2a50dc77e4ec.

Verified log markers:

```
PAIR_STAGE_OK files=165 installation_authorized=false
PAIR_VERIFY_OK files=165 installation_authorized=false
SCM_RPC_STOP_OK frozen_server=true audit_events=138 denied=12 unresolved=0 alpha=6 beta=1 gamma=1
PAIR_REMOVAL_OK files=165 service_absent=true
SCM_UNINSTALL_PRESERVED_DATA files=6
LAB_SERVICE_LOGON_RIGHT_REVOKE_OK
PAIR_LIFECYCLE_ACCEPTED cycles=5 operations=69 audit_events=138 denied=12 unresolved=0 software_files_removed=165 private_files_preserved=6 cleanup=true
```

TLS reference and source hash match across restart. Six actual synthetic SQLCipher stores/key files (three databases and three keys) retained their hashes after software and service removal, before final lab cleanup. No customer data. The same-run manifest is a build identity check, not an independently signed release trust anchor. The Alpha 1 standalone GUI was qualified separately; Alpha 2 lifecycle is a hosted PowerShell/Python laboratory and is not yet integrated into a standalone installer. Binary artifacts were not retained. Redistribution, signing, production authorization, failure rollback during registration, and durable upgrade/recovery remain open. No public release.

Next: separate explicit installation plan and rollback contract; verify failure paths before widening authorization.
