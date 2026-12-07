# Alpha 5.2 transactional registration and removal — 2026-12-07

PASS on hosted Windows NTFS with the actual frozen Alpha5 synthetic SCM service.
- Server base: ceb4df085d28572859039fb3003364a175bd8a97
- Transaction adapter: 1f1cfd7162a7c56698838dc58bb2b6d0960b6f28
- Native bridge: fec70ec1adbbe76d235fa7e2e0ab4b09b9b9482b
- Laboratory: 99c674a4cfd40ed18911e1d990443cf050685c41
- Workflow: c8fe1557936f582b2ea20a69b63e54fcc0db6ffc
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47753586685
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47753586685/job/146411793177
- All seven recorded job steps succeeded. CPython 3.14.10 x64, hash-pinned SQLCipher, PyInstaller 6.22.3.

Actual execution markers:
```
ALPHA5_OFFLINE_PROVISION_OK historical_events=4 generation=3 stores=7
ALPHA5_REGISTRATION_RECOVERED slot=before repeated=true private_preserved=18
ALPHA5_REGISTRATION_RECOVERED slot=after repeated=true private_preserved=18
ALPHA5_REGISTRATION_COMMITTED dpapi=true service_started=false
SCM_INSTALL_DUPLICATE_REFUSED
SCM_RPC_CONFIGURED_ACCOUNT_OK local_sid_verified=true
SCM_RPC_FIRST_OK revision=2 tenant_isolated=true
SCM_RPC_STOP_OK frozen_server=true audit_events=12 denied=1 unresolved=0
ALPHA5_OFFLINE_INSPECT_OK events=12 cumulative=16 receipt=verified
SCM_RPC_RESTART_OK revision=2 duplicate=false tenant_isolated=true
SCM_RPC_STOP_OK frozen_server=true audit_events=24 denied=2 unresolved=0
ALPHA5_OFFLINE_INSPECT_OK events=24 cumulative=28 receipt=verified
ALPHA5_SCM_PILOT_OK cycles=2 rpc_events=24 cumulative=28 preserved=13 receipt=verified
ALPHA5_REMOVAL_RECOVERED repeated=true private_preserved=19 receipt=verified
ALPHA5_INSTALL_NATIVE_ACCEPTED registration_interruptions=2 removal_interruptions=1 cycles=2 rpc_events=24 cleanup=true
```

Actual child exit 71 was asserted before registration, after registration, and after native removal. Each interrupted registration was recovered twice; eighteen private files and anchor objects retained their hashes, and protected journal keys remained unchanged. The committed registration was authenticated without rollback. The actual service ran two cycles under a dedicated nonadministrator identity; twelve requests generated 24 authenticated audit events, with four historical events, two cross-tenant denials and zero unresolved intents. The committed save remained at revision 2 after restart. After interrupted removal, two fresh removal calls returned the committed removed state, nineteen private files including the final report and retained anchor remained byte-identical, and the durable receipt was verified again. Service deregistration, temporary service right revocation and synthetic account/root cleanup succeeded.

Limits: registration/removal only, not a standalone installer. Frozen package staging, accounts, rights, ACLs and synthetic database provisioning occur outside the transaction in the hosted laboratory. The package digest binds the locally staged tree, not an independently signed release. The installer recovery key is protected by current-user DPAPI; operational database keys remain ACL-protected raw files. The outer laboratory deletes its disposable synthetic root after verification, not as part of transactional removal. No retained binary, distribution signing, redistribution clearance, customer data or production deployment. No power-loss or privileged-attacker guarantee. Next: create a distributable synthetic pilot candidate with explicit package provenance, dependency notices, offline installation instructions and a bounded installation entry point; qualify before claiming a downloadable release.
