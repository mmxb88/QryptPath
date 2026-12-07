# Alpha 5.1 frozen pilot SCM — 2026-12-06 (Toronto)

PASS for a frozen synthetic Windows x64 service with pre-provisioned encrypted stores, third-generation reopen-only startup, native SCM and named-pipe RPC on hosted NTFS.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Profile: 92d334309287bad05af84ba1b6e8b841f0f8a219
- Launcher: e77f0310b38f5ab0213fdc1f9e56310046b3fcf9
- Offline provisioning and inspection: 3370ae027c50e0cf4aa45e72533577f25017fbb2
- Native SCM laboratory: 170f72732c2f52a479d7c2c5b08258dc7382e806
- Corrected client: badd142d0536a020ff1cad53e91b4e6748ebfd6e
- Workflow: b6b69cc4e2a4c9a928f06acded350b1ee3514692
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47752854619
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47752854619/job/146409468935
- All seven recorded job steps succeeded. CPython 3.14.10 x64, hash-pinned SQLCipher, PyInstaller 6.22.3. UTC December 7, Toronto December 6.

Prior failed run https://github.com/mmxb88/QryptPath/actions/runs/47752440589 compiled successfully, provisioned the synthetic stores and started the service, but the client selected the obsolete crash branch rather than the first role. The test client alone was corrected; security gates were not relaxed. The corrected run rebuilt the frozen server and passed the entire native laboratory.

Actual execution markers:
```
ALPHA5_OFFLINE_PROVISION_OK historical_events=4 generation=3 stores=7
SCM_INSTALL_DUPLICATE_REFUSED
SCM_RPC_CONFIGURED_ACCOUNT_OK local_sid_verified=true
SCM_RPC_BOOTSTRAP_CONSUMED
SCM_RPC_FIRST_OK revision=2 tenant_isolated=true
SCM_RPC_STOP_OK frozen_server=true audit_events=12 denied=1 unresolved=0
ALPHA5_OFFLINE_INSPECT_OK events=12 cumulative=16 receipt=verified
SCM_RPC_RESTART_OK revision=2 duplicate=false tenant_isolated=true
SCM_RPC_STOP_OK frozen_server=true audit_events=24 denied=2 unresolved=0
ALPHA5_OFFLINE_INSPECT_OK events=24 cumulative=28 receipt=verified
ALPHA5_SCM_PILOT_OK cycles=2 rpc_events=24 cumulative=28 preserved=13 receipt=verified
ALPHA5_SCM_NATIVE_ACCEPTED cycles=2 rpc_events=24 cumulative=28 preserved=13 cleanup=true
```

Seven encrypted stores were provisioned offline before startup; the anchor JSON was separated under an ACL allowing the service account read access only. Two actual service cycles under a dedicated nonadministrator account succeeded. Twelve RPC requests generated 24 audit events; the four historical events yielded 28 cumulative authenticated events. The separate client was refused access to 16 private files and anchor JSON in total (17 paths) per invocation, as asserted in the corrected client. The save produced one durable authenticated receipt and alpha revision 2; after restart alpha remained revision 2, beta revision 1 and gamma absent. Two cross-tenant read refusals were audited. No unresolved intents. Eight key files, four historical database files and the anchor file retained their SHA-256 hashes. Duplicate service registration refused; service deregistered, disposable service right revoked and accounts/root cleaned up.

Limits: synthetic-only frozen laboratory binary, not a released product. The build outputs were not retained or uploaded; no downloadable installer. The new Alpha5 SCM qualification did not inject a crash; prior crash proofs are separate. Keys remain raw binary files under ACL protection; no integrated DPAPI envelope, independent remote custody, signed distribution, dependency redistribution review or full transactional installer qualification. No customer data or production deployment. Next: integrate explicit installation/uninstallation ownership and rollback with the Alpha5 frozen profile and preserve private stores.
