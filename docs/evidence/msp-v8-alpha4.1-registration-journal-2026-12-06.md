# Alpha 4.1 native SCM registration journal — 2026-12-06

PASS for hosted Windows NTFS registration-only recovery.
- Source: 313ab4439ab4791b653e8f0f4de8171cdebcdc4d
- Workflow: fdaed334ac390d53dae94f638eb07e5b9de92ff6
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47691658020
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47691658020/job/146215317827
- All five recorded steps succeeded.
- Native CPython 3.12.10 AMD64.

Verified log markers:

```
Ran 19 tests in 2.312s
OK
JOURNAL_GUARD_NATIVE_ACCEPTED tests=19 filesystem=NTFS synthetic=true cleanup=true installation_authorized=false
LAB_SERVICE_LOGON_RIGHT_GRANT_OK
NATIVE_REGISTRATION_CRASH slot=before state=NotRegistered exit=71
NATIVE_REGISTRATION_RECOVERED slot=before repeated=true private_preserved=6
NATIVE_REGISTRATION_CRASH slot=after state=Stopped exit=71
NATIVE_REGISTRATION_RECOVERED slot=after repeated=true private_preserved=6
NATIVE_REGISTRATION_CRASH slot=undo state=Stopped exit=71
NATIVE_REGISTRATION_UNDO_CRASH state=NotRegistered exit=71
NATIVE_REGISTRATION_RECOVERED slot=undo repeated=true private_preserved=6
LAB_SERVICE_LOGON_RIGHT_REVOKE_OK
REGISTRATION_JOURNAL_ACCEPTED install_interruptions=3 rollback_interruptions=1 recoveries=6 private_preserved=6 service_started=false cleanup=true
```

Three actual installer process exits and one actual recovery process exit were injected using os._exit. Real SCM registration and removal were exercised; six fresh recovery processes confirmed an absent service and unchanged private fixtures. Recovery in the undo slot was demonstrated after deletion of the registration credential file. The service binary was an inert placeholder, never started. The six private files were synthetic, not live SQLCipher stores. Account/right provisioning and cleanup were performed by the surrounding laboratory, not recovered transactionally. The journal key remains a raw random secret in an ACL-protected directory; DPAPI, anti-replay, hostile administrator resistance and power-loss durability are not established. No production deployment or distribution approval.

Next priority: protect the recovery key and qualify transaction handling of actual service startup and SQLCipher mutations separately. Do not infer full installer recovery from this registration-only proof.
