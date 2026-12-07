# Alpha 5.5 verified local staging and SCM — 2026-12-07

PASS on hosted Windows NTFS. The newly compiled local build, not an older binary, was verified and staged into the actual SCM laboratory.
- Stager: d083872328905086425bbefe0d4e89f299e18be8
- Empty-resource correction: 4b5ebf513c6f6576853f1834dfc465c4871d0b60
- Tests: 392dfb290add21d9ccdb8b7616684e5fca592167
- Workflow: c27351d5c31b619c2d1a3eea73242daa6cf2a63e
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47767982341
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47767982341/job/146457493177
- Evidence artifact: https://github.com/mmxb88/QryptPath/actions/runs/47767982341/artifacts/16037355939 (14 days). All eight recorded job steps succeeded.

Actual execution markers:
```
ALPHA54_WHEEL_LOCK sha256=ca946bdcae05bca0b3fbc6959a93f0f86c63e9b2421819a50885e1c7353b7a6f wheels=8
ALPHA54_LOCAL_BUILD_OK files=72 receipt_sha256=3edf88530dd1e548ed8913b3c096022cbd5ead7a2fd1fcea1e6f9efd3160d84a service_installed=false
ALPHA54_NATIVE_BUILD_ACCEPTED wheel_count=8 wrong_lock_refused=true tampered_wheel_refused=true binaries_uploaded=false
Ran 6 tests in 2.985s
ALPHA55_STAGE_TESTS_OK tests=6 original_files=72
ALPHA5_OFFLINE_PROVISION_OK historical_events=4 generation=3 stores=7
ALPHA5_REGISTRATION_RECOVERED slot=before repeated=true private_preserved=18
ALPHA5_REGISTRATION_RECOVERED slot=after repeated=true private_preserved=18
ALPHA5_REGISTRATION_COMMITTED dpapi=true service_started=false
SCM_RPC_FIRST_OK revision=2 tenant_isolated=true
SCM_RPC_STOP_OK frozen_server=true audit_events=12 denied=1 unresolved=0
SCM_RPC_RESTART_OK revision=2 duplicate=false tenant_isolated=true
SCM_RPC_STOP_OK frozen_server=true audit_events=24 denied=2 unresolved=0
ALPHA5_SCM_PILOT_OK cycles=2 rpc_events=24 cumulative=28 preserved=13 receipt=verified
ALPHA5_REMOVAL_RECOVERED repeated=true private_preserved=19 receipt=verified
ALPHA5_INSTALL_NATIVE_ACCEPTED registration_interruptions=2 removal_interruptions=1 cycles=2 rpc_events=24 cleanup=true
ALPHA55_STAGE_SCM_ACCEPTED staging_tests=6 actual_scm_cycles=2 registration_interruptions=2 removal_interruptions=1 binaries_uploaded=false
```

The previously retained wheel-lock digest matched. Six actual staging tests passed: exact copy, existing destination and unauthorized refusal, wrong receipt digest, altered/extra file refusal, unsafe paths, hardlink refusal. The 72-file package was staged and read back, then staged again into the protected disposable SCM root. Actual transactional service registration, two service cycles and forward-only removal passed; the post-removal receipt was authenticated. Three abrupt exits were recovered and the 19 private files/anchor objects were unchanged during removal. The intermediate staged tree passed final verification. Deliberately corrupted wheel and lock checks failed as expected; these were not unexpected workflow failures.

Limits: synthetic lab only. The build receipt was created and consumed on the same runner; no independent trust or binary reproducibility claim. The receipt hash differs from Alpha5.4, so byte reproducibility is not established. The artifact contains build evidence only, not binaries, and has not been independently downloaded in this conversation. No autonomous ordinary-machine service installation, code signing, redistribution clearance or customer-data use. The graphical package assistant added in ddbe0390b342bf2314bf39c3682771bb99c1dc66 is a separate, unqualified source candidate and was not part of this workflow. It verifies/stages only; it cannot register or start a service.
