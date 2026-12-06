# Alpha 4 native journal guard — 2026-12-06

PASS for synthetic NTFS journal and process lock qualification.
- Source: ff20fab8c8a8d59fbed24c6c567834caf23dee6e
- Workflow: 24be093c3768d0d723c527e71b3523bd2a9b1619
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47691242000
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47691242000/job/146213972895
- All four recorded steps succeeded.
- Native CPython 3.12.10 AMD64.
- Disposable scratch on NTFS, inheritance removed and runner/SYSTEM granted full control.

Actual log:
```
Ran 15 tests in 2.235s
OK
JOURNAL_GUARD_NATIVE_ACCEPTED tests=15 filesystem=NTFS synthetic=true cleanup=true installation_authorized=false
```

Seven guard scenarios and eight journal scenarios succeeded, including real subprocess termination, exclusive byte-range lock contention, reopening a retained key, HMAC refusal, hardlink refusal, idempotent recovery and refusal of ambiguous resources. The native OS lock and filesystem were exercised. The service/grant/start resources remain simulated files, not SCM or LSA operations. ACL provisioning was exercised, not cross-account key access. No anti-replay, DPAPI, power-loss durability, real SCM recovery, installation authorization or commercial distribution established. No binary rebuild.

Next gate: a narrowly scoped SCM registration recovery adapter with authenticated journal and real process termination. Do not widen to starting a SQLCipher service until its private-data mutation semantics are separately qualified.
