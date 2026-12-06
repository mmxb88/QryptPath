# Alpha 3 native registration compensation — 2026-12-06

PASS for hosted Windows NTFS registration-only laboratory.

- Failed run: 47687922624; the injected post-registration failure reached an observed stopped native service, but the rollback verdict check failed.
- Correction: 1041f1b0a7ce83e457ce063099132edef7fc3593 isolates native deletion output from the scalar transaction result.
- Source: 34dca844c59096147b7333f5a891916a95e5bc2f
- Workflow: b4f18ae6f74cdd0572b5ad7041e7acb3b557dca7
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47688137286
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47688137286/job/146204258074
- All five recorded job steps succeeded.
- Ten portable compensation tests passed on Windows in 0.001 seconds (simulated adapter).

Actual native proof markers retrieved from the successful job:

```
LAB_SERVICE_LOGON_RIGHT_GRANT_OK
REGISTRATION_BEFORE_FAILURE_OK
REGISTRATION_NATIVE_STOPPED_OBSERVED
[SC] DeleteService SUCCESS
REGISTRATION_AFTER_READBACK observed=True scalar=True state=NotRegistered
REGISTRATION_AFTER_FAILURE_OK
REGISTRATION_EXISTING_AND_AMBIGUOUS_REFUSED
[SC] DeleteService SUCCESS
LAB_SERVICE_LOGON_RIGHT_REVOKE_OK
REGISTRATION_ROLLBACK_ACCEPTED before=1 after=1 success=1 existing_refused=1 ambiguous_refused=1 private_preserved=6 service_started=false cleanup=true
```

A real SCM service was registered in a disposable environment, with a deliberately inert placeholder binary and no service start. Compensation after injected failure was verified by exact service identity and absence readback. Six synthetic private fixtures preserved their hashes before final cleanup. No real SQLCipher stores were used in this particular test; the prior Alpha 2 lifecycle proof remains separate. The PowerShell registration wrapper and Python simulated compensation contract have not yet been joined into a full native installation transaction. Abrupt process termination, persistent journal recovery, actual start failure, full installation rollback, production use, signing and distribution remain unqualified. No deployment or public release.
