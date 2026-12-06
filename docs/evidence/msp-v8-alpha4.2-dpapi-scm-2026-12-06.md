# Alpha 4.2 integrated DPAPI SCM recovery — 2026-12-06

PASS for hosted Windows NTFS registration-only recovery with mandatory current-user DPAPI.
- Source: eec95b3549ab362961ea8c805fecdd1c5f06e4f1
- Workflow: 9bb31058386271553cde6b6025ab22b00cebf9da
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47692364167
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47692364167/job/146217512570
- All five recorded job steps succeeded.

Verified log markers:
```
Ran 25 tests in 2.403s
OK
DPAPI_JOURNAL_NATIVE_ACCEPTED tests=25 filesystem=NTFS synthetic=true cleanup=true installation_authorized=false
NATIVE_REGISTRATION_CRASH slot=before state=NotRegistered exit=71 dpapi=true
NATIVE_REGISTRATION_RECOVERED slot=before repeated=true private_preserved=6 dpapi_key_unchanged=true
NATIVE_REGISTRATION_CRASH slot=after state=Stopped exit=71 dpapi=true
DPAPI_REGISTRATION_KEY_SUBSTITUTION_REFUSED slot=after state=Stopped
NATIVE_REGISTRATION_RECOVERED slot=after repeated=true private_preserved=6 dpapi_key_unchanged=true
NATIVE_REGISTRATION_CRASH slot=undo state=Stopped exit=71 dpapi=true
DPAPI_REGISTRATION_KEY_SUBSTITUTION_REFUSED slot=undo state=Stopped
NATIVE_REGISTRATION_UNDO_CRASH state=NotRegistered exit=71
NATIVE_REGISTRATION_RECOVERED slot=undo repeated=true private_preserved=6 dpapi_key_unchanged=true
LAB_SERVICE_LOGON_RIGHT_REVOKE_OK
DPAPI_REGISTRATION_JOURNAL_ACCEPTED install_interruptions=3 rollback_interruptions=1 recoveries=6 substituted_keys_refused=2 private_preserved=6 service_started=false cleanup=true
```

Actual SCM registration/removal, four abrupt process exits, six fresh recovery processes and two cross-transaction protected-key substitutions were exercised. Key envelopes retained their exact hashes after recovery. Inert server placeholder never started; six private fixtures were synthetic and not SQLCipher databases. The surrounding laboratory provisioned and revoked rights. Cross-context substitution refusal is not same-context replay protection. No production approval, privileged attacker resistance, power-loss durability or distribution claim.

Next gate: actual SQLCipher startup recovery, preserving durable application mutations instead of treating initialization as a reversible filesystem operation. Qualify that separately from this registration-only proof.
