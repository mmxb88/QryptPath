# Alpha 4.13 sealed audit successor — 2026-12-06 (Toronto)

PASS for source-level sealed successor preparation on hosted Windows NTFS with actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: a5712a285726bc081ee3610301cb73adcdaee564
- Laboratory: bc576acc83f7c94b7f8672e69692fdf07b71fc67
- Workflow: 4100ae66cebcd8ad314bb9dd14284d20e5e63477
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47720457499
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47720457499/job/146306678760
- All seven recorded steps succeeded; CPython 3.14.10 x64, hash-pinned SQLCipher. Execution timestamps are December 7 UTC, December 6 Toronto.

Verified log markers:
```
SEALED_SUCCESSOR_OK predecessor_events=100 originals_unchanged=true legacy_admission_refused=true
Ran 10 tests in 1.914s
OK
SEALED_SUCCESSOR_NATIVE_ACCEPTED tests=10 cleanup=true
```

All ten tests passed: advanced predecessor, existing destination, explicit authorization, key independence, original preservation, tampered genesis, tampered predecessor seal, unresolved predecessor, incorrect checkpoint and incorrect successor ID. A separate SQLCipher candidate with schema 203 was bound to a verified physical archive and catalog checkpoint, with a domain-separated HMAC seal and genesis. Original source and archive SHA-256 digests remained unchanged. The old AuditJournal implementation refused the candidate schema. No executable rebuilt. Nonfatal Node punycode warning in post-job cleanup.

Limits: this is preparation only, not live activation. The old journal can still accept writes after preparation, and multiple candidates can be prepared. No durable single-successor authority, crash recovery during activation, external freshness witness, or production deployment. Do not claim fork prevention until an activation authority and predecessor write fence are demonstrated. Next gate: design a durable single-winner transition, enforce predecessor retirement before activating the successor, and test interruption boundaries without deleting any history.
