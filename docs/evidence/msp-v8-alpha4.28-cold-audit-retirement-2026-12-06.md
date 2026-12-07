# Alpha 4.28 cold audit retirement recovery — 2026-12-06 (Toronto)

PASS for cold second-generation retirement recovery on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: 68c0a9c774c38e32552a2a632138dbc2466cf3f6
- Laboratory: 79caeeb5bcd560622f70d4ff17327cff79392a63
- Workflow: 829f57fe811652df3339155849b69593d879e1a9
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47747358365
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47747358365/job/146392113053
- All seven recorded job steps succeeded. CPython 3.14.10 x64, hash-pinned SQLCipher. UTC execution December 7, Toronto December 6.

Actual execution markers:
```
COLD_RETIREMENT_OK stage=before new_process=true repeated=true preserved=4
COLD_RETIREMENT_OK stage=after new_process=true repeated=true preserved=4
Ran 6 tests in 3.308s
COLD_RETIREMENT_NATIVE_ACCEPTED tests=6 abrupt_exits=2 fresh_process_recoveries=4 cleanup=true
```

All six tests passed: cold recovery before and after commit, independently retained identities, tampered legacy claim refusal, physical clone refusal, and wrong anchor/authorization refusal. Two actual child exits with exit code 71 and four subsequent fresh-process recoveries succeeded. The before-commit scenario required a native rollback journal, and recovery removed it through SQLCipher. After-commit recovery preserved the retired source's exact fingerprint. Both scenarios retained the four other file hashes and kept the third generation sealed. The new process reconstructs the authority from the authenticated legacy retirement and physical claim, with independently retained source identities and sealed successor digest; no live writer is returned.

Limits: this API is deliberately limited to second-generation retirement. Retained anchors and keys are supplied by a trusted offline operator (synthetic test fixture); durable independent storage of those inputs is not qualified. Recovery of an active third-generation journal, activation of further generations, automatic rotation, remote custody, whole-directory rollback resistance and physical power-loss behavior remain unqualified. No production deployment or customer data. Next: authenticated single-winner physical activation claim for the third generation and native restart/crash qualification.
