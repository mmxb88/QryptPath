# Alpha 4.26 mixed audit successor preparation — 2026-12-06 (Toronto)

PASS for sealed third-generation preparation on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: 6666114dc2748516ab4e69e43f5fbf112b12c772
- Laboratory: d79caf0ff3f94e933d826c003962c57c4d2528fc
- Workflow: 2135d457cd9f22b1f93bd8e971ac9fbf3e6c7785
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47743371128
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47743371128/job/146379508943
- All seven job steps succeeded. CPython 3.14.10 x64 and hash-pinned SQLCipher. UTC execution December 7, Toronto December 6.

Actual execution markers:
```
MIXED_SUCCESSOR_SEALED_OK ordinal=3 prior_events=100100 originals_unchanged=true activated=false
Ran 8 tests in 10.394s
MIXED_SUCCESSOR_NATIVE_ACCEPTED tests=8 ordinal=3 prior_events=100100 activated=false cleanup=true
```

All eight tests passed: full sealed third generation, source remains active, stale source refused, pending source refused, wrong catalog and IDs, key reuse and authorization, overwrite and wrong successor ID refusal, legacy activation refusal. The full fixture uses 100000 bulk-authenticated synthetic events plus the initial 100-event predecessor. Four original files retained their byte hashes. The prepared successor has a distinct key, nonzero derived genesis and an authenticated predecessor seal. Readback and byte fingerprint are verified. Existing legacy activation cannot activate this candidate.

Limits: a sealed candidate is not an active writer. The preceding generation remains writable; retirement must reauthenticate the exact source, archive prefix and chosen sealed candidate. Multiple candidates may exist until durable retirement and physical activation claim. Independent catalog anchors and IDs remain operator inputs. No durable mixed-catalog publication, automatic rotation, production deployment or actual power-loss proof. Next: explicit active-generation retirement with transactional fencing and exact successor binding.
