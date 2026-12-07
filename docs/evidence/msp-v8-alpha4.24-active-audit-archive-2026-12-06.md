# Alpha 4.24 active audit segment archive — 2026-12-06 (Toronto)

PASS for non-destructive active journal archive schema 207 on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: 46e145751cc5a2f7b47cfdd088739fe531cb12b7
- Laboratory: 7464135cc006e6499b1406ed6bfe3341602c091c
- Workflow: 8a903bb8fd45ad32e720a865f9ac72a80c505945
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47741780426
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47741780426/job/146374372960
- All seven recorded steps succeeded; CPython 3.14.10 x64 and hash-pinned SQLCipher. UTC execution December 7, Toronto December 6.

Actual execution markers:
```
ACTIVE_ARCHIVE_FULL_OK events=100000 cumulative=100100 exact_rows=true originals_unchanged=true
Ran 8 tests in 8.155s
ACTIVE_ARCHIVE_NATIVE_ACCEPTED tests=8 capacity=100000 cleanup=true
```

Eight tests passed: full exact row preservation, source remains active, pending/empty source refusal, stale source anchor refusal, tampered archived history refusal, tampered generation refusal, keys/schema/generation checks, explicit authorization and no overwrite. The full fixture bulk constructs 100000 authenticated active rows on top of the independently archived 100-event predecessor, not 100000 real RPC calls. Actual native SQLCipher archive creation, verification and comparison of all original row tuples succeeded. Original retired predecessor, legacy archive and active source file hashes stayed identical in the full fixture. The new archive retains the nonzero genesis, predecessor context and original event MACs, with separate archive encryption key and authenticated manifest. A later source append does not invalidate a historical archive against its original expected anchor.

Limits: caller must retain independent generation fields, expected count and expected head and ensure distinct keys/private directories. Archive creation does not retire the active source, extend the physical archive catalog, or activate a further generation. No automatic rotation, deletion, remote custody, physical power-loss proof, production data or deployment. Next: admit mixed legacy/active archives with independently anchored catalog prefix continuity before retiring a second generation.
