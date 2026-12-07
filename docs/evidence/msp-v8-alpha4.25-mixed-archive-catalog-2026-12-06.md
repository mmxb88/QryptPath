# Alpha 4.25 mixed archive catalog — 2026-12-06 (Toronto)

PASS for mixed legacy/active archive catalog verification on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: 0846812283ab707bae459b3155dcc476b265369f
- Laboratory: e5a699fd4bc5b489645c0da5b29796a721a69392
- Workflow: bd3a4bf99193d22a0e34f78b8d1d4636f4e105fb
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47742367306
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47742367306/job/146376274069
- All seven job steps succeeded; CPython 3.14.10 x64 and hash-pinned SQLCipher. UTC execution December 7, Toronto December 6.

Actual execution markers:
```
MIXED_ARCHIVE_CATALOG_OK segments=2 events=100100 active_links=1 originals_unchanged=true
Ran 9 tests in 10.732s
MIXED_ARCHIVE_NATIVE_ACCEPTED tests=9 segments=2 events=100100 cleanup=true
```

All nine tests passed: full mixed catalog, legacy prefix compatibility, wrong generation ID, reordered archives, stale external anchor, modified archive bytes, authenticated catalog with wrong predecessor digest, wrong/reused keys and authorization, wrong count and head. Native verification authenticated a 100-event legacy archive and a 100000-event active archive, with contiguous cumulative range 101..100100 for the second archive. The four original files retained their byte hashes. The active fixture uses bulk construction of authenticated synthetic rows, not 100000 RPC calls. One archived generation link was verified, not a live third generation.

Limits: independent catalog tip/count and generation IDs are operator inputs. No durable catalog publication transaction, retirement of an active journal, activation of a third generation, automatic rotation, remote custody or physical power-loss claim. Old physical archive verifier remains a separate legacy-only path. No production deployment. Next: explicit offline mixed-prefix successor preparation and active retirement, preserving source fencing before any further writer is admitted.
