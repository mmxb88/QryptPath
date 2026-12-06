# Alpha 4.9 native audit capacity reservation — 2026-12-06

PASS for native Windows NTFS source-level SQLCipher audit capacity admission.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: ba3b747ad50ec1973463f04e02eacde9e497ff92
- Laboratory: 609753215e42e34bf4d51e9cf26e5b97b43398e6
- Workflow: 09002de0233148f6bf7d82e1d485a568b4b99fb2
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47707055012
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47707055012/job/146263890966
- All seven recorded steps succeeded; CPython 3.14.10 x64, hash-pinned SQLCipher.

Verified log markers:
```
test_concurrent_last_pair ... ok
test_corrupt_history_refused_near_capacity ... ok
AUDIT_CAPACITY_FULL_OK events=100000 pending=0 extra_intent_refused=true
test_exact_full_capacity ... ok
test_legacy_last_slot_preserved ... ok
test_pending_reservations ... ok
test_rpc_no_execution_at_capacity ... ok
Ran 6 tests in 6.036s
OK
AUDIT_CAPACITY_NATIVE_ACCEPTED tests=6 limit=100000 cleanup=true
```

The real-capacity fixture admitted the final pair and verified exactly 100,000 events with zero unresolved intents. Additional intent was refused without alteration. Two competing threads on distinct SQLCipher connections tested admission at the last pair using a deliberately reduced capacity. Reduced-capacity tests also exercised multiple pending reservations, corrupted history, a legacy stranded intent and refusal before any RPC broker access. No executable rebuilt; synthetic data only. No performance benchmark of the added near-capacity scans, archive or rotation, external freshness protection, or production qualification. Nonfatal Node punycode warning during cleanup.

Next gate: authenticated, non-destructive archival with complete chain verification, explicit destination creation, no plaintext export, and refusal of unresolved journals. Rotation and deletion remain separate and unauthorized until independently qualified.
