# Alpha 4.19 independent audit checkpoint — 2026-12-06 (Toronto)

PASS for source-level independently retained authenticated checkpoint verification on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: 7bc7d55694b887e6b54033c06d436442d3723fc7
- Laboratory: a4a15ab8605a64bbd6357968c8f5f40c957daab2
- Workflow: 5e980c1ba44f6b1d9270e55adc89b180c90e6767
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47731483788
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47731483788/job/146341643743
- All seven recorded steps succeeded. CPython 3.14.10 x64; hash-pinned SQLCipher. UTC execution December 7, Toronto December 6.

Actual log markers:
```
ACTIVE_CHECKPOINT_ROLLBACK_REFUSED locally_valid=true checkpoint_events=4 actual_events=2
ACTIVE_CHECKPOINT_DIVERGENCE_REFUSED locally_valid=true checkpoint_events=2 actual_events=2
Ran 8 tests in 2.330s
OK
ACTIVE_CHECKPOINT_NATIVE_ACCEPTED tests=8 cleanup=true
```

All eight tests passed: prefix and exact head validation; valid shorter local history rejected; divergent locally valid equal-length history rejected; replayed checkpoint rejected against independently supplied latest tag; altered checkpoint and wrong key rejected; issuance with unresolved intent rejected; explicit enrollment/authorization; and reopen with a legitimate uncheckpointed tail.

The rollback simulation removed later rows and restored a valid earlier head within the same encrypted file, preserving its local physical identity and activation authority. The independently retained witness remained in test memory. This proves conditional rollback and divergence detection, not a remote witness, immutable external custody, monotonic publication or detection of changes beyond the last independent checkpoint. Caller must keep witness key, record and latest tag outside the audited rollback domain and ensure key independence from all other keys. No automatic service integration, no production deployment, no frozen executable rebuild. Nonfatal Node punycode warning in cleanup.

Next: durable independent witness custody, serialized compare-and-swap publication, explicit enrollment and no overwrite of the latest externally retained witness without authenticated prefix verification. Separately address performance without weakening full chain authentication.
