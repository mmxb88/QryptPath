# Alpha 4.21 lost witness receipt recovery — 2026-12-06 (Toronto)

PASS for bounded read-only recovery of a lost publication receipt using actual SQLCipher on hosted Windows NTFS.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: cf99c8ec9d32f23db30fe89851cdc81d15505d09
- Laboratory: 1c4b0f9ee9a1e8b51ed7b3a21d21ef9ccfd50184
- Workflow: ba0360afacd0cf645b370cbfb113b6b160994089
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47737603400
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47737603400/job/146361205296
- All seven recorded steps succeeded. CPython 3.14.10 x64 and hash-pinned SQLCipher. UTC execution December 7, Toronto December 6.

Actual execution markers:
```
WITNESS_LOST_RESPONSE_OK exit=71 response_absent=true recovered_sequence=2 unchanged=true
Ran 9 tests in 3.409s
WITNESS_RECOVERY_NATIVE_ACCEPTED tests=9 abrupt_exits=1 cleanup=true
```

All nine tests passed: actual child exit after commit and before response, uncommitted publication refusal, incorrect intended tag refusal, refusal after more than one publication advance, source rollback and divergence refusal, pending intent refusal, authorization and legitimate uncheckpointed tail, and initial receipt loss. The prior receipt and exact intended tag were retained before the child started. No new receipt was delivered by the child; reopening recovered the second publication without changing the custody database bytes. Repeated recovery was idempotent.

Limits: recovery covers only the immediate successor of the independently retained receipt, with an exact independently retained intended checkpoint tag. No recovery across multiple publications, simultaneous rollback of independent anchors, remote custody service, physical power-loss claim, or production integration. Synthetic local native lab only. Next: operational separation of checkpoint export, verification and custody; do not expose audit database keys to an untrusted network endpoint.
