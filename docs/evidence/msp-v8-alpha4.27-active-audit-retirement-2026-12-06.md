# Alpha 4.27 active audit retirement — 2026-12-06 (Toronto)

PASS for transactional active-generation retirement on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Implementation: de2cf6174ae6d8b64fbe3c937df958e847ee362e
- Laboratory: eb1fc6a15930340873f57f408ec4df48d30b985b
- Workflow: 851209efb1c8921c0d0ccbbce2b498e4533fd2d7
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47744378561
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47744378561/job/146382706162
- All seven job steps succeeded. CPython 3.14.10 x64 and hash-pinned SQLCipher. UTC execution December 7, Toronto December 6.

Actual execution markers:
```
ACTIVE_RETIREMENT_FULL_OK events=100000 cumulative=100100 fences=15 originals_unchanged=true
ACTIVE_RETIREMENT_CRASH_OK stage=before recovered=true
ACTIVE_RETIREMENT_CRASH_OK stage=after recovered=true
Ran 8 tests in 12.588s
ACTIVE_RETIREMENT_NATIVE_ACCEPTED tests=8 events=100000 fences=15 abrupt_exits=2 cleanup=true
```

All eight tests passed: full retirement, raw DELETE fences on five tables, competing candidate refusal, changed source refusal, unauthorized and altered candidate refusal, missing fence refusal, abrupt exit before commit and abrupt exit after commit. The full fixture authenticates 100000 synthetic active event rows plus the initial 100-event predecessor, not live RPC throughput. The source's original audit rows remain identical; the retirement transaction intentionally changes its schema and adds a retirement record and 15 triggers. Four other files retain their byte hashes. The third generation remains sealed. An existing ActiveJournal instance refuses further writes after retirement, and legacy reactivation is refused. Native rollback recovery and matching idempotent retirement were confirmed using the parent's previously admitted journal object.

Limits: recovery from a completely fresh process after committed retirement is not qualified. The third generation has not been activated; no end-to-end second rotation, automatic rotation, durable external catalog publication, privileged-attacker resistance, or physical power-loss proof. Independently retained anchors, private directories and trusted offline operator remain required. Triggers are local write fences, not protection against a privileged SQL schema administrator. Next: authenticated cold reopening of retired generations, durable physical successor claim and native third-generation activation with crash recovery.
