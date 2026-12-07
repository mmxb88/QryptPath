# Alpha 4.29 third-generation activation — 2026-12-06 (Toronto)

PASS for third-generation activation on hosted Windows NTFS using actual SQLCipher.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Authority refactor: 8189aa99adfb46f7a581ff94d13af0490635069f
- Implementation: 06f0fdea762171c1fd9728cbf95f66f607e35e52
- Laboratory: 76f17b2f5604492302a3172a55b6e077951e1c5a
- Workflow: c48b27f79539b13e010c3c54762df76baa475197
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47750099010
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47750099010/job/146400716196
- All seven recorded job steps succeeded. CPython 3.14.10 x64 and hash-pinned SQLCipher. UTC December 7, Toronto December 6.

Actual execution markers:
```
COLD_RETIREMENT_OK stage=before new_process=true repeated=true preserved=4
COLD_RETIREMENT_OK stage=after new_process=true repeated=true preserved=4
Ran 6 tests in 4.138s
THIRD_GENERATION_ACTIVE_OK prior_events=100100 cumulative=100102 new_events=2 cold_reopen=true
THIRD_ACTIVATION_CRASH_OK stage=claim cold_recovery=true events=2
THIRD_ACTIVATION_CRASH_OK stage=transaction cold_recovery=true events=2
THIRD_ACTIVATION_CRASH_OK stage=committed cold_recovery=true events=2
Ran 9 tests in 23.575s
THIRD_ACTIVATION_NATIVE_ACCEPTED tests=15 prior_events=100100 cumulative=100102 third_abrupt_exits=3 cleanup=true
```

All six cold retirement regressions and all nine new activation tests passed. Full fixture: 100 legacy events plus 100000 bulk-authenticated active events, followed by two actual durable appends in a fresh third-generation process. The cumulative verified count was 100102, with identical proof on another fresh process reopening. Three historical file hashes remained unchanged (legacy source, legacy archive, second-generation archive). The retired second-generation source is deliberately modified by adding its durable activation claim. Old writer refused append. Premature activation, physical clone (including substituted caller identity after claim), modified claim, wrong anchors, unauthorized activation and missing retirement fence were refused. Three actual third-generation child exits (after claim commit, during activation transaction, after activation commit) recovered with two durable new events in each scenario and matching fresh-process verification. The transaction interruption required a native rollback journal; SQLCipher recovered it. Two additional prior retirement crash scenarios passed in the six-test regression suite.

Limits: synthetic history, not 100000 live RPC operations. Explicit offline trusted operator, independently retained physical identities, catalog tip, generation IDs, and original sealed digest are required. Activation is limited to generation three; the two earlier sources remain required for authority verification. Generalized fourth-and-later generation activation, bounded authority-chain checks, durable independent anchor storage, remote witness continuity, automatic rotation, whole-directory rollback resistance and physical power-loss behavior are not qualified. No production deployment or new distribution binary. Next: qualify a coherent installable pilot with bounded manual maintenance, and separately generalize rotation without claiming production readiness.
