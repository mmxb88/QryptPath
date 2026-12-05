# R6.3 — Exact-state external authority anchor

Founder: Maher Daoud-Brikci. MIT. Base R6.2: 923fd8be91460b90dc196f487465b3a7f2d61f00.

The optional AnchoredWitnessStore binds all validated witness rows to one external receipt: the sum of per-scope counters and a domain-separated SHA-256 commitment over identity and sorted scope/counter/digest triples. A scalar counter alone cannot distinguish divergent states at the same sequence. The authority identity and anchor configuration must be protected independently and immutable in the admitted deployment.

Each operation validates the complete authenticated store in a SQLite transaction. Advance compares the exact previous receipt, calculates the unique expected successor, commits the external CAS first, reads it back, then updates and validates the local state before committing. If the external operation succeeded but the local commit failed, reopening refuses the mismatch. No automatic retry, reset, or recovery. Existing unanchored service remains a legacy option and must be excluded from the anchored deployment. AnchoredWitnessServer explicitly admits only the wrapper and reuses UID isolation.

The external AuthorityAnchor is a contract, not a production implementation. Test-only SQLite anchor is separately persisted, but replayable. Eleven tests cover restart, whole authority replay, same-sequence divergent scope or digest, unavailable authority, lost acknowledgement, local failure, stale CAS, identity/bootstrap and exhaustion, and deliberate replay of BOTH stores as negative control. Passing that negative control demonstrates the limit rather than resistance to dual rollback.

A real next backend must prove independent identity, freshness, durable exact-state transitions, exclusive access and no reset/reprovision bypass. TPM monotonic counters alone do not bind the complete state; a suitable hardware-bound commitment or independently protected remote exact-state authority must be qualified. No TPM or remote authority is claimed available. No hardware operation, network listener or production activation. Qualification pending.
