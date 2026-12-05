# R6.1 — Isolated witness authority candidate

Founder: Maher Daoud-Brikci. QryptPath code: MIT.
Base: published Alpha 13, 36f7b7db32b2d5258938fa3e786370cec7f73157.

This is a Linux local authority candidate, not a production or physical
anti-rollback implementation. A dedicated non-root UID owns a private
0700 directory and 0600 single-link database; distinct non-root client
UIDs are mapped to fixed scopes. Trusted ancestors and exclusive service
ownership are required. Offline provisioning creates a new file exclusively,
with a bounded set of initial scope/digest pairs supplied by a trusted
operator. The operator must establish their freshness independently.
The IPC client implements ReplayWitness read and advance but refuses
enrollment: existing enroll_fresh must not be called through this channel.
No remote enrollment, deletion, reset, reconciliation or automatic retry.

Every transaction validates the exact expected SQLite schema, complete
configured scope set, all row HMACs, counters and digests. CAS checks
both prior counter and digest; FULL synchronous DELETE journal mode.
Each frame has a bounded length and receive deadline, canonical JSON,
exact field allowlist, and kernel SO_PEERCRED UID checks on both ends.
A lost response does not roll back the committed transition. A subsequent
stale CAS is refused. Client receives only the scoped counter and digest.

Nine targeted laboratory tests exercise real distinct UIDs, private file
denial, scope denial, concurrent CAS, restart, tamper refusal, no service,
no overwrite, no enrollment and lost response. Root is only the lab
orchestrator, not the authority or client. No production system or
customer data. The HMAC key in tests is synthetic.

Limitations: the whole authority database (and its configuration/key)
can still be rolled back by a privileged attacker; HMAC authenticates
state, not freshness. An authorized client can submit arbitrary valid
successor digests for its own scope; this is a trust-service contract, not
independent portfolio semantics validation. No hardware counter, remote
authority, power-loss qualification, complete denial-of-service defense
or authenticated remote transport. No SQLCipher integration through the
new IPC client has yet been qualified. That integration and independent
non-rollbackable persistence are separate next gates.
