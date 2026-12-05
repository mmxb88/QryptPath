# R5.47 — Monotonic restore checkpoint candidate

Founder: Maher Daoud-Brikci. MIT for QryptPath code.

Base: f16038bc364716730bbe70df0fb433b999be3ac2 (R5.46).
An independently provisioned, client-bound HMAC-protected CAS root holds a
context-bound digest of the current checkpoint and a generation. The caller
supplies a checkpoint as evidence, not as the authority. Restore is guarded
by a writer reservation on the root held until the entire R5.46 operation
returns; stale checkpoint claims are denied before backup reservation.
The new root advances only to a verified encrypted audit descendant with
strictly increasing sequence, nondecreasing highwater, matching instance and
authenticated audit prefix. Stale, equal and foreign successors are denied.
No generic claim/finish or overwrite of the root. Existing backup key policy
and encrypted envelope are unchanged. Existing R5.46 API remains available
for its separate experimental use and is not a security boundary.

The root must be exclusively controlled by a trusted service, with trusted
bootstrap, quiescent snapshot sources, independent protected persistence and
all relevant writers using the protocol. It stores authenticated plaintext
metadata, not secrets. A replay of the entire root database, including a valid
old HMAC, is NOT detected by this local prototype. Unanchored portfolio writes
are not protected. An isolated service with durable monotonic backing and
mandatory integration with portfolio mutation remain necessary. No process
isolation, hardware anti-rollback, permanent rollback immunity, automatic
activation, production readiness, or global qualification is claimed.

Ten new targeted tests. Qualification must be verified separately; no prior
test counts are rerun by this candidate workflow.
