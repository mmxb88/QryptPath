# R6.6 — Read-only interruption diagnostics

Founder: Maher Daoud-Brikci. MIT.
Base: R6.5b performance evidence commit 22a8914556c76a75b4ddcda72292fcf20c17efaa.

This offline maintenance function observes the complete authenticated local
witness state while holding its transaction across a fresh external
anchor read. It returns only a status and sequence numbers, never keys,
scope contents or digests. It uses the existing SQLite transaction
(opened read/write to obtain the existing lock), but performs no logical
writes. It cannot determine the cause of divergence or authorize runtime.

Statuses: matched, external_ahead, local_ahead, same_sequence_divergence,
local_unverified, external_unverified. Every result explicitly sets both
recovery_authorized and runtime_authorized to false. No reset, retry,
compensation, automatic repair, counter changes or new network endpoint.
A matched result is not proof of freshness under simultaneous rollback.

Nine tests cover the above states, malformed receipts, wrong object types,
and the explicit negative control for dual rollback. Database bytes are
compared before and after each diagnostic and external advance is forbidden
in the test. Trusted exclusive maintenance and independently authenticated
anchor identity remain prerequisites. Actual power loss, independently
hosted or hardware-backed anchoring and a separately reviewed recovery
procedure are still unqualified. No production activation.
