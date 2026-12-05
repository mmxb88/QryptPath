# R5.49 — Anchored portfolio transaction candidate

Founder: Maher Daoud-Brikci. MIT for QryptPath code.

Base: 7200d6e52aa91f9208bce41abb211d4522ec48ba (qualified R5.48).
The service-side AnchoredPortfolio requires a dedicated MutationAnchor for
each audited transaction. It verifies the current checkpoint before admission,
then checks exact audit ancestry and reserves the successor durably before
local commit. After commit it verifies the committed state before acknowledging
the exact purpose-bound reservation. An interrupted operation remains pending;
no automatic retry, cancellation or recovery is provided. Reads and denied
operations that append an audit record are included. Unchanged diagnostics
do not advance the root. The old standalone advance API is disabled on this
anchor. No prior API is changed.

The service must exclusively own the database, storage/state keys and protected
anchor. A caller with those keys or filesystem access can bypass the opt-in
class. This is a service-side integration candidate, not an isolated mutation
RPC service or proof of mandatory deployment. No permanent protection against
replay of the entire root, real power-loss qualification, production activation,
or global qualification. Eight focused SQLCipher laboratory tests are proposed.
