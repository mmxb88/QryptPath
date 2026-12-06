# R9.4b — Coordinated SQLite witness and native NV recovery

Maher Daoud-Brikci — MIT. Alpha 16 public release unchanged.

Separate opt-in RecoverableWitness wrapper, no server admission.
An independent HMAC-SHA256 outer journal binds identity, exact full
predecessor scope inventory and one exact successor. Its key differs
from both the SQLite authentication key and inner NV journal key.
A dedicated outer file lock serializes operations and is held through
SQLite commit and outer intent deletion. The bounded authenticated
intent is durably published before inner anchor advancement.

Normal reads and advances refuse a pending outer intent. Explicit
offline recovery requires the independently recorded predecessor
global receipt, authenticates both journals, and verifies the complete
SQLite state and inner predecessor/successor commitments. If the inner
intent exists, its exact transition must match the outer journal.
SQLite must be exactly old or new. Old NV with new SQLite is denied.
Only old NV/old SQLite or matching successor NV with old/new SQLite
can complete. Recovery never extends NV. The outer intent survives
until the SQLite transaction commits and anchor state is verified.
No automatic retry, reset or reconstruction of missing evidence.

Sixteen planned cases include normal commit, interruption before
inner prepare/extension, after extension/inner completion/SQLite
commit, recovery interruption, wrong key or predecessor, modified
or stale journal, unrelated SQLite state, mismatched journals,
SQLite ahead of NV, missing and symlink journal. Eighty-four prior
simulator executions are retained. See the qualification result below.

Limits: trusted exclusive writer, private directory, OS, simulator,
independently managed keys and predecessor evidence. No concurrent
raw store/anchor access. Local SQLite witness is authenticated, not
SQLCipher portfolio data. This does not recover CRL files, application
transactions, TLS operations or genesis. Full simulator rollback,
malicious host, physical power loss, key theft and privileged
administration remain unqualified. A journal publication interrupted
with multiple hard links can deny recovery. No production admission.

## Qualification result

Exact tested candidate 4d3ef9531c58c7cb75e3aa7a11b7ca4aac60471a.
[Campaign](https://github.com/mmxb88/QryptPath/actions/runs/47587086026),
job 145884542072: success. 84 retained and 16 new simulator test
executions passed, no failures or skips. New suite: 1.470 seconds.
Actual SQLite transactions and native simulated NV operations;
injected interruptions and simulator restart, not physical power loss.
Recovery tests forbid NV extension and verify unchanged NV digests.
No server admission or real CRL file reconciliation in this profile.
