# R9.4e — Encrypted integration with recoverable CRL

Maher Daoud-Brikci — MIT. Alpha 16 public release unchanged.

The four-UID R8.7 SQLCipher laboratory is retained as reference
and a separate candidate uses the R9.4d native strict PQ TLS
transport with recoverable content-addressed CRLs. The witness and
external authority have distinct simulator state, index credentials,
SQLite authentication keys and two journal keys; cross-UID secret
access is explicitly checked. No changes to the application engine.

Twelve planned cases repeat the ten R8.7 scenarios with the new
transport, and add two explicit recovery paths. Before extension,
the old signed CRL remains admitted and the complete synthetic
backup/restore must succeed (two portfolio and six policy
transitions, byte-identical restore). After extension, the committed
revocation must remain effective with zero application transitions.
Recovery commands execute during a quiescent fixture phase with
no requests in flight. The predecessor is derived independently
from the original synthetic signed fixture; neither journal selects
the predecessor. Recovery must not extend NV.

The ten retained native R8.7 cases and twelve new-profile cases
are pending qualification. Read-only isolated container, no network,
no physical device passthrough. Four active UIDs and the reserved
denied UID use the previous laboratory security controls.

Scope: recovery of CRL registry state only. This is not recovery
of an interrupted application CAS, encrypted portfolio mutation or
backup transaction; those remain fail closed. No automatic retry,
fallback, remote recovery, real power loss, physical TPM, full
simulator rollback protection, malicious host resistance, independent
audit or production admission. The fixture's original active.crl
is bootstrap input only; TLS selects exact content-addressed bytes.
