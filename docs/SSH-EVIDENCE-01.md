# SSH-EVIDENCE-01 v1 (local candidate)

The existing SSH parser is reused. A batch is caller-supplied and is never an
authenticated collector result. Supply a tenant, opaque asset identifier,
opaque observation context (the same endpoint/client/profile and session
where comparable), collector label, UTC timestamp in whole seconds, source,
method, and a sanitized KEX extract. Never put credentials, raw logs,
addresses or private keys in these fields. Scope labels are not access control.

Input methods are distinct: ssh -Q kex reports capabilities, expanded ssh -G
reports configuration, and an isolated client KEX-debug line reports only one
negotiated key exchange. No SSH command is executed by the module. Age is
relative to an explicit review cutoff and caller policy, not a trustworthy
clock. Stale observations remain traceable without counting as current.
Multiple current reports for the same context and source, or a negotiated
choice outside the comparable declared configuration/capabilities, call for
manual reconciliation. Configuration preference reordering is not flagged as
an algorithm-set conflict; no selection priority is inferred.

OpenSSH references: https://www.openssh.org/pq.html and
https://man.openbsd.org/ssh.1 . In the allowlist, ML-KEM plus X25519 and
sntrup761 plus X25519 are hybrid exchanges. No pure PQ SSH KEX is inferred
from a primitive name or an unrecognized vendor string. The result says
nothing about server authentication, signing, encryption, endpoint identity
or production coverage.

CBOM: build_cbom and export_cbom take optional ssh_records, ssh_as_of and
ssh_max_age_seconds. The review is a namespaced CycloneDX 1.6 metadata
property, not a cryptographic-asset assertion, and does not change components.
Export still requires plaintext consent. PlanningSession.review_ssh is a
read-only, explicitly authorized companion review of a currently analyzed
inventory and returns the inventory SHA-256 and exact asset links; it neither
changes the plan nor persists in .qpp projects. Desktop/UI wiring, external
schema validation, and native SSH/TLS measurements are outside this lot.

Run on Windows: py -3.12 -m unittest discover -s tests -p test_ssh_evidence_v1.py -v
