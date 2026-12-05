# R5.48 — Separate-UID restore anchor IPC laboratory

Founder: Maher Daoud-Brikci. MIT for QryptPath code.

Base: daa299ac055999bea61964d64573dc040875954c (R5.47).
A fixed Unix-domain socket exposes checkpoint reservation and completion only.
Both peers check kernel SO_PEERCRED UIDs; service and client UID must differ.
The socket directory must be service-owned and nonwritable by clients.
The service alone owns its private anchor directory and HMAC key. The protocol
uses bounded canonical frames and fixed request shapes, no paths or keys
provided by remote requests. No network or remote root creation/advance.
A reservation is persisted before success is returned. Disconnect, client
exception or interruption leaves the root pending, even after reopening.
Only explicit completion on the same connection releases the reservation and
increments its generation. No recovery/clear endpoint.

Laboratory tests use a root orchestrator and a fresh exec as an unprivileged
client UID (not a recommended privileged production service). The integrated
test transfers ownership of synthetic client data only; the anchor and its
key remain inaccessible. Local preliminary OS primitive check is not an
integrated code qualification. Real SQLCipher tests require the existing
laboratory dependencies and an isolated Linux CI runner.

Limits: trusted ancestors, trusted bootstrap and configured UID/socket
association remain required. Same UID, root and hostile service operators
are outside the boundary. A client holding portfolio or backup keys can still
bypass opt-in APIs; the policy service remains client-local in this lot.
Client completion is a protocol acknowledgement, not proof of a physical
restore. Stalled/malicious authorized clients can block the service.
No permanent protection against replay of the entire root, mandatory
portfolio integration, independent hardware monotonicity, deployment
hardening, production activation or global qualification is claimed.
