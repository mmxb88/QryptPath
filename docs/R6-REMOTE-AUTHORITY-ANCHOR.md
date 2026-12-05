# R6.4 — Authenticated remote exact-state anchor candidate

Founder: Maher Daoud-Brikci. MIT.
Base R6.3: da1b03e54b67a224d2aeaff0276b3e9358ab0fab.

The RemoteAuthorityAnchor implements the AuthorityAnchor contract using a
fixed literal IP endpoint, port, configured server name, authority identity
and SHA-256 pin of the peer leaf certificate. TLS 1.3 only, certificate
chain verification in both directions, client hostname verification, and
pins on both sides. TLS session tickets disabled. The peer identity,
request fields and successor receipt are explicitly checked. No network
discovery, auto-retry, reset, enrollment or certificate bypass. Each
connection serves one bounded canonical JSON request. The trusted operator
must provide an already-bound listener, independently provision the fixed
identity and protect the private keys, pins, configuration and state.

The server uses a dedicated authenticated WitnessStore for one authority
identity, commits exact CAS before replying and exposes only read/advance.
The complete R6.3 commitment and sequence are transported; a lost reply
does not trigger compensation or blind retry. The underlying software
database is still rollbackable. A genuine independent host or qualified
hardware must protect the anchor itself and its identity. The same-host
loopback lab is NOT evidence of independent hardware or administration.

Eleven tests use a temporary fictional CA, RSA laboratory certificates,
real TLS connections on 127.0.0.1 and separate SQLite stores. They cover
mutual authentication, pin and name denial, missing certificate, scoped
identity, denied reset/extra fields, stale CAS, durable lost acknowledgement,
endpoint unavailability and complete local authority replay with the
remote anchor state unchanged. The lost response is simulated at the
server send boundary after actual commit. No PQC TLS authentication claim,
physical power-loss test, Internet-facing service, production rollout or
hardware qualification. Certificate renewal, revocation policy, service
supervision, resource limits and independent-host operational admission
are separate deployment requirements. Qualification pending.
