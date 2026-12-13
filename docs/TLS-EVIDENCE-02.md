# TLS-EVIDENCE-02 — scoped TLS review

Builds on SSH-EVIDENCE-01 (c618b435), not a replay of it or of R8/R9.
R8/R9 qualify/preserve a bounded authorized loopback observation. This lot
reviews independent normalized caller claims and preserves differences through
the evidence graph, the offline CBOM export, and planning.

Provide a bounded array of qryptpath-tls-evidence-v2 rows to
qryptpath.tls_evidence_v2.review(tenant, rows, as_of=..., max_age_seconds=...).
Each row requires schema, tenant, asset, context, collector, observed_at (UTC
seconds ending in Z), source, method, field and extract. Use opaque identifiers;
assign the same context only for the same endpoint, peer role, deployment/policy
epoch, and comparison scope. These associations and timestamps are claims,
not validated identities, trusted time or proof of a handshake.

* capability: normalized-implementation-capabilities
* configuration: normalized-effective-configuration
* negotiation: normalized-single-handshake-extract

The field is group or cipher-suite. Extract is a normalized LF/CRLF list of
names, with one name for a negotiation. TLS 1.3 only. No raw trace import or
network operation; the cipher suite never classifies the KEX or the certificate.
Only known exact names are classified by the existing parser; unrecognized
values remain unknown. Contexts with distinct same-source values or negotiated
values outside a single reported set require review, not an automatic conclusion
about the endpoint. Stale rows remain in the manifest but not in current groups.
A retained digest is a trace pointer, not attestation.

build_cbom/export_cbom take optional tls_records, tls_as_of and
tls_max_age_seconds; output is a CycloneDX 1.6 metadata property, not new crypto
assets, trust assertions or a change to observed TLS inventory. Export retains
explicit plaintext consent. PlanningSession.review_tls requires authorization
and existing analysis; it links exact inventory IDs and reports their existing
dependencies without changing plans, persistence, or migration decisions.
No UI wiring, native collection or commercial authentication change in this lot.

From the checkout root: py -3.12 tests/run_tls_evidence_02.py on Windows
(with the repository on PYTHONPATH); python3 tests/run_tls_evidence_02.py
on Debian with the same PYTHONPATH. Uses local fixtures, not live endpoints.
