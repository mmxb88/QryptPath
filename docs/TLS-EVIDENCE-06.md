# TLS-EVIDENCE-06 — compare scoped session evidence without merging it

Debian’s strict OpenSSL loopback provider records a local capture ID and a
SHA-256 over the canonical report. These help detect accidental substitution
and avoid counting a single observation twice. Neither is an attestation.
Each report retains its tenant, exact asset/context, literal loopback endpoint
and timestamp. The CBOM annex makes the native report available without
mutating the underlying plan.

Witness coverage is explicit:

- Group: received ServerHello key_share from this verified connection.
- Handshake signature: received CertificateVerify from this connection;
  mldsa65 is SignatureScheme 0x0905 and its length is checked.
- Certificate signature: OID parsed from the presented leaf when the parser
  exists, distinct from CertificateVerify and from issuer identity.
- Presented certificate list: hashes of exact received DER certificates,
  **not** membership in the provider-verified certification path.
- Validation: runtime validates IP SAN, time and chain against one pinned
  fixture CA; issuer identity and validated-path member hashes are not exported
  by this provider.

`qryptpath.tls_session_comparison_06.compare(tenant, reports, as_of=...,
max_age_seconds=...)` keeps each capture as a separate row. No cross-tenant
comparison, duplicate capture, changed content or inferred merge. Freshness is
only an age policy, not a trusted timestamp. Differing scopes are reported,
not equated. No composite algorithm level, PQ assurance or migration decision
is inferred from the table; an importer could recreate a digest, so only use
it as a comparison of local reports, not as proof of authenticity.

The dedicated native regression is
`PYTHONPATH=. python3 tests/test_tls_session_readiness_06.py` on the authorized
Debian lab. It checks classical X25519 + ECDSA against a separate hybrid
X25519MLKEM768 + ML-DSA-65 session with an ECDSA-issued certificate. TLS05
tests are not replayed. The Windows provider remains unchanged. No full
production PKI, revocation support, remote transport, installer, or Windows
ML-DSA qualification is asserted.

References: [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml),
[RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html),
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html),
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
