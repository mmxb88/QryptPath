# PKI-EVIDENCE-02 — native lab certificate path

`PlanningSession.verify_pki_lab()` verifies one explicit, leaf → intermediate → root
path after an authorized inventory analysis. The three exact asset IDs must
follow two existing direct inventory dependencies, and the supplied anchor must
match the independently supplied SHA-256 digest of its DER bytes. The asset
bindings are declarations, not evidence of what a deployed service uses.

The OpenSSL 3 CLI verifies current dates, the certificate signatures, CA/path
constraints, TLS-server purpose and the literal reserved .test host name. The
provider checks the root self-signature and exactly three accepted depths.
Certificate inputs are bounded PEM/DER and staged in a fresh temporary directory
with one explicit anchor. Default locations and store loading are disabled.
There is no network, trust-store or key import, no current-user trust change,
and no CRL/OCSP check. Handle the output only as bounded offline lab evidence.

The returned report separates X.509 certificate signatures from TLS handshake
signatures (not measured here). The optional X.509 parser exposes the certificate
signature OID and validity dates, never grants trust, and may leave unavailable
fields unknown. Only registered exact OIDs are classified. A verified ML-DSA
certificate path is not a verified ML-DSA handshake, hybrid TLS, a production
trust result, or authority to migrate.

The live planner session can export a separate CycloneDX 1.6 metadata annex with
explicit plaintext consent. Reanalysis, lock, failed retry or five elapsed
minutes invalidates it. The plan and its dependencies remain unchanged. There
is no fresh GUI wiring in this lot. The platform provider is the fixed OpenSSL
CLI shipped with Git for Windows at its normal install path, or /usr/bin/openssl
on Debian. A missing incompatible provider refuses operation.

Reproduce from the checkout root with the root and tests folders on PYTHONPATH:
`python -m unittest -v test_pki_native_chain_02 test_pki_evidence_01`.
Native fixtures generate their own ephemeral signing keys; the test never
uses OS roots and removes the fixture directory at unittest cleanup. The
ML-DSA-44 case is explicitly skipped only when the existing provider does not
advertise it.
