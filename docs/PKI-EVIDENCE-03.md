# PKI-EVIDENCE-03 — separate server-leaf and intermediate CRLs

The offline planner's existing `verify_pki_lab()` can accept separate optional
`leaf_crl` and `intermediate_crl` bytes. The leaf CRL must come from the selected
intermediate. The intermediate CRL must come from the selected root. The
cryptographic validation of the original three-certificate TLS-server path is
unchanged, including server name, validity dates and native strict settings.

The original leaf result remains in `revocation` and `revocation_check`.
`path_revocation` adds the role-specific intermediate result, evidence coverage,
and the bounded aggregate. OpenSSL separately targets the exact intermediate
under the same pinned root for the intermediate revocation check; no optional
or ambient trust source is added. The root is the explicitly chosen trust
anchor and is not assessed for revocation here. Both verified and distinct
current CRLs are required before the aggregate can report both certificates
unlisted in these lab CRLs. Any verified revoked result is still reported when
the other CRL is absent; otherwise incomplete coverage is unknown, not good.

The CycloneDX 1.6 annex carries both statuses. The existing export lifetime
is further bounded by both authenticated CRL update windows. No production
binding, system trust, AIA, OCSP, CRL download, TLS handshake, or migration
authorization results from this workflow. The Windows Desktop panel still
exposes the leaf-only UI; this lot adds the programmatic planner/CBOM path,
not an intermediate CRL picker.

With existing Python cryptography support and OpenSSL 3, run
`python3 -m unittest -v test_pki_path_crl test_pki_leaf_crl test_pki_native_chain_02`
with the repository root and tests directory on PYTHONPATH. The fixture issues
ephemeral laboratory certificates and CRLs, does not read a real certificate
store, and deletes certificate/key fixtures at suite teardown.
