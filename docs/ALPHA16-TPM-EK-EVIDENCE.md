# R8.2 — Offline TPM Endorsement Key evidence

Maher Daoud-Brikci — MIT — 2026-12-05.

Locally qualified source/test commit 18e71434892401474683daf30c974d38d582e550.
12/12 synthetic tests in 0.151 s, cryptography 46.0.4, no GitHub Actions.
Local Git blob hashes match remote copies:
- collector 52af4f2190bf8d5611a5de8891d32c27f80ac2b6
- tests a73e921e1c59171fd11662f12737b6b913cb9657

From repository root:
```sh
PYTHONPATH=experimental/tpm-authority python tests/tpm_ek_evidence_lab.py
```

References: [TCG EK Credential Profile for TPM Family 2.0](https://www.trustedcomputinggroup.org/resources/documents/http-trustedcomputinggroup-org-wp-content-uploads-tcg-ek-credential-profile)
and [TPM 2.0 Keys for Device Identity and Attestation](https://www.trustedcomputinggroup.org/resources/documents/tpm-2-0-keys-for-device-identity-and-attestation).

This is a deliberately restrictive, offline direct-root RSA subset,
not a general TCG profile validator, manufacturer trust store or
RFC 5280 path builder. Explicit external root pin and trusted clock.
Checks exact DER, RSA key size/exponent, direct signatures, validity,
CA and usage constraints, EK OID, three directoryName attribute OIDs,
and exact separately supplied SPKI. Refuses unimplemented extensions.
Manufacturer attribute values are not authenticated independently
of the supplied certificate or checked against a manufacturer catalog.
No intermediate chain, ECC/ML-KEM EK, revocation, live TPM query,
credential activation or independent platform provenance validation.
The supplied SPKI could itself be copied. Synthetic certificates
do not demonstrate physical identity. Outputs never authorize
hardware, possession, provisioning or runtime. No identifiers printed.

Tests cover valid synthetic evidence, wrong pin/signature/public key,
expiration, wrong EK purpose, disallowed signing use, missing
metadata, unknown extension, non-CA root, malformed DER and
trailing bytes. Next: separately qualified fresh credential
activation proof bound to the exact attestation key name and EK,
then controlled manufacturer/platform trust admission. No physical
TPM access, no provisioning, no production activation.
