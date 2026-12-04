# R1.3a — X.509 OID metadata and shared evidence envelope

Experimental, offline, synthetic data only. No Windows collector, AD CS integration, certificate parsing, chain building, key access or cryptographic operation is implemented in this increment.

parse_certificate_metadata accepts exactly two caller-supplied OID strings: public_key_oid and signature_oid. It distinguishes the subject key from the certificate signature. The finite role-specific vocabulary includes ML-DSA-44/65/87 per RFC 9881. Unmapped OIDs require review. Parameters, inner/outer signature consistency, key usage, trust, revocation, validity and chain are not assessed. No safety or compliance conclusion.

envelope(tenant, asset, observation, observed_at=None) accepts sanitized JSON-compatible outputs of the SSH, TLS and X.509 adapters. It uses a deterministic Python JSON encoding and SHA-256, including tenant/asset labels and optional claimed UTC timestamp. The digest identifies encoded content only; it is not authentication, attestation, a signature, or a standardized cross-language canonicalization. Freshness remains unknown. Tenant identifiers are not an isolation mechanism. The envelope is a detached mutable snapshot, not an immutable record; changes invalidate the original digest. This is not a general schema validator, secret scrubber or hostile-input resource boundary. Only pass sanitized adapter outputs from a trusted local caller. No real customer data.

References:
- https://www.rfc-editor.org/rfc/rfc9881.html
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/about/about_certificate_provider?view=powershell-7.6

Validation: Python 3.13.5, isolated ChatGPT container, PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v: 41 methods, 0 failures, 0.004 s (33 previous + 8 new). All synthetic. Existing source and test blobs matched main before execution. New tested Git blobs:
- qryptpath/cert_evidence.py: cb751552fdeec5fbda0062398afe5ef58a149bab
- qryptpath/evidence.py: 6f9f8b90f353fd548f1b314b3970bc7901300323
- tests/test_cert_evidence.py: 415b42cd026b99d22a37a04298db4762eae48cdb

Next gate: explicitly scoped Windows certificate-store metadata collection, native Windows qualification, AD CS dependency inventory. Do not represent this offline adapter as a completed Windows collector. Evidence schema and conflict handling require further validation before use in the migration planner.
