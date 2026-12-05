# QryptPath — Post-Quantum Cybersecurity and Migration Research

**Founder: Maher Daoud-Brikci** · Copyright (c) 2026 Maher Daoud-Brikci · [MIT License](LICENSE)

Version 0.1.0a14 (experimental research, R6.7). Open-source defensive research, not a production security product.

QryptPath explores evidence-aware cryptographic inventories, dependency-constrained migration planning, crypto-agility and defensive integrity controls for managed service providers. The main branch is an earlier research baseline; this candidate is separate.

## Research scope

- Explicitly supplied inventories and bounded algorithm classifications, with unknown or reported PQC not treated as security proof.
- Experimental scheduling, compatibility and recovery models; no authorization to change live infrastructure.
- Local laboratory hybrid TLS interoperability (NSS 3.110 client / OpenSSL 3.5.5 server, X25519MLKEM768, classical ECDSA authentication).
- Offline fictional MSP HTML, JSON and optional PDF reporting.
- Local SQLite security candidates, keyed audit/state integrity and independent checkpoint ancestry verification, subject to documented trust assumptions.
- Optional SQLCipher-encrypted portfolio and backup policy, AES-256-GCM backup envelopes, authenticated offline restoration, separate-UID laboratory IPC and an external exact-state witness contract.
- Isolated Linux witness authority, exact full-state external anchoring, mutually authenticated TLS 1.3 with pinned certificates, and TCP latency optimization.
- Non-authorizing interruption diagnostics; no automatic recovery or reset.
- Qualification and performance measurements: [Alpha 14 evidence and limitations](docs/ALPHA14-VALIDATION.md).

## Reproduction

From the repository root: python -m unittest discover -s tests -v. Python 3.10+ baseline; specific laboratory tests require local tools and optional Python libraries, and are subject to their own admission conditions. See [validation](docs/ALPHA12-VALIDATION.md) and branch-specific documents in docs/.

Use synthetic data only. No independent production audit, compliance certification, independent ML-DSA authentication, complete crash/power-loss qualification or real customer assessment. The remote anchor transport is laboratory-qualified over loopback, not independently hosted or hardware-backed. Simultaneous rollback of both authorities remains possible. Linux UID tests do not qualify Windows or macOS. Do not use the output as permission to deploy.

## Attribution

[Authors](AUTHORS.md) · [Citation](CITATION.cff) · [CodeMeta](codemeta.json) · [Zenodo metadata](.zenodo.json).

Official repository: https://github.com/mmxb88/QryptPath

No DOI is claimed before an actual archival record is verified.
