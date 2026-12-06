# QryptPath — post-quantum cybersecurity and migration research

**Founded by Maher Daoud-Brikci** · © 2026 Maher Daoud-Brikci · [MIT License](LICENSE)

## Alpha 17 — experimental research source

Version 0.1.0-alpha.17. Qualified research candidate; publication is a separate gate.

- [Consolidated qualification](docs/ALPHA17-GLOBAL-QUALIFICATION.md): 1595 passed / 1609 scheduled profile/platform executions, 14 expected skips, no failures/errors, eight successful jobs on exact candidate `316c9eaac9b2ba2d75db95ae5d8b775cfe0f2bf8`.
- [Windows TPM discovery](docs/ALPHA17-HARDWARE-ADMISSION.md): synthetic tests only, no hardware query.
- [Explicit NV recovery](docs/ALPHA17-NV-RECOVERY.md) · [Coordinated SQLite witness recovery](docs/ALPHA17-WITNESS-RECOVERY.md) · [Signed CRL recovery](docs/ALPHA17-CRL-RECOVERY.md).
- [Strict PQ TLS integration](docs/ALPHA17-PQ-TLS-RECOVERY.md) · [Four-UID encrypted integration](docs/ALPHA17-ENCRYPTED-RECOVERY.md): byte-identical SQLCipher restoration following pre-extension recovery; zero application transitions after recovered committed revocation.
- [Alpha 16 qualification](docs/ALPHA16-GLOBAL-QUALIFICATION.md) and [public prerelease](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.16).

**Scope:** synthetic laboratory only, no production activation. Explicit recovery never extends NV; it reconciles NV history, SQLite witness and CRL registry, not interrupted application CAS or SQLCipher mutations. Trusted exclusive writer, protected configuration and independently managed keys required. Full simulator-state rollback remains a demonstrated limitation. No physical TPM, real power-loss qualification, trusted measured boot or manufacturer provenance, or independent audit. Portable Windows/macOS checks do not qualify native SQLCipher/PQ/TPM profiles. No DOI claimed.

Reproduction: [exact consolidated workflow](.github/workflows/r9-5-alpha17-global.yml). Qualified executable and test files unchanged.

## Présentation / Overview

QryptPath, founded by Maher Daoud-Brikci, is open-source defensive cybersecurity research for cryptographic inventory, crypto-agility, evidence-aware post-quantum migration and experimental state integrity for MSPs. Use synthetic data only.

```sh
python -m qryptpath examples/synthetic.json --horizon 60 180
```

See [AUTHORS.md](AUTHORS.md), [CITATION.cff](CITATION.cff), [CodeMeta](codemeta.json), [SECURITY.md](SECURITY.md) and [MIT License](LICENSE). The earlier [Alpha 14 release](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.14) and [Alpha 13 demo](https://mmxb88.github.io/QryptPath/demo.html) remain available.
