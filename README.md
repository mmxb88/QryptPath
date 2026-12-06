# QryptPath — post-quantum cybersecurity and migration research

**Founded by Maher Daoud-Brikci** · © 2026 Maher Daoud-Brikci · [MIT License](LICENSE)

## Alpha 18 — experimental research source

Version 0.1.0-alpha.18. Qualified research candidate; publication is a separate gate.

- [Consolidated qualification](docs/ALPHA18-GLOBAL-QUALIFICATION.md): 1684 passed / 1698 scheduled profile/platform executions, 14 expected skips, no failures/errors, eight successful jobs on exact candidate `b245f80945a6de94169a22acabb125f4734b534c`.
- [Independent checkpoint laboratory scope](docs/ALPHA18-FRESHNESS-SCOPE.md): comparison, ML-DSA-65 signed challenges, SQLite persistence, native simulated TPM NV anchoring, authenticated coordinated recovery, and same-UID single-scope SQLCipher integration.
- [Alpha 17 qualification](docs/ALPHA17-GLOBAL-QUALIFICATION.md) and [public prerelease](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.17).

**Scope:** synthetic laboratory only. No production activation, physical TPM, actual power-loss qualification, trusted measured boot or manufacturer provenance, or independent audit. Full simulator and authority rollback remains a limitation. The new same-UID adapter does not establish independent process isolation or recover interrupted application CAS/SQLCipher mutations. Explicit authority recovery never extends NV. Trusted exclusive writers, private directories and separately protected keys are required. Portable Windows/macOS checks do not qualify native SQLCipher/PQ/TPM profiles. No DOI claimed.

Reproduction: [exact consolidated workflow](.github/workflows/r10-6-alpha18-global.yml). Qualified executable and test files unchanged.

## Présentation / Overview

QryptPath, founded by Maher Daoud-Brikci, is open-source defensive cybersecurity research for cryptographic inventory, crypto-agility, evidence-aware post-quantum migration and experimental state integrity for MSPs. Use synthetic data only.

```sh
python -m qryptpath examples/synthetic.json --horizon 60 180
```

See [AUTHORS.md](AUTHORS.md), [CITATION.cff](CITATION.cff), [CodeMeta](codemeta.json), [SECURITY.md](SECURITY.md) and [MIT License](LICENSE). The earlier [Alpha 14 release](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.14) and [Alpha 13 demo](https://mmxb88.github.io/QryptPath/demo.html) remain available.
