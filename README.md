# QryptPath — post-quantum cybersecurity and migration research

**Founded by Maher Daoud-Brikci** · © 2026 Maher Daoud-Brikci · [MIT License](LICENSE)

## Alpha 16 — experimental research source

Version 0.1.0-alpha.16. Qualified research candidate; publication is a separate gate.

- [Consolidated qualification](docs/ALPHA16-GLOBAL-QUALIFICATION.md): 1519 passed / 1533 scheduled profile/platform executions, 14 expected skips, no failures/errors, seven successful jobs on exact candidate `3284b61d4ee18dec9a6f9b5519883c06fa410cf1`.
- [TPM EK evidence](docs/ALPHA16-TPM-EK-EVIDENCE.md), [credential activation](docs/ALPHA16-TPM-CREDENTIAL-ACTIVATION.md), [PCR quotes](docs/ALPHA16-TPM-PCR-QUOTE.md), [protected NV](docs/ALPHA16-TPM-PROTECTED-NV.md).
- [Native NV paired benchmark](docs/ALPHA16-TPM-NATIVE-NV-PERFORMANCE.md): median read 10.865 to 2.095 ms; CAS 36.794 to 6.547 ms, SWTPM only.
- [Combined native security](docs/ALPHA16-NATIVE-COMBINED-VALIDATION.md): 10/10, distinct UIDs, native NV-anchored signed CRL registry, strict hybrid TLS and byte-identical SQLCipher restore.
- [MSP evaluation protocol](docs/ALPHA16-MSP-EVALUATION.md): synthetic data only; no independent evaluator or customer endorsement.
- [Alpha 15 qualification](docs/ALPHA15-GLOBAL-QUALIFICATION.md) and [public prerelease](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.15).

**Scope:** laboratory-only, fictional inputs, no production activation. Native TPM evidence is simulator-only; no physical TPM or measured boot provenance. Full simulator-state rollback remains a demonstrated limitation. Quotes and NV profiles are separate; NV anchors the CRL registry, not every application transaction. No independent audit or production certification. Portable Windows/macOS checks do not qualify native SQLCipher/PQ/TPM profiles. No DOI claimed. Native adapters are opt-in experimental source, not activated by default.

Reproduction: [exact consolidated workflow](.github/workflows/r8-8-alpha16-global.yml). The qualified executable and test files are unchanged.

## Présentation / Overview

QryptPath, founded by Maher Daoud-Brikci, is open-source defensive cybersecurity research for cryptographic inventory, crypto-agility, evidence-aware post-quantum migration and experimental state integrity for MSPs. Use synthetic data only.

```sh
python -m qryptpath examples/synthetic.json --horizon 60 180
```

See [AUTHORS.md](AUTHORS.md), [CITATION.cff](CITATION.cff), [CodeMeta](codemeta.json), [SECURITY.md](SECURITY.md) and [MIT License](LICENSE). The earlier [Alpha 14 release](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.14) and [Alpha 13 demo](https://mmxb88.github.io/QryptPath/demo.html) remain available.
