# QryptPath — post-quantum cybersecurity and migration research

**Founded by Maher Daoud-Brikci** · © 2026 Maher Daoud-Brikci · [MIT License](LICENSE)

## Alpha 15 — experimental research source

Version 0.1.0-alpha.15. Release candidate; publication and archive preflight are separate.

- [Consolidated qualification](docs/ALPHA15-GLOBAL-QUALIFICATION.md): 1439 passed / 1453 scheduled executions, 14 expected skips, zero failures/errors, seven successful jobs on exact candidate `23a1149940742b73cfe04f8caf4cf789f020a7fa`.
- [Combined encrypted security](docs/ALPHA15-COMBINED-SECURITY-VALIDATION.md): 9/9, four distinct UIDs, two simulated TPMs, eight external transitions, byte-identical encrypted restore.
- [Mandatory ML-DSA CRL](docs/ALPHA15-PQC-CRL-VALIDATION.md), [persistent CRL rollback guard](docs/ALPHA15-PQC-CRL-ROLLBACK-VALIDATION.md), [simulated TPM authority](docs/ALPHA15-TPM-SIM-VALIDATION.md), [TPM CRL integration](docs/ALPHA15-TPM-CRL-VALIDATION.md).
- [Independent ML-DSA signatures](docs/ALPHA15-INDEPENDENT-MLDSA-VALIDATION.md), [PKI](docs/ALPHA15-INDEPENDENT-PKI-VALIDATION.md), [mutual TLS](docs/ALPHA15-MUTUAL-TLS-VALIDATION.md), [reverse mutual TLS](docs/ALPHA15-REVERSE-MUTUAL-TLS-VALIDATION.md), [native authority](docs/ALPHA15-PQC-AUTHORITY-VALIDATION.md).
- [Portable core](docs/ALPHA14-PORTABLE-CORE-VALIDATION.md) and [POSIX authority](docs/ALPHA14-POSIX-AUTHORITY-VALIDATION.md). Windows/macOS portable checks do not qualify native encrypted/TPM profiles.

**Scope:** laboratory-only, fictional inputs, no production activation. TPM simulation is not hardware protection; full simulator-state rollback remains a demonstrated limitation. No physical TPM, production certification or independent audit. No DOI claimed. The native laboratory adapters are opt-in source, not installed or activated by default.

Reproduction: [exact consolidated workflow](.github/workflows/r7-7-alpha15-global.yml) and [combined laboratory workflow](.github/workflows/r7-6-combined-security.yml). The prior qualification source is unchanged in its executable and test files.

## Présentation / Overview

QryptPath, founded by Maher Daoud-Brikci, is open-source defensive cybersecurity research for cryptographic inventory, crypto-agility, evidence-aware post-quantum migration and experimental state integrity for MSPs. Use synthetic data only.

```sh
python -m qryptpath examples/synthetic.json --horizon 60 180
```

See [AUTHORS.md](AUTHORS.md), [CITATION.cff](CITATION.cff), [CodeMeta](codemeta.json), [SECURITY.md](SECURITY.md) and [MIT License](LICENSE). The earlier [Alpha 14 release](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.14) and [Alpha 13 demo](https://mmxb88.github.io/QryptPath/demo.html) remain available.
