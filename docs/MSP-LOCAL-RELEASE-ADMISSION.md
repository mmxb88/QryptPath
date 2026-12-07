# Windows Preview Security R2 — release admission

Status: **private evaluation candidate retained**. Exact Security R2 archive delivered to the owner; no public release or production approval. SHA-256 e1b322adf7477db0097301afe6a21efd7153f8eed83f19750459eda4542fa719, 20,043,876 bytes.

## Technical evidence already accepted within synthetic scope

- Security refresh: [47909232113](https://github.com/mmxb88/QryptPath/actions/runs/47909232113), source c78f3c0aaa89136de55a70b22ec264bbe13de1af, 16 tests passed; Cryptography 51.0.1, OpenSSL 4.1.1; frozen runtime, derivative and ZIP diagnostic passed.
- Bidirectional recovery: [47909527743](https://github.com/mmxb88/QryptPath/actions/runs/47909527743), three revisions, original preserved.
- Notice collection: [47910552025](https://github.com/mmxb88/QryptPath/actions/runs/47910552025), 33 registry crates, 64 notices.
- Consolidated notice dossier ZIP SHA-256 34f16ebd083e43c386160cec688b06a5f586d058d5a25576f2663ff935161334. The dossier is a separate review artifact available from the review session, not a public software release.
- The exact dossier verifier (4977a100fde4f91c663d077450d6481e31131159) ran locally against the actual archive. It verified 113 notice hashes and size records, the exact 48-file inventory and system-runtime/lock/SBOM report bindings, and 33 registry crate notice records. Three negative input cases (single byte alteration, truncation, empty archive) were refused at the outer digest gate. No claims of deeper adversarial parser coverage.

- R2 notice review: [47920460359](https://github.com/mmxb88/QryptPath/actions/runs/47920460359), 115 notices and 24 attribution references verified.
- R2 exact archive: [47922042520](https://github.com/mmxb88/QryptPath/actions/runs/47922042520), 167 files, extracted diagnostic and native window passed on Windows Server 2022. [Retained archive evidence](evidence/msp-local-suite-sealed-review-r2-2026-12-07.md).

## Final admission sequence

1. Review the exact native and transitive licensing obligations and select applicable license options; retain notices and source references. The collected texts are not a legal opinion. QryptPath's existing MIT source grant remains in force.
2. Retain the exact owner-delivered R2 ZIP. No rebuild if the reviewed archive is unchanged. If any package content changes after review, qualify and retain the new archive and digest.
3. Follow the [R2 evaluation guide](MSP-LOCAL-WINDOWS-PREVIEW.md) on an actual Windows x64 workstation. Test the exact retained package, not a separately compiled binary. Record OS and runtime version, archive hash, diagnostic, actual manual GUI workflow and signature status. Do not disable security protections. Any failure prevents promotion for that environment.
4. Explicitly approve the distribution-specific license review and unsigned evaluation policy (or sign and requalify the changed archive). Keep MIT rights unchanged; no production or customer-data use implied.
5. Publish only the exact qualified archive and reviewed notices, with its SHA-256 and scope on the public release page. No production/customer data, automated migration or certified protection claims. Commercial support/service plans must be distinguished from the MIT source rights.

Do not create new feature or repetitive build work until an admission gate is actionable. No payment, signing certificate purchase or production authorization is implied.
