# Windows Preview Security R1 — release admission

Status: **candidate only**. No binary retained from the qualified Windows build. No production approval or legal clearance.

## Technical evidence already accepted within synthetic scope

- Security refresh: [47909232113](https://github.com/mmxb88/QryptPath/actions/runs/47909232113), source c78f3c0aaa89136de55a70b22ec264bbe13de1af, 16 tests passed; Cryptography 51.0.1, OpenSSL 4.1.1; frozen runtime, derivative and ZIP diagnostic passed.
- Bidirectional recovery: [47909527743](https://github.com/mmxb88/QryptPath/actions/runs/47909527743), three revisions, original preserved.
- Notice collection: [47910552025](https://github.com/mmxb88/QryptPath/actions/runs/47910552025), 33 registry crates, 64 notices.
- Consolidated notice dossier ZIP SHA-256 34f16ebd083e43c386160cec688b06a5f586d058d5a25576f2663ff935161334. The dossier is a separate review artifact available from the review session, not a public software release.
- The exact dossier verifier (4977a100fde4f91c663d077450d6481e31131159) ran locally against the actual archive. It verified 113 notice hashes and size records, the exact 48-file inventory and system-runtime/lock/SBOM report bindings, and 33 registry crate notice records. Three negative input cases (single byte alteration, truncation, empty archive) were refused at the outer digest gate. No claims of deeper adversarial parser coverage.

## Final admission sequence

1. Review the exact native and transitive licensing obligations and select applicable license options; retain notices and source references. The collected texts are not a legal opinion. QryptPath's existing MIT source grant remains in force.
2. Execute the [independent workstation procedure](MSP-LOCAL-INDEPENDENT-WINDOWS-QUALIFICATION.md) on an actual Windows x64 workstation. The source-build procedure is not a test of a subsequently distributed archive.
3. Once the legal/distribution policy is explicitly approved, perform a single final hash-locked candidate build including the reviewed attribution texts and actual license, guide and prerequisites. Reconcile the new inventory, retain the exact resulting ZIP and its SHA-256. Old binary hashes do not apply to a rebuilt ZIP.
4. Run the diagnostic and actual GUI evaluation from that final extracted ZIP on an independent workstation. Do not disable Windows security protections. Record signatures (or an explicitly approved unsigned evaluation policy), OS/runtime version, package hash and observed results. Any failure prevents promotion.
5. Publish only the exact qualified archive and reviewed notices, with its SHA-256 and scope on the public release page. No production/customer data, automated migration or certified protection claims. Commercial support/service plans must be distinguished from the MIT source rights.

Do not create new feature or repetitive build work until an admission gate is actionable. No payment, signing certificate purchase or production authorization is implied.
