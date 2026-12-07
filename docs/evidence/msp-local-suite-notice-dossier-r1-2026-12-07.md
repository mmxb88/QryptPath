# Security R1 notice dossier — evidence, 2026-12-07

PASS [run 47910552025](https://github.com/mmxb88/QryptPath/actions/runs/47910552025), job 146946529811, source 3a0e347306e827ed42634469d9412330d9f605b7. The 33 registry crates matched the checksums in both upstream Cargo locks. All 64 candidate notices were downloaded and independently checked for SHA-256 and size from artifact 16100238419 (ZIP SHA-256 e844f0a6ef5b51cf1633d7ba0c8f789e0cd79649e253096aad9a02319a2e0984). No missing notice candidates.

The complete technical review dossier was assembled outside the runner from exact evidence artifacts 16098233526 and 16100238419, without recompilation. It contains 113 verified notice candidates: 29 wheel, 19 repository, 64 Rust and one OpenSSL 4.1.1 license. Some are duplicated or build-time-only and deliberately retained for review. Eight supporting files and two index files produce 123 archive entries.
- Dossier: QryptPath-Security-R1-notice-dossier.zip (293368 bytes).
- ZIP SHA-256: 34f16ebd083e43c386160cec688b06a5f586d058d5a25576f2663ff935161334.
- NOTICE-MANIFEST.json SHA-256: aca6ff137859492b06c02110820a6b48caae7f23ebd990612ceec3dd4e7ff293.
- The dossier was created in the review session, not uploaded as a GitHub release. Source evidence remains in the linked Actions artifacts (retention applies).

The exact external registry coordinates and checksums agree between the release tag and the attestation-referenced publishing commit, but their internal workspace version strings differ. The upstream wheel SBOM reports the released internal versions. Do not treat the attestation as independently validated source provenance. For self_cell 1.3.0, the SBOM offers Apache-2.0 OR GPL-2.0-only; propose Apache-2.0 for distribution. Preserve both collected texts as evidence, not a claim that GPL is required. Other declared options include MIT, BSD-3-Clause, Apache-2.0, Unicode-3.0, and Apache-2.0 WITH LLVM-exception. Legal selection and applicability require review.

Remaining gates: confirm complete exact CPython/native attribution (including Tcl/Tk and compression dependencies), PyInstaller exception applicability, SQLCipher and bundled OpenSSL notices; bind final attribution to an actual release build; run independent Windows workstation qualification; approve signing and distribution policy. No binary, customer data, payment, or release. No claim of completed legal review.
