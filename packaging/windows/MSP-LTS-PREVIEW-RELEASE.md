# QryptPath MSP Pilot 0.1.0-pilot.1 — Windows LTS preview

Experimental, unsigned, single-operator desktop preview by Maher Daoud-Brikci (MIT authored source). Intended for evaluation with fictional data only. Not production-approved, independently security-audited, TPM-backed, FIPS-certified, or a multi-user Windows service.

Download the portable ZIP, verify its SHA-256 against SHA256SUMS.txt, extract the entire QryptPath folder and run QryptPath.exe. Windows x64 and the current Microsoft Visual C++ v14 x64 runtime are prerequisites. No separate Python installation is required. No Windows 10 clean-install qualification. Do not disable Windows security protections. Keep all data and keys outside the application directory.

Native admission: [61 tests and synthetic bidirectional database compatibility](https://github.com/mmxb88/QryptPath/actions/runs/47605084849).
Frozen executable: [61 tests, DPAPI, SQLCipher, backup/restore, locking and read-only certificate collection](https://github.com/mmxb88/QryptPath/actions/runs/47605889930).
[Exact archive preflight](https://github.com/mmxb88/QryptPath/actions/runs/47605972980).
[Upstream wheel attestation and native binary match](https://github.com/mmxb88/QryptPath/actions/runs/47606149752).

Runtime: CPython 3.14.10, OpenSSL 3.5.9, SQLCipher Community 4.21.0 with OpenSSL 3.5.10, Tk 9.0. Binary application source commit: 2f4cebd321f18aab4062c6930108303ebe0220d0. The release tag additionally includes later license notices and packaging documentation. The final archive adds the community-hooks license without altering previously qualified executable files. SHA-256 is an integrity check, not an Authenticode signature.

The known native dependencies and freezer/runtime-hook licenses have been collected in runtime-notices. SQLCipher Community is used under its BSD-style license; third-party materials retain their own licenses. No Inno Setup installer or Microsoft redistributable DLLs are shipped in this preview. This is a limited redistribution review, not legal advice or comprehensive third-party provenance clearance. No commercial production authorization is asserted.

DPAPI-only keys may be unrecoverable after account or machine loss. Use independent protected recovery material when needed. Sources and exported reports may remain plaintext. The planner identifies migration priorities; it does not perform automatic cryptographic replacement.
