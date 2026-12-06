# Retained V8 client / V7 server archive integrity — 2026-12-06

Independent byte-level check of original GitHub Actions archives, downloaded through the authorized GitHub artifact endpoint and inspected locally without executing or extracting executables.

| Artifact | ID | Bytes | SHA-256 | ZIP entries | CRC errors |
|---|---:|---:|---|---:|---:|
| V8 Windows client, Node24 workflow | 15976021156 | 15300386 | f0d61d2e0dc32ae5491f604b72eec42a06f880b02bbf4a12d046885dda8bac60 | 73 | 0 |
| V7 Windows SQLCipher server | 15975275209 | 13225179 | 2d2dd816617c4499d4a452f782878ae3463291b3f894c203dd797604979bed52 | 92 | 0 |

Both archive SHA-256 values match the original reported digests. Client MANIFEST.json identifies source commit 3bb423ea5712e9b775a6308719d8d628cbbf8d29. All 72 declared file sizes and SHA-256 digests match the ZIP members; exact coverage of all non-manifest files verified. ZIP CRC check returned no errors for either archive.

Sources: https://github.com/mmxb88/QryptPath/actions/runs/47621354117 and https://github.com/mmxb88/QryptPath/actions/runs/47618807715.

Interoperability run 47621540751 failed with zero jobs returned by the Jobs API; no SCM execution, no interoperability result. Exact reason not exposed by available API. Integrity verification is not code signing, security audit, nor proof of interoperability. No production data, no rebuild, no deployment.
