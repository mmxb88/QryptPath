# Alpha 5.3 source-only preview — 2026-12-07

PASS for source packaging and artifact retention, not binary redistribution.
- Assembler: 8c35918e9545ae31638f577d87fd63e6215c3c4e
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Qualified laboratory: 99c674a4cfd40ed18911e1d990443cf050685c41
- Distribution documentation: a4df7834d8823b792e74c080fb84de5251a0948d
- Workflow: 78f23b50cf847c8ac92bb97bf14d1d40b485e84f
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47761371822
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47761371822/job/146436355481
- Artifact: https://github.com/mmxb88/QryptPath/actions/runs/47761371822/artifacts/16034163167
- Retention: 14 days, not a permanent GitHub Release.

Actual log evidence: 163 files, 865049 bytes, source-only archive SHA-256 4ba33d5c021ae027fbc6b717a9c9af9fab7a381c4c9ee4af47e09006a036e1a1. Two builds compared byte-identical; verification passed; deliberately incorrect independent digest rejected with archive digest mismatch. Final marker ALPHA5_SOURCE_PREVIEW_OK identical_repeat=true wrong_digest_refused=true binary_distributed=false. Artifact upload succeeded with three files, 219324 compressed bytes, outer artifact SHA-256 2ff9d7a853fe694f80bc556f63006fcc22771d2a351b207dea3208413a5b3992. Outer and inner ZIP hashes are distinct. Nonfatal Node deprecation warnings were observed.

The existing successful Alpha5.2 native service qualification is separate evidence. No new native executable was built, no installer executed, no third-party binaries redistributed, no permanent release created and no fresh native tests run in this source packaging workflow. The artifact has not been independently downloaded in this conversation. Next: review redistribution requirements or provide a local build route using separately obtained dependencies, then qualify a bounded offline installer. Do not represent the source preview as an installable product.
