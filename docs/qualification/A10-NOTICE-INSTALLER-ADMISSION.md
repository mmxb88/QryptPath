# A10 notice-bearing installer — admission record

2026-12-08. Status: **hosted laboratory passed; redistribution blocked**.

## Verified candidate

- Exact source: `eba3e07259663464e922557fccf896a6af9c29b5`.
- [Hosted Windows qualification](https://github.com/mmxb88/QryptPath/actions/runs/48096983176): 510 Python files parsed, eleven locked wheels installed, 48 retained runtime files, 45 Microsoft system-runtime files omitted, 115 third-party notices, three supplemental documentation files, 166 installed payload files checked.
- Compiler engine: Inno Setup 6.7.1 (reported in the job log).
- Exact tested setup SHA-256: `6294f50d491e50bc22a10d605b228ad9003db2f0262b174ce74a37f71278d213`.
- Installed native window and extended synthetic diagnostic passed; existing destination refused; external and untracked files preserved after uninstall; no service installation.
- [Nonbinary receipt archive](https://github.com/mmxb88/QryptPath/actions/runs/48096983176/artifacts/16183517497), SHA-256 `c26bd054915faed2528059bd69ef0ce920ae3ece1896b73fa4173aae7935244e`, expires December 22, 2026. The installer bytes themselves were not retained. This digest does not identify a future rebuild.

## Installer engine review

The 115 reviewed notices cover the application payload, not every embedded installer-engine component. Review Inno Setup 6.7.1's exact license and third-party notices (including compression components) before redistribution; preserve its embedded attribution. Upstream references checked December 8, 2026:

- https://github.com/jrsoftware/issrc/blob/main/license.txt — upstream current source license permits commercial use under its conditions; the current main branch does not establish the exact 6.7.1 terms.
- https://jrsoftware.org/inno-setup/purchase — upstream requests commercial users to purchase a license, including commercial CI use.
- https://jrsoftware.org/inno-setup/purchase/terms — commercial license terms, including the distinction between development and production use.

No license purchase is authorized. Do not infer that a commercial license is legally mandatory merely from the upstream request, nor that a commercial release is cleared by the payload notice count. Obtain version-specific review and an explicit owner decision; the portable path avoids the installer-engine dependency but still has its own admission gates.

## Next actionable gate

Retain the exact next notice-bearing installer for restricted owner evaluation, only through an authorized private delivery mechanism. Qualify the same bytes on an independent Windows x64 workstation with compatible system VC runtime, using fictional data and a standard-user session. Check signature status, manual GUI, installation, refusal of existing destination, diagnostic, recovery and data-preserving uninstall. Do not disable security controls. If a signature or package change is introduced, record the new hash and qualify the new exact artifact. No signing certificate purchase or public release authorized. MIT source rights remain unchanged.

Hosted qualification is not independent Windows client compatibility or production security approval. Avoid another identical ephemeral build merely to repeat the same successful checks.
