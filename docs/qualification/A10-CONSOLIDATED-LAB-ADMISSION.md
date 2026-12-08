# A10 consolidated audit — laboratory qualification record

Date: 2026-12-08. Scope: experimental, synthetic-only local MSP suite on hosted Windows Server 2022. This record is not a production security certification, a legal opinion, or public redistribution authorization.

## Verified results

| Evidence | Exact source | Result |
|---|---|---|
| [A09 native](https://github.com/mmxb88/QryptPath/actions/runs/48003777753) | `2c428574e1d81028411aff13f64745af746077f0` | 56/56 native tests |
| [A10 baseline](https://github.com/mmxb88/QryptPath/actions/runs/48003988005) | `6d8a66f0a148c5519d0354361078aab0ba0c6e64` | 505 parsed Python files, 16 regression tests, frozen native window and portable diagnostic |
| [A10 extended](https://github.com/mmxb88/QryptPath/actions/runs/48093622601) | `df213f9475ad68d4f9fbdb3451f321ba3bd85387` | 508 parsed Python files, extended frozen and extracted portable diagnostics |
| [A10 notice continuity](https://github.com/mmxb88/QryptPath/actions/runs/48095093013) | `48ee524c161dccb94ddfcb0e6bc986fb856a4325` | 115 notice candidates, 11 identical pins, 45 unchanged runtime files, exact extended diagnostic receipts |
| [A10 installed extended](https://github.com/mmxb88/QryptPath/actions/runs/48096136687) | `d957240d7840e3f11d6b7df01612ba4a11dfeade` | 93 payload files, installed native GUI and extended diagnostic, existing destination refused, data preserved after removal |

## Artifact identities

Portable laboratory ZIP: 19,793,100 bytes, SHA-256 `ebe756b540d676a322fb662c9167fc30ab3f13557f831d61fe30835eb8c314f1`.

Installed laboratory setup SHA-256: `08d5b11f3a168b1632bc8a4fbb2a7274b7d426e3e1e76acc96a53feeaa430ed3`.

These are separate builds and separate package scopes. Neither binary is retained in the public Actions artifacts. An identical source revision does not guarantee byte-identical rebuilds. The portable notice review does not automatically cover the full 93-file installer, its additional runtime files, or Inno Setup redistribution obligations.

Nonbinary evidence (GitHub retention until December 22, 2026):
- [Extended distribution evidence](https://github.com/mmxb88/QryptPath/actions/runs/48093622601/artifacts/16182003046), SHA-256 `1b77c3030f17d35d522046d496da14e9d5a645741da3c4115cf6c02904e41429`.
- [Extended notice continuity](https://github.com/mmxb88/QryptPath/actions/runs/48095093013/artifacts/16182914473), SHA-256 `0e3286f9232fec7b8f832c7e0fb1e1af9ff9e3c1de55664a17de4d68b3c264f5`.
- [Installed extended evidence](https://github.com/mmxb88/QryptPath/actions/runs/48096136687/artifacts/16183307482), SHA-256 `85308a09b1d891678ec3329d4898ed9fda1e72413af3153e39e90a562c43cf67`.

## Independent workstation

Use [qualify_a10_workstation.py](../packaging/windows/qualify_a10_workstation.py) on a trusted independent Windows x64 workstation with CPython 3.14.10 x64 and Git. Inspect before running. The default invocation checks prerequisites only.

```powershell
py -3.14 .\qualify_a10_workstation.py
py -3.14 .\qualify_a10_workstation.py --run --private-acl-confirmed --output "$env:LOCALAPPDATA\QryptPath-A10-qualification"
```

The second command requires a new directory with a private, reviewed parent ACL and exclusive operator access. It builds the exact R4 source, checks the window and both diagnostics, and saves evidence. No global installation, administrator elevation, service registration or publication. Independent execution is still outstanding. It does not prove the exact hosted ZIP or installer on an independent workstation.

## Admission decision

Laboratory technical audit: completed in the stated scope. Public binary distribution: **BLOCKED**.

Before admission, retain and identify the exact intended package, complete independent evaluation (including manual GUI workflow), review the exact package-specific licensing obligations and notice bundle, and decide the signature policy. Sign and requalify if signing changes the bytes. No payments or certificate purchases are authorized by this record. Preserve MIT source rights. The software is not yet approved for customer data or production, and no OS-level isolation between local users is established. The original intermittent GUI backup failure was not conclusively attributed to a root cause; isolated and subsequent native qualification passed.

Do not claim the installer is notice-qualified based on a smaller portable derivative. Do not make a release from the existing ephemeral build hashes without the corresponding retained bytes and exact admission evidence.
