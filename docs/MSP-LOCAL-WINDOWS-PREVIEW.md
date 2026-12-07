# QryptPath MSP Local — Windows Preview evaluation guide

**Security R2 — private evaluation guide.** The exact qualified ZIP has been delivered to the owner. It is not a public release.
The local preview is a synthetic-data evaluation of cryptographic inventory,
post-quantum migration planning, revision tracking and offline recovery.
It is not a managed service, production deployment, compliance certification
or automatic migration engine.

## Prerequisites

- Windows x64, current security updates, compatible Microsoft Visual C++
  v14 x64 system runtime. The system-runtime candidate does not redistribute
  the excluded Microsoft DLLs. Clean workstation compatibility is not yet qualified.
- A trusted Windows operator and a private local workspace. No concurrent writers.
- Four existing, empty, non-nested directories, each with operator-reviewed
  private ACLs. Keep the raw recovery key on separately protected offline storage.
- Synthetic inventories only. Never import real credentials or customer data.
- Use the owner-delivered `QryptPath-MSP-Local-Security-R2-notice-candidate.zip` (20,043,876 bytes). Verify the exact SHA-256 below before extraction. No public redistribution or signature approval. Do not bypass Windows security warnings or policies.

## Start and verify

In PowerShell, from the download directory, verify the exact owner-delivered archive before extraction:

```powershell
$zip = '.\QryptPath-MSP-Local-Security-R2-notice-candidate.zip'
$expected = 'e1b322adf7477db0097301afe6a21efd7153f8eed83f19750459eda4542fa719'
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) { throw 'Archive SHA-256 mismatch' }
if ((Get-Item -LiteralPath $zip).Length -ne 20043876) { throw 'Archive size mismatch' }
```

Extract the complete archive into a new local directory. Open PowerShell in the
extracted folder. Do not move the executable away from its `_internal` directory.

```powershell
.\QryptPath-MSP-Local.exe --synthetic-only --diagnostics
.\QryptPath-MSP-Local.exe --synthetic-only
```

The first command creates disposable fictional data, provisions keys, imports,
backs up, restores and records a second revision. The expected report includes
`complete: true`, `restored_revisions: 2` and `service_started: false`.
The diagnostic is not a certification or physical secure-erasure guarantee.
The second opens the desktop. A failed diagnostic is a stop condition.

## First configuration

Select **Première configuration**. Choose four distinct private empty folders:

| Folder | Purpose |
| --- | --- |
| State | Three encrypted SQLCipher databases and initialization receipt |
| Vault | DPAPI-protected keyset for this Windows account |
| Recovery | Authenticated encrypted recovery envelope |
| Offline key | Independent raw 32-byte recovery secret |

Choose an explicit administrator identifier and a password of at least 12 UTF-8
bytes. Confirm the password, private ACL review, synthetic scope and separate
custody of the recovery key. Initialize. If initialization fails, preserve the
partial folders; do not retry in those same folders. No service is installed.

## Evaluate a portfolio

Close the setup window. Select **Ouvrir le portefeuille local** and the state
and vault folders. Confirm exclusive access, synthetic data and private ACLs.
Log in as the administrator. Use the repository's
[fictional inventory](../examples/synthetic.json) to evaluate the import and
preview workflow; the tenant identifier in JSON must match the chosen tenant
(`demo-only`). Review the classification and declared dependencies, then
explicitly confirm creation of the first revision. Compare later revisions only
with matching planning horizons. The dashboard provides planning indicators,
not proof of migration, compliance or actual remediation. HTML exports may
contain plaintext; protect them separately.

## Evaluate backup and recovery

Close the portfolio and exclude other writers. In **Sauvegarde et restauration**,
choose backup, state source, new destination, existing vault, recovery envelope
directory and separate recovery key file. Confirm all three conditions.
For restore, choose the backup directory as source, a new state destination,
an existing empty private destination vault and the same recovery envelope and
separate key file. Never overwrite an existing workspace. Reopen the restored
state and new vault; verify inventory history and permissions before resuming.
A failed operation leaves partial output for inspection, not automatic retry.

The local mode authenticates users and checks revision receipts in-process.
It is not an OS isolation boundary against the trusted Windows operator. DPAPI
is account-bound; recovery depends on separately retaining the envelope and
recovery key. Recovery on a different physical machine, independent freshness
and protection against whole-state rollback remain unqualified.

## Qualification references

- [Locked build and ZIP roundtrip](https://github.com/mmxb88/QryptPath/actions/runs/47885120957)
- [Frozen runtime diagnostic](https://github.com/mmxb88/QryptPath/actions/runs/47883369050)
- [Native recovery interface](https://github.com/mmxb88/QryptPath/actions/runs/47879453077)

- [Security R2 exact ZIP qualification](https://github.com/mmxb88/QryptPath/actions/runs/47922042520)
- [R2 retained archive evidence](evidence/msp-local-suite-sealed-review-r2-2026-12-07.md)

The exact R2 ZIP was retained encrypted and delivered to the owner. The hosted Windows Server 2022 diagnostic and native window smoke passed; an independent Windows 10 and manual GUI evaluation remain outstanding. No public download, purchase or production use is authorized by this guide.
