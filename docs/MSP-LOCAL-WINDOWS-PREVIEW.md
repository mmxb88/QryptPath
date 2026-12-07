# QryptPath MSP Local — Windows Preview evaluation guide

**Candidate documentation — no new downloadable binary is announced here.**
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
- Use only a specifically approved published archive, when available; compare
  its SHA-256 with the hash for that exact release. Do not use older build hashes.
  This candidate has not been signed or approved for redistribution.

## Start and verify

After a future approved archive is extracted intact, open PowerShell in the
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

The exact ZIP bytes from the laboratory build were not retained. No new
download, purchase or production use is authorized by this guide.
