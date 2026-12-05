# R7.1c — Native Windows certificate metadata laboratory

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.

Exact candidate dfbe797eec63a52511d6ac6943ac94ec4eff1f5d.
[Independent Windows run](https://github.com/mmxb88/QryptPath/actions/runs/47559126933),
job 145796048403, success.

The candidate extracts the aggregate transformation into
collectors/windows-cert-metadata.ps1 and calls it from the existing
authorized collector. Public store/location allowlists and mandatory
authorization remain. The native laboratory uses a uniquely named
temporary CurrentUser certificate store, not the My, CA or Root stores.
Two synthetic RSA and one synthetic ECDSA self-signed certificates
are inserted as public certificates only. The store is reopened read-only.

Six grouped PowerShell checks completed. Native aggregation yielded three
certificates in two OID pairs, RSA/SHA256 twice and ECDSA/SHA256 once.
The unchanged Python parser accepted the actual aggregate, preserving
assurance=none, coverage=unknown, chain_verified=false. Seven existing
parser tests passed. Explicit missing-authorization and unsupported-store
calls were refused. The lab checked removal of all inserted certificates
in its finally block; the empty custom store container may remain until
the disposable runner is destroyed. No real certificate inventory,
trust-chain verification, private-key export, production readiness or
Windows ACL isolation is claimed.

The public authorized collector's native open-to-report path on a real
allowed store is not exercised in this synthetic laboratory. The helper
and native custom-store acquisition are exercised separately. Windows
10/11 and other architectures remain unqualified. The results apply to
this candidate, not retroactively to the exact Alpha 14 release.
