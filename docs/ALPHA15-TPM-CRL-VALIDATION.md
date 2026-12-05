# R7.5b — Simulated TPM anchored CRL registry

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact qualified candidate df101691725a68356886e0fcedf683deb956cdb5.
[Successful campaign](https://github.com/mmxb88/QryptPath/actions/runs/47575019903),
job 145846251380: 7/7 in 1.414 seconds, no failures or skips.
Fedora 44, Python 3.14.10, OpenSSL 3.5.9, GCC 16.2.1,
cryptography 50.0.0, SWTPM 0.10.2, tpm2-tools 5.7, TSS2 4.1.7.
Read-only container, network none, all capabilities dropped,
no new privileges, no physical TPM device nodes.

Historical engine tree checked unchanged; native sources compared
against exact checkout. Native library SHA-256 unchanged from R7.4b:
36d1f40cd24354038c7cdcc723c88edd17f3087911e0b5968293ab0602a815d9.

The separate experimental adapter requires TPMCRLRegistry on both
peers. The registry wraps the dedicated authenticated WitnessStore
with AnchoredWitnessStore and SimAnchor. Explicit signed monotone
CRL rotation uses the anchored CAS, and each RPC checks the complete
local registry commitment against actual simulator NV state while
holding its local transaction. Native TLS receives the exact
digest-pinned CRL byte snapshot. Distinct simulator instances are
used for client and server. Existing adapters remain unchanged.

Qualified cases: initial read/CAS; all local client CRL/registry/
history replay; all local server replay after stopping and restarting
the simulator with retained NV state, including refusal to reopen
the registry; registry-only replay; interrupted rotation after NV
extension but before history publication; unavailable simulator;
explicit negative control restoring simulator state as well as all
local artifacts. The refusal helper checks absence of authority
dispatch, unchanged application authority database bytes and receipt.

The negative control explicitly observes a successful CAS with the
formerly revoked credential after simultaneous restoration of the
simulator and local artifacts. It is a successful limitation test,
NOT a successful defense against complete simulator rollback.

Scope: synthetic direct-root PKI, loopback, trusted single writers,
copyable simulated NV state and empty simulator owner authorization.
No physical TPM, protected owner policy, hardware anti-rollback,
remote attestation, physical power-loss/endurance qualification,
or complete encrypted backup roundtrip with this combined adapter.
Seven additional profile-specific test executions include one
negative control; they are not seven distinct security defenses.
No production activation.
