# Dashboard R16 / interactive PQ and segmented store readback

Windows WinForms uses the genuine authenticated local ledger and the same
reader-only pinned TLS 1.3 MSP endpoint as R15. The native proof uses Windows
and Debian WSL2 on one PC, 91 local certificates and 203 distinct on MSP.
Components show key family, key length, signature OID, source and agent,
receipt time/observation generation and freshness. Source rows remain separate
from administrator-entered context. Context fields include use, criticality,
confidentiality duration, applications, regulatory and availability
constraints, replacement options, interoperability, and designated owner.

The current user DPAPI context is one atomic file per source, organization and
exact component identity, with distinct entropy. There is no automatic
transmission or migration. A corrupted/mismatched context fails closed.
Rules distinguish signatures from key establishment. HNDL review is only
proposed for declared classical key-establishment use together with declared
exposure and a nonzero confidentiality window. No scoring or proven
vulnerability. NIST FIPS 203 https://csrc.nist.gov/pubs/fips/203/final;
FIPS 204 https://csrc.nist.gov/pubs/fips/204/final;
FIPS 205 https://csrc.nist.gov/pubs/fips/205/final.
The per-component plan JSON has an explicit save action and refreshes the
authorized source before export. This lot did not automate the save dialog or
qualify machine-wide/organization-wide plan exports or PDF.

Native WinForms proof: 16 PASS lines including five wait bounds. Actual local
read 611 ms; actual MSP read 601 ms. Pin failure cleared both the model and
the export affordance; a queued source switch never reapplied a late MSP
response to the local view. An explicitly synthetic administrator entry was
encrypted and reloaded; the screenshot shows real MSP facts, without that
entry. No new server-certificate rotation/read-revocation or R15 CreateHandle
root cause determination.

On Debian WSL2, a NEW, authenticated copy from the R3 code path with actual
Windows/WSL inventories was migrated offline, preserving roster, attempts,
241 observations, 203 distinct certificates and 38 shared. The source file
was unchanged. Existing R14/R15 fixture keys were deliberately destroyed;
original retired files cannot be authenticated and were NOT migrated.
The staging segment format authenticates blind-indexed AES-GCM rows
and an ordered manifest, preserves pseudonyms across off-line encryption
key change, and rejects a missing row. Bounded cursor proof binds tenant,
reader generation, snapshot revision and expiry; verifies all 203 tags
on five pages without omission or duplicates. The staging API does not
supply authentication on its own, no HTTP pagination or live migrations
were enabled. Existing R3 listener remains unmodified. Measured on this
small run: original 94,208 bytes, staged 102,400 bytes, 163.889 ms for
migration, key-rotation/readbacks and synthetic cursor checks together.
This is not throughput, not production anti-rollback, and not 10/100/1,000
agents or an export larger than 512 KiB.

No Stripe actions, installation, payment, public exposure, certificate store
changes, administrator privileges, or scheduled-task changes. R4 untouched.
The local R16 EXE is unsigned. This proof does not qualify deployment.