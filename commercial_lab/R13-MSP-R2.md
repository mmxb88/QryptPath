# R13 / MSP R2 hardened local aggregate pilot

Central SQLite stores only a bounded AES-256-GCM snapshot; even role mappings,
collectors, sequence counters and observations are inside the authenticated
ciphertext. The server key was provisioned outside the state directory with
owner-only permissions. SQL metadata, size and access timing remain visible.
The backup is validated by AEAD but has no independent anti-rollback witness.

A collector can submit only its enrolled scope and cannot read the organization
report; a separately pinned reader has no upload right. Other-organization
reader sees no machines from the first organization. Strict sequence and a
bounded authenticated observation time are checked on receipt. A completed
zero, a partial sample and a failed attempt are distinct; partial/failed
attempts do not erase the last verified complete result. Restart preserves
both the state and replay protection. A tampered copy of the backup fails AEAD.

Actual Windows native inventory is loaded directly from its DPAPI-protected
SQLite ledger and only aggregate groups sent. Debian reads its authorized
public CA bundle. Empty/partial/failed/stale were controlled laboratory test
inputs, not incidents on those collectors. Clients and server used true TLS
1.3 on the single physical PC. No external deployment or production account.
No automated enrollment renewal, full CBOM, new MSI, physical fleet, performance
load qualification or commercial entitlement integration is claimed.
