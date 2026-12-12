# MSP R3 / Dashboard R14: certificate-only organization CBOM

Private laboratory candidate based on exact MSP R2. An enrolled collector can
send aggregate counts or a sealed, strictly allowlisted X.509 projection. The
server supports only those two modes; detailed mode is deliberately closed
pending an explicit scope and an authorization mechanism. TLS/SSH and
dependency observations are not produced by this path. TLS mutual
authentication secures the transport and is not a TLS inventory observation.

The authorized server alone unwraps the ephemeral snapshot encryption key
(RSA-OAEP-SHA256, then AES-256-GCM with the versioned observation header as
associated data). Certificate fingerprints are used transiently inside the
server, mapped to organization-scoped HMAC identifiers, and not in the
encrypted register or report as raw DER fingerprints. No certificate subject,
issuer, private key, password or token is accepted by the observation contract.
Each observation preserves its source, environment alias, time, freshness,
local generation, serial classification and visible key length. The reader's
organization is taken exclusively from the pinned client certificate.
A label of recent does not imply that a machine is currently connected.

Native Windows 10 and Debian WSL2 on one physical PC contributed 91 and 150
certificate observations. Their 38 overlaps yield 203 distinct certificates.
The final CBOM has 211 cryptographic assets including 8 signature algorithms.
The original reader failed closed because the legacy Windows register marks
the serial category unknown and Debian reports known values for 38 shared
certificates. The correction resolves only unknown to known; conflicting
known metadata still fail closed, and source observations are retained.
Every reported ID is organizationscoped, with both scopes checked against
the same independently read public CA bundle. Offline CycloneDX 1.6 validation
uses the pinned schema 55343ba19dee1785acf1ce9191540d5fd7b590db.

After restart the reader could read both prior commits; other-tenant reader,
collector reads and reader writes were separately refused. A deliberate local
client disconnect without reading the acknowledgment of a partial fixture
upload was reconciled via the same sequence and exact payload receipt. Wrong
receipt, other agent and retransmission were rejected; the last complete
CBOM is unchanged. This does not prove after-restore anti-rollback.

This lab adds bounded concurrent TLS connections, not production scale. The
store is still R2 full-blob authenticated SQLite, 2 MB state and 4096 attempt
caps. This build uses a temporary explicit roster, not distributed agent
enrollment/renewal. No production secret or live payment. Windows viewer
integration still needs a packaged reader-only profile, independent endpoint
pin, bounded refresh and stale UI clearing. No UI, MSP billing, PQ plan
consolidation, installer or fleet performance claims in this lot.