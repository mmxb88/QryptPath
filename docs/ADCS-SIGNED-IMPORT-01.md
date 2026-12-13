# AD CS: offline signed artifact import

The planner's review_signed_adcs method verifies a detached Ed25519 signature on
the exact UTF-8 manifest bytes before reading the manifest. It reuses the AD CS
evidence review and planner consent; it does not call a collector, read a
directory, open a file from a manifest path, or contact a certificate authority.
The caller supplies all bytes explicitly.

## Export and provenance contract

1. Use CA/publication JSON in the documented qryptpath-adcs-1 normalized shape.
   Template policy JSON, if present, must use qryptpath-adcs-templates-1. Reuse
   exact opaque template identifiers across exports; no name matching.
2. Supply a UTF-8 JSON manifest with exactly schema and scope. The schema value
   is qryptpath-adcs-artifact-manifest-1 and scope is the exact scope documented in
   ADCS-EVIDENCE-01.md, including SHA-256 of both artifacts (null without policy),
   the active approved inventory digest, tenant, forest, source and mappings.
3. The independently trusted exporter signs the ASCII domain string
   qryptpath-adcs-artifact-manifest-1 followed by one zero byte and then the
   exact manifest bytes. This contract uses a 64-byte raw Ed25519 signature and
   a 32-byte raw public verification key. There is no key fetching or key
   enrollment. The lowercase SHA-256 pin of the raw key must be supplied via the
   caller's independent trusted channel, never learned from the import.
4. Open the current approved inventory in PlanningSession. Pass the artifact
   bytes, raw signature, raw public key, expected key pin, explicit as_of UTC,
   and authorized=True to review_signed_adcs. An unavailable Ed25519 runtime
   fails closed; the unsigned review is a distinct existing operation.

A verified signature only establishes that the pinned key signed this manifest
and its bounds. It does not independently attest the forest, collector, the
time claimed by the exporter, or live directory state. A stale signed snapshot
remains stale. It cannot prove issuance, enrollment rights, complete coverage,
migration readiness, or a usable dependency beyond the existing declaration.

## Native Active Directory qualification still required

No existing authorized AD CS test forest/CA, exact configuration partition, or
scoped read identity was identified in the reviewed project documentation and
candidate metadata; no domain or network enumeration was used to verify that
absence. To qualify the exporter against live lab sources, the lab owner must
identify an existing isolated Windows Server AD DS/AD CS test forest, directory
endpoint, approved configuration naming context, a dedicated read-only lab
identity, and known test CAs/templates/publications. The lab must provide a
separate known export or inventory as the comparison baseline, use an approved
export signer and supply its key pin separately. A non-production collection
would then compare exact expected and unresolved CA/template relationships and
confirm that no write operations were performed. This importer neither grants
those permissions nor constructs a lab.

Tests use in-memory Ed25519 keys and fictional AD CS metadata. They exercise
real signature verification on local runtimes, not real AD CS data collection.
