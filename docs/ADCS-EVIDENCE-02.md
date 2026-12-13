# ADCS-EVIDENCE-02 — comparison of signed offline exports

The planner method compare_signed_adcs takes baseline and candidate
SignedADCSArtifact objects (publication bytes, optional template-policy bytes,
exact manifest bytes and raw detached Ed25519 signature). Provide the signer
public key and its independently obtained SHA-256 pin, the independently
retained SHA-256 pin of the baseline manifest, explicit UTC as_of, and
authorized=True. Use the signed-import format documented in
ADCS-SIGNED-IMPORT-01.md. No collector, directory, certificate store, network,
or output path is opened by the comparison.

Both artifacts must pass the existing signed review against the same approved
tenant inventory. Different forest or declared source, invalid provenance,
mismatched digest or invalid scope are refused. Identifiers present in both
exports may not be rebound to different inventory assets. For comparable
snapshots, the result shows:

- CA-kind declarations, reported publication pairs and template identifiers
  newly reported or not re-observed;
- an existing publication that changed between resolved and unresolved;
- changed field names for policy rows present in both exports, and a separate
  list of policies that cannot be compared;
- a bounded example list (at most eight per category) and total counts for
  prioritized manual review. None of these entries change the plan.

An exact baseline replay, different manifest at the same time, candidate older
than the baseline, or candidate outside the freshness window produce distinct
states without a drift report. A historical baseline may be older than the
candidate freshness window. Absolute freshness still depends on the declared
export time and explicit as_of, not on trusted external time. No persistence
or global replay protection is claimed; choosing and retaining the baseline
pin is the caller's responsibility.

No directory, issuance, enrollment rights, removal, complete coverage, or
migration decision follows from a result. Tests use new synthetic AD CS data
and real Ed25519 operations on local runtimes. They do not qualify a Windows
Server CA or AD DS endpoint. There is still no identified approved live AD CS
test forest; see ADCS-SIGNED-IMPORT-01.md for the independent lab prerequisites.
