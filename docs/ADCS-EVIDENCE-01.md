# ADCS-EVIDENCE-01 — declared CA and template evidence

The offline planning session now reviews an already normalized CA/template
publication snapshot (`qryptpath-adcs-1`) and, optionally, an already exported
template policy snapshot (`qryptpath-adcs-templates-1`). The review is read-only,
separate from the plan and requires a fresh approved inventory and an explicit
authorization flag. It runs neither collector nor a directory query.

Supply publication UTF-8 JSON bytes, policy bytes or null, and a scope with
exactly tenant, forest, inventory_sha256, publications_sha256, policies_sha256
(null without policies), observed_at, source, authorities and templates. The
authorities and templates are explicit maps from existing opaque IDs to
approved inventory asset IDs. A single asset cannot be reused in those maps.
The source is an opaque label and the declared observation timestamp is UTC.
The caller chooses a bounded freshness window and passes explicit as-of UTC
time. A declared future date is refused and stale data are labelled, not
promoted to valid. Matching raw digests bind the chosen bytes, not authorship.

Each CA summary counts reported and unresolved publications. Template policies
join only on identical opaque IDs. Policy IDs not found in the publication
snapshot remain unmatched. A published-but-missing template stays unresolved.
Where both assets have a map entry, the report compares the relation against
an already declared template-to-CA inventory dependency; publication itself
never adds an edge or changes the plan. A standalone CA with no publications
and an empty forest snapshot do not establish complete coverage.

The report does not attest Active Directory collection, CA identity, issuance,
enrollment rights, live availability, cryptographic negotiation, or migration
readiness. Tests use fictional IDs and data only. No authorized native AD CS
instance was used for this lot.

Targeted CPU-only checks from the root in Python 3.12+:
set the repository root and tests on PYTHONPATH, then run
python -m unittest -v test_adcs_evidence_01 test_adcs test_unified_graph.
