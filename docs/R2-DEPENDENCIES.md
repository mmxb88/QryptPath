# R2.2a — Typed AD CS dependency view and Windows aggregates

Additive offline module. build_dependencies accepts one caller-declared tenant and lists of raw normalized AD CS and wrapped Windows reports. It reuses existing importers. Forest-scoped typed node identifiers distinguish authorities and templates even when opaque IDs coincide. Missing templates remain explicit unresolved nodes. Publication relations are reported, never migration precedence. Windows aggregates remain scoped by asset, store location, principal (required for CurrentUser, null for LocalMachine) and store name; no totals across overlapping stores or certificate chain inference. Duplicate scopes are rejected rather than reconciled. Tenant labels do not establish access control. No authentication, freshness, coverage or migration readiness is inferred.

Combined limit 64 reports and 16384 retained graph items (AD CS nodes and edges plus Windows reports and rows). This is not a peak-memory guarantee: inputs and individual importer results are materialized before the cumulative check. Existing importer limits still apply. No network or native collection. No integration with the R2.1 evidence envelope or planner yet. No change to existing files.

Validation 2026-12-04: Python 3.13.5, local isolated Linux environment. PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v in targeted fixture directory: 10 new methods passed in 0.073s. Exact three imported dependency blobs reconstructed and checked against GitHub:
- adcs.py bb988882b58c6ef4d57a88b5a6197a0036727c1d
- cert_evidence.py cb751552fdeec5fbda0062398afe5ef58a149bab
- windows_store.py e32560554204d9de006da55313d3ea5e7f76e889
New tested blobs:
- dependency_graph.py 46934b928a0633543bf923e5c14f2f89547f4c55
- test_dependency_graph.py f02033214ac99d59d1b86bbbf903b99027f51fd6

Direct Git clone unavailable (DNS failure). The historical 67 tests were not rerun; no full regression or native Windows qualification claimed. Next: unified evidence view, expected scope coverage, conflicting snapshots and complete regression in a verified checkout.
