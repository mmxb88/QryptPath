# R2.4a — Dependency graph scaling, 2026-12-04

Reference main: c2b6f47747dc10865cff0a53c05b66f8902e5bd9. Synthetic R2.2a dependency view only. No production systems or network collection.

Reproduction from the repository root: PYTHONDONTWRITEBYTECODE=1 python -m benchmarks.dependency_scaling . Run with Python 3.13.5 or record the actual runtime used. The benchmark checks output invariants and repeatability for 44 successful constructions (four sizes, each one reference, nine timed and one allocation-traced). It also tests acceptance at exactly 16384 retained items and rejection at 16385. The fixture contains three enterprise CAs and an empty machine store. It does not test all possible graph shapes.

Timing measures graph construction only, excludes fixture preparation, hashing and invariant checks, and reports wall median/min/max and process CPU median. Tracemalloc peak is measured separately, excluding prebuilt inputs/imports; it is NOT total RSS, a hard resource limit, or a guarantee. The shared Linux environment was not performance-isolated; outliers are retained. See raw JSON receipt. No performance improvement claimed against a baseline.

Local regression: 29 methods passed, 0 failures, 0.063 s (19 R0 and 10 dependency-graph methods). The original R0 archive and reconstructed source/test files were checked against the corresponding Git blob IDs at the reference commit. Exact dependency blobs: adcs.py bb988882b58c6ef4d57a88b5a6197a0036727c1d; cert_evidence.py cb751552fdeec5fbda0062398afe5ef58a149bab; windows_store.py e32560554204d9de006da55313d3ea5e7f76e889; dependency_graph.py 46934b928a0633543bf923e5c14f2f89547f4c55; test_dependency_graph.py f02033214ac99d59d1b86bbbf903b99027f51fd6. R0 package sources, test_core and both example files also matched the reference tree. Direct Git clone failed due to DNS. The full historical 87-method suite was not rerun. The unified graph, native Windows and AD CS collection remain outside this measurement. No existing file changed.

Next: recover all exact source/test blobs, run complete regression and adversarial unified-graph tests, then benchmark diverse graph shapes and total RSS before optimization research.
