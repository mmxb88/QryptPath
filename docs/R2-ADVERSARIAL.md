# R2.4b — Full Python regression and targeted adversarial invariants

Date: 2026-12-04. Reference commit: c30e2bf1b2171fba8be57d1a0284943dcd993f8c. Local isolated Linux container, Python 3.13.5. Direct clone unavailable; reconstructed all 12 package Python files, nine historical test files and both example JSON files, checking each Git blob ID against the reference tree. This is a verified Python test subset of the tree, not a complete checkout or native qualification.

Command from root: PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v

- Baseline: 87 historical methods passed, 0 failures/errors, 0.089 s.
- Expanded: 93 methods passed, 0 failures/errors, 0.250 s.
- New test blob: 800f0ff48046e9ea306c2448a60c768b23a202d5.
- Local baseline log SHA-256: 8ad28ff1e7777e15138d1f5f921a6f149bcd3be242c56f35bf00c39e450330e5.
- Local expanded log SHA-256: 917c536285a65932c2aab967a2c1fc791e9324ca72daa430e0af4d2fc01308a6.
The log digests identify local outputs; raw logs are not included in this commit. Timings are observations, not benchmarks.

Six new methods cover 1024 versus 1025 records, 4096 versus 4097 expected scopes, 64 seeded permutations with duplicates, rejection of forged assurance/classification across the envelope and graph pipeline, cross-tenant label rejection and input nonmutation, and refusal to infer migration authorization from complete declared scope. Synthetic fixtures only. No claim of actual authentication, tenant isolation, exhaustive fuzzing, native Windows or AD CS collection, or production readiness. No engine files changed.

Next: experimental R3.1 scheduling model, separate from the unverified evidence graph, with explicit prerequisites and resource constraints and a small exact oracle. Further mixed graph scaling and hostile-input hardening remain open.
