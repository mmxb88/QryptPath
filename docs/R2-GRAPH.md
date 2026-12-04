# R2.1 — Offline evidence grouping

Inputs: up to 1024 decoded, trusted-local, sanitized envelopes from the existing SSH, TLS and X.509 adapters. Replay recomputes classifications using the same existing adapters, not an independent implementation. Canonical comparison and digest reconstruction detect inconsistent records, not authentic provenance: a caller can forge an entire internally consistent observation. The graph groups by tenant batch, asset, protocol, field and source, preserving order in algorithm lists and retaining all distinct claimed times. Exact duplicate envelopes deduplicate. Multiple reported values are not a verified contradiction or freshness decision. Coverage and assurance remain unknown/none, and migration_ready is always false. Tenant label checks are not authorization or isolation. No native collection, persistence, AD CS edges, Windows store integration, trusted time, expected coverage inventory, or migration precedence. This is not a hostile-input resource boundary or authenticated evidence store.

Validation: isolated ChatGPT Linux, Python 3.13.5, PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v: 67 methods, 0 failures, 0.099 s (57 prior + 10 new). All synthetic. Previous Python source and test blob hashes checked against main. New tested Git blobs:
- qryptpath/evidence_graph.py c44dacd7828e493993842a5943d202a821914068
- tests/test_evidence_graph.py cb239e1d614e7f1d7d68490a1d45c301a3b0961b

Next: integrate normalized AD CS relations and Windows aggregate reports without inventing per-certificate edges, and add explicitly scoped expected-coverage checks. Native Windows qualification remains pending.
