# R3.8a — Offline inventory report

Run from repository root with Python 3.10+:

    python -m qryptpath.report examples/synthetic.json --horizon 60 180 > report.html

Open the generated HTML file locally. No server, scripts, external resources or dependencies. Report uses the original inventory core, not the advanced resource-constrained scheduler. Counts and dependency-only lower bounds are computed from supplied inventory; no budget, rollback feasibility or readiness claim. Input is read only; output is stdout. Avoid real customer identifiers in demos.

Qualification: Linux Python 3.13.5, six targeted tests passed in 2.269 seconds, including 10,000 synthetic assets via the render API. Command: PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v in a minimal local reconstruction containing only core.py, __main__.py, __init__.py, report.py and test_report.py. Original three source blob hashes matched base e4920cf9ab607b36b13564665df581423d8953df. Full checkout unavailable due to DNS failure; full regression not rerun. Browser rendering not visually qualified. Report and test blobs matched published files.

Report SHA-256 1a4b92a310794e6ef67f56bb595e0b72da6cd78336c3ddd144fdc5484b3e87b0. Test SHA-256 51a9fd12e888a001672d431fc79e383db478a701cac68193a7dcb594e9a4adaf. Log SHA-256 82d7b6f974d2bd0e193e14d99249a2a86908d9f9d05f84ff1c04136dd9a18f46.

Next: integrate advanced planning results with explicit provenance, then qualify the combined interface and full regression. Independent final-standard PQC interoperability still pending.
