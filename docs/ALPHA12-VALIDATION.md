# Alpha 12 — Local regression and archival candidate

Parent: ad23f6d41dd57572b3d9e9dee39ec715dc32ff6b. Python version metadata updated to 0.1.0a12. The 100 scoped source, test, and example blobs (Python, JSON and log fixtures) of the parent matched the locally retained source by their sorted Git blob hash manifest. After changing only the Python version constant, local regression was executed with QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v.

Python 3.13.5; OpenSSL 3.5.5; local NSS tstclnt available. 291 tests ran in 22.812 seconds, OK. Regression log SHA-256: 8ad764d8c0c344e5aa465b6cc7366159395a72163ea5c09041512db1b8afef2c.

The source/test/example scan for selected common private-key and credential patterns returned only an intentional private-key marker test fixture. This is not a complete secret scan or review of the entire repository or Git history. Third-party licensing and full archival contents still require review before a release. No package distribution, GitHub release, tag or DOI has been created by this commit.

Proposed GitHub tag: v0.1.0-alpha.12. Release title: QryptPath 0.1.0 Alpha 12 — Experimental Research. Keep it explicitly experimental and do not imply security certification or real-infrastructure readiness.

Founder: Maher Daoud-Brikci. MIT.
