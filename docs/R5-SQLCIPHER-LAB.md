# R5.38 — SQLCipher laboratory admission

Founder: Maher Daoud-Brikci. MIT for QryptPath code.

Parent c4ac37bc253bbb58ed9ee8dade0f2becc52cb66d. Isolated synthetic SQLite workload, using the SQLCipher 4 backend through sqlcipher3 0.6.5. The pinned CPython 3.12 Linux x86-64 wheel SHA-256 is taken from the public PyPI release file metadata (https://pypi.org/project/sqlcipher3/0.6.5/). Hash matching establishes artifact identity, not trusted build provenance or a security audit. No dependency installed in normal QryptPath runtime. Seven proposed tests: engine version and keyed reopen, absence of SQLite plaintext header and sample marker, rejection by ordinary SQLite, wrong key, missing key, page corruption, and WAL/rollback. No real customer data, secrets, migration, production use or key rewrapping. The laboratory is intentionally outside normal test discovery.

Reference: https://www.zetetic.net/sqlcipher/sqlcipher-api/ . SQLCipher is a separate dependency under its own licensing terms. The QryptPath MIT license is unchanged. No claim of quantum-proof encryption, memory protection, secure deletion, full rollback resistance or certified durability. A successful lab is only admission to a future explicit encrypted backend integration; all existing SQLite paths stay unchanged. Validation pending at candidate publication.
