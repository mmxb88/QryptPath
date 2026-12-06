# Alpha 4.11 archive catalog — local qualification — 2026-12-06

PASS for the pure Python authenticated catalog, not physical archive succession or live rotation.
- Implementation: d86b9617f05abeae5e044f434c47a2f947aace05
- Tests: d2cc7b0ab7a8129095282c563f593f16cc3ce2ef
- Local CPython 3.13.5, Linux, python -m unittest discover -s tests -v
- Ran 12 tests in 0.003s; OK.
- Local git hash-object matched the published Git blobs exactly:
  - qryptpath/msp_archive_chain.py: a2c43de872d4125fca0b7e4e8e5959b3ea742ce4
  - tests/test_msp_archive_chain.py: b0c0a5936225deeb9b59a902d8a6390ee98dd7b3
- SHA-256 source: 87454a882af5f4906e192677675fa7f8e5567f9f35249d197bec1086b42c6f04
- SHA-256 tests: 7b54c978b4e86769f79555f5f6944e4e75c3cd273081430572d0709a8951e42e

A domain-separated HMAC authenticates the stream identifier, ordinal, cumulative event range, local archive head, archive byte digest and prior catalog tag. Trusted expected count and tip are required. Tests cover valid and empty chains, omission, reordering, truncation, substitution, wrong context, duplicate heads/digests, stale anchor, authorization, malformed inputs and preservation of previous entries. Three synthetic metadata segments represent 100142 events; no physical archives were opened in this qualification. The theoretical bound is 1024 segments of at most 100000 events, not a measured storage capacity. No external freshness witness. No GitHub Actions requested.

Next gate: bind actual independently verified SQLCipher archives to their catalog entries, require a successor journal to authenticate its predecessor before any writes, and establish crash-safe activation without deleting the original. A catalog alone cannot prove that independently created local journals represent a continuous live history, nor detect rollback of both the catalog and trusted checkpoint.
