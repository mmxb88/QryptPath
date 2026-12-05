# R3.7a — Offline PQC smoke lab

Base: 644ccab9a95f4ff13c6c313d3527710d8106059d (R3.6g). Linux, Python 3.13.5, OpenSSL 3.5.5. Executed `python labs/pqc_openssl_lab.py` in an isolated environment: 18/18 checks. Source SHA-256: cffc4a921066676f7698d32db4e489248e86b6200a33e60b2f7a8c9822319345. Result SHA-256: 14d7855796cf436154ad34cd53e8b196a26e4735e42c162e683d3a93e4b27148.

All three ML-KEM and three ML-DSA parameter sets tested with ephemeral keys, public-key export, round trips, lengths and altered-input checks. KEM implicit rejection means a different derived secret, not an error exit. No key material or shared secret retained in the result. No network calls or production keys in the lab. Single implementation only: no independent interoperability, formal conformance, TLS qualification, or migration readiness. Full engine regression not rerun; engine unchanged. Next: independent implementation and serialized key/ciphertext exchange, plus bounded read-only planner interface.
