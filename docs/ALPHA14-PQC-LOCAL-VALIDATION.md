# Alpha 14 — Supplemental local PQC qualification

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.
Published source: 2176907329a62391a3e10be2e1048cfda592f328
([v0.1.0-alpha.14](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.14)).
This is a separate local run, not an independent GitHub Actions run.

Seven files were retrieved from the exact release through the GitHub
connector, reconstructed byte-for-byte in an isolated temporary checkout,
and verified using git hash-object before execution:

| File | Git blob SHA-1 |
|---|---|
| qryptpath/__init__.py | 8f475fda573bec3f6ce590e628e8928869b2423f |
| qryptpath/pqc_lab.py | 5ea98a49be826565db91ec32b8f28bf7e2d08c8b |
| qryptpath/pqc_nss_lab.py | 4d4bb4c10eeb5ee657762311a330598be9bfc75e |
| qryptpath/pqc_trust_lab.py | 028ba24e09778e93c5f5f645625575768a9b3b62 |
| tests/test_pqc_lab.py | 1f7528839bc2d651c3ae3e0a726da12f4f729b09 |
| tests/test_pqc_nss_lab.py | 2c32486be09f77532ded1da1ef4bce9da64bf7de |
| tests/test_pqc_trust_lab.py | fc98743ad725ca5856af15d84353763f245feff5 |

Debian 13, Python 3.13.5, OpenSSL 3.5.5, NSS 3.110
(libnss3 and libnss3-tools 2:3.110-1), GnuTLS 3.8.9
(libgnutls30t64 3.8.9-3+deb13u4). Existing tools only.
Command:
```sh
QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=tests:. python -m unittest -v test_pqc_lab test_pqc_nss_lab test_pqc_trust_lab
```
Actual result: 13/13 tests in 1.050 seconds, no skips, no failures or errors.
Original combined log: 8,968 bytes, SHA-256
643cfaa43ec9ff2149f851bcc9c31e1f5f039eabf24362d80f3c821246de9914.
This document records observations; the original log is retained separately,
not embedded or claimed to be uploaded in this commit.

OpenSSL: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
with ML-DSA-65, TLS 1.3, verified peer and HTTP 200. Classical-only fallback
and incorrect hostname both refused. NSS/OpenSSL: hybrid group 4588
observed in both key shares, HTTP 200; classical group 29 control passed.
Classical-only peer, untrusted issuer and wrong IP identity refused.
NSS case uses ECDSA-P256 authentication, not independent ML-DSA.
OpenSSL root/intermediate/leaf ML-DSA-65 chain passed; missing intermediate,
untrusted root, wrong hostname refused. GnuTLS X25519/Ed25519 classical
handshake passed, without application check; hybrid-only server refused
classical-only GnuTLS (handshake -12, alert 40).

The nine previously skipped PQC tests are now covered separately;
four other tests in this run duplicate the global inventory. Thus 640
of 645 distinct global-inventory cases have passing evidence across
the two environments, with five PDF cases still outstanding. This is
not a single 640-test run, nor a change to the historical CI result
of 631 passes and 14 skips. No new qualification of the R6.4 transport
using PQC, reverse NSS direction, independent ML-DSA authentication,
Windows/macOS, or production security. No external test connection,
trust-store alteration, installation or deployment.
