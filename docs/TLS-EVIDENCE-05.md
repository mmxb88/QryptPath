# TLS-EVIDENCE-05 — separate the live handshake signature from the certificate signature

The existing opt-in Debian OpenSSL 3.5.6 laboratory reader recognizes
**mldsa44 (TLS SignatureScheme 0x0904)** only from a CertificateVerify in
the same verified TLS 1.3 connection. It checks the standardized signature
length and leaves other schemes outside its closed registry unknown.
It never infers the handshake signature from the certificate signature OID,
key type, hybrid key-share group, cipher suite, or algorithm availability.

Two real handshakes prove the distinction with a disposable pinned CA for
each connection. Both negotiated X25519MLKEM768 and TLS_AES_256_GCM_SHA384:

| Leaf key | Issuing CA signs leaf using | Observed CertificateVerify |
| --- | --- | --- |
| ML-DSA-44 | ECDSA P-256 with SHA-256 | mldsa44 (0x0904) |
| ECDSA P-256 | ML-DSA-44 | ecdsa_secp256r1_sha256 (0x0403) |

The exact native observation remains a dedicated CBOM annex property alongside
the graph and planning relationship. This does not change the analysis, prove
a fully PQ PKI, attest another connection, establish revocation, or authorize
migration. No certificate or private key is stored in the source distribution.
Windows can test the display mapping; this supplies no evidence of Windows
native ML-DSA support. The Debian OpenSSL provider choice is unchanged.

Tests use ephemeral trusted fixture files and only IPv4 loopback. Run
`PYTHONPATH=. python3 tests/test_tls_mldsa_loopback_05.py` on the already
qualified Debian lab. This does not rerun historical TLS04 tests and merely
reuses their server fixture. The cross-platform display test is
`python -m unittest discover -s tests -p test_tls05_signature_display.py -v`.

References: [IANA TLS SignatureScheme registry](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml),
[RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html),
[RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html),
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
