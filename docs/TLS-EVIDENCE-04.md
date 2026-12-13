# TLS-EVIDENCE-04 — native loopback review

The optional Linux provider is qualified only with OpenSSL 3.5.6. An explicit
loopback address, port and separately pinned laboratory CA are required. The
collector takes the key share and CertificateVerify scheme from the same
verified connection. The certificate's signature is a separate observation.
Unknown or unsupported observations are not inferred from the cipher suite.
No application data or network discovery is needed. Only the report fields
are retained; a TLS trace is not exported.

On Debian WSL2 the lab verified TLS 1.3 with X25519 and, separately,
X25519MLKEM768 as key exchange. The handshake signature on both was
ECDSA with SHA-256. The hybrid result covers key exchange on that laboratory
provider; it is not a claim of post-quantum authentication or production
readiness. Windows continues to use the standard backend; it does not claim
a negotiated group or handshake signature when unavailable.

Run the targeted tests from the repository root with the root on PYTHONPATH:
`python -m unittest discover -s tests -p test_tls_openssl_loopback_04.py`.
The Windows Tk flow has a separate local lab check:
`python tests/qryptpath_tls04_desktop_native.py`.
