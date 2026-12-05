# R7.2b — Independent ML-DSA-65 signature interoperability

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.

Exact candidate: 1e2cd80d427284e8b8cb60f2f17c010c4e0ecb1a.
[Independent run](https://github.com/mmxb88/QryptPath/actions/runs/47559850350),
job 145798380593, success. Fedora 44 x86_64, OpenSSL 3.5.9,
OpenJDK 25.0.5.1 Red Hat build 25.0.5.1+2, JCA SUN provider explicitly selected.
Eight tests passed in 0.786 seconds, no failures or errors.

Each implementation generated an independent ephemeral ML-DSA-65 key pair
and signed the same synthetic binary message. Public keys exchanged in
DER SubjectPublicKeyInfo; raw signatures 3309 bytes. Both directions
verified; each verifier rejected a changed message, an unrelated key,
and a one-bit signature modification, with expected failure exits.
Tests ran in a network-disabled, read-only-source container, using temporary
fixtures. No private key export from Java and no real customer data.

Original public evidence SHA-256 values, as recorded in the run log:
- message: d8a6537e9e5f0c4bc18b6c79cb1be425b2eb114939fcd9c4c1eaca55e969e30f
- OpenSSL DER key: e3bc2d1a784961e52688170ae39c3dbc7e5ab9f0903d08227e5238ead52eba6c
- OpenSSL signature: f8d319573ad825a82d7be742ca2f4d0edb547058ec94ffec6343f67b58fb6509
- Java DER key: 7ebbaecfb2142aba60af905ed394a48c191d38d8a0489e25be64096b4091661c
- Java signature: 9972a8ceb86b618b40aef2cd76557db0d5c1daaef23bf9466e462fab8a7928fe

These hashes document the original observations; the ephemeral bytes are
not retained as independently replayable fixtures. Regeneration uses new
keys. This is not a NIST validation certificate or TLS interoperability
claim. Earlier R7.2 run 47559613738 stopped before tests: Fedora GnuTLS
3.8.13 advertised X25519-MLKEM768 but no ML-DSA-65 in gnutls_sign_list().
The cause of the missing capability is not established. The strict TLS
admission gate remains unchanged. No live deployment or production claim.
