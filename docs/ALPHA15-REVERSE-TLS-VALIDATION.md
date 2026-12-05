# R7.2e — Reverse independent hybrid TLS qualification

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.

Candidate 25073305876d600b10d390fe83a09fd99380289e.
[Independent run](https://github.com/mmxb88/QryptPath/actions/runs/47561292929),
job 145802934019, success. Forward regression 9/9 in 4.738 seconds;
new reverse tests 7/7 in 5.011 seconds. No failures or skips.
Fedora 44, OpenSSL 3.5.9, OpenJDK 25.0.5.1, BCJSSE 1.87.
Previously observed four JAR SHA-256 digests checked by the workflow.

OpenSSL client and BCJSSE server negotiated TLS 1.3 over IPv4 loopback
inside a network-disabled container. Synthetic ML-DSA-65 certificate
chain, explicit root, hostname verification, verification errors fatal.
Both peers returned zero and exchanged exact HTTP 200 response.
Decoded inbound server handshake messages showed group 4588
(X25519MLKEM768) or 29 (X25519 control), CertificateVerify scheme
2309 (0x0905) and 3309 signature bytes. OpenSSL independently reported
Verification: OK, verified peername qryptpath.local and
TLS_CHACHA20_POLY1305_SHA256 in both positive cases.

Reverse refusals: missing intermediate and unrelated root returned
verification error 20, server alert 48; wrong hostname returned
verification error 62, server alert 42. Classical-only key exchange
and classical-only signature offers returned fatal alert 40 without
a ServerHello or CertificateVerify. Both processes exited nonzero
in all five negatives, without HTTP 200. BCJSSE reported no selectable
cipher suite in the signature mismatch case; this is the observed
diagnostic, not a separate cipher-suite compatibility result.

The unchanged forward lab also passed nine tests. Together with
[R7.2d](ALPHA15-INDEPENDENT-TLS-VALIDATION.md), this qualifies both
client/server role assignments for server-authenticated TLS.
It does not establish mutual client/server authentication. All
certificate keys were synthetic, generated using OpenSSL. No
revocation, WAN, production authority integration, or security
certification is claimed. BCJSSE's existing warning about unsupported
include jdk.disabled.namedCurves remains documented. No engine change
or real deployment. The laboratory branches are not a published Alpha
15 release. Cumulative counts exclude the nine repeated forward tests
when counting newly qualified cases.
