# R7.2f — Independent mutual ML-DSA-65 TLS qualification

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.

Candidate 8abfb01b7a9397f1c0143bbe0a4a5726b63086c3.
[Independent run](https://github.com/mmxb88/QryptPath/actions/runs/47562200160),
job 145805804625, success. Forward regression 9/9 in 4.716 seconds;
reverse regression 7/7 in 4.930 seconds; mutual TLS 6/6 in 4.395 seconds.
22 successful executions, 14.041 seconds summed test time, no failures.
Fedora 44, OpenSSL 3.5.9, OpenJDK 25.0.5.1, BCJSSE 1.87.
The workflow requires the four previously observed SHA-256 JAR digests.

OpenSSL client and BCJSSE server used distinct synthetic ML-DSA-65
certificates, explicit root trust, mandatory TLS client authentication,
server hostname verification, restricted TLS 1.3 groups and signatures.
Server checks the client's ML-DSA-65 public-key type and exact authorized
leaf DER certificate before reading any application request.
The accepted case returned zero from both peers and exact HTTP 200.
Decoded real handshake messages show ServerHello group 4588
(X25519MLKEM768), server CertificateVerify 2309 (0x0905) with 3309
signature bytes, and client CertificateVerify 2309 with 3309 bytes in
the same session. OpenSSL reports Verification: OK and
TLS_CHACHA20_POLY1305_SHA256.

Negative controls, no HTTP 200 or server application acceptance:
- no client certificate: alert 116, no client CertificateVerify;
- missing client intermediate: alert 46;
- unrelated client trust root: alert 46;
- another valid client from trusted intermediate: server completes
  TLS authentication but rejects exact identity, exits 2 before
  application request handling (client exit 104);
- classical-only group: alert 40, no ServerHello or CertificateVerify.

The previous two role assignments for server authentication remain
qualified (16/16 repeated tests). This new result qualifies mutual
authentication in one role assignment only: OpenSSL client and BCJSSE
server, on IPv4 loopback in an isolated container with synthetic PKI.
The reverse mutual role assignment, client-signature mismatch control,
revocation, session resumption policy, WAN behavior and production
authority integration remain unqualified. The earlier BCJSSE warning
about unsupported include jdk.disabled.namedCurves persists. No
production activation, no actual customer credentials or certification.
No functional qryptpath engine changes in this lab. Counts of newly
qualified cases exclude the 16 repeated regressions.
