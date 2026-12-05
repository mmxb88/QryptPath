# R7.2d — Independent hybrid TLS 1.3 with ML-DSA-65

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.

Exact candidate 1309570022683617d4ab0f52875ad3b3fbd84c33.
[Independent qualification](https://github.com/mmxb88/QryptPath/actions/runs/47560990344),
job 145801973888, success. Nine tests passed in 7.084 seconds.
Fedora 44, OpenSSL 3.5.9, OpenJDK 25.0.5.1, Bouncy Castle 1.87
BCJSSE client and OpenSSL server, IPv4 loopback inside a network-disabled
container. Synthetic ML-DSA-65 root, intermediate and server certificates.

Two accepted TLS 1.3 sessions exchanged HTTP application data (HTTP 200).
The raw outbound ServerHello and CertificateVerify handshake messages
were decoded, with exact message lengths: group 4588 (X25519MLKEM768)
or classical control group 29 (X25519), and signature scheme 2309
(0x0905, ML-DSA-65), 3309 signature bytes in both cases.
Both peers exited successfully. Explicit trust anchor, HTTPS hostname
checking, TLS1.3-only and restricted group/signature settings.

Five negative connections refused:
- wrong DNS identity, missing intermediate, unrelated trust root:
  client fatal alert 46; no accepted application exchange.
- classical-only key exchange against hybrid-only server:
  alert 40, no suitable key share.
- ECDSA-only signature offer against ML-DSA-only server:
  alert 40, no shared signature algorithms.
Two additional parser tests passed, including inbound-message exclusion
and truncated/missing trace checks.

Initial run 47560695262 observed the expected connection behaviors,
but failed all seven assertions due to trace parsing and exception
classification. The corrected harness decodes raw outbound messages,
requires exact alert codes and server refusal reasons, and checks
the four JAR SHA-256 digests observed in the first run:
- bcpkix: a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1
- bcprov: 12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa
- bctls: 63319e1721859d4c97b11489457aae7823a4f88d70e49ac92058ebae04183ec7
- bcutil: af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0

All four digests matched. Same-origin Maven checksums and repeatable
digests are not independent publisher authentication. BCJSSE warned
that it ignores the unsupported include jdk.disabled.namedCurves entry
in jdk.tls.disabledAlgorithms. This warning is retained as a limitation;
the explicit laboratory group and signature restrictions and actual
wire observations remain the scope of the result.

One direction only (BCJSSE client, OpenSSL server), server authentication
only, not mutual ML-DSA TLS, reverse direction, revocation, production
PKI, R6 authority integration, real WAN or a security certification.
The separate GnuTLS admission blocker remains unresolved. No production
activation. No functional qryptpath engine changes in this laboratory.
