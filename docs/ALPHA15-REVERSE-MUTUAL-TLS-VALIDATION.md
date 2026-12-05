# R7.2g — Reverse mutual ML-DSA-65 TLS qualification

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.

Exact corrected candidate 673baa9532386f3f32bc10f1238ea7264a9923a5.
[Corrected qualification](https://github.com/mmxb88/QryptPath/actions/runs/47562704468),
job 145807429391, success: 6/6 new cases in 4.474 seconds.
[Initial campaign](https://github.com/mmxb88/QryptPath/actions/runs/47562537870)
candidate dfa09545258f23ea279127f5e573a276fb22f96d:
22/22 retained regressions passed; six new cases failed to launch
the compiled native server in temporary storage (PermissionError 13).
The corrected workflow builds the same source into the immutable image,
compares the embedded source with the exact checkout and leaves the
temporary filesystem and network isolation unchanged. It runs only
the six blocked cases. Across these two campaigns 28 retained/new
cases passed, not a single 28/28 run.

Fedora 44, OpenSSL 3.5.9, OpenJDK 25.0.5.1, BCJSSE 1.87.
Native C OpenSSL server, BCJSSE client, synthetic distinct ML-DSA-65
credentials, explicit trust, TLS 1.3, hybrid-only group, restricted
signature schemes, server tickets and session cache disabled.
The native server compares the exact client certificate DER before
reading application data. Actual native SSL message callback evidence
shows group 4588 and both CertificateVerify signatures
(scheme 2309 / 0x0905, 3309 bytes each). Both peers exited zero and
confirmed exact HTTP 200 application exchange.

Five negative cases returned no application acceptance:
- missing client certificate: server TLS failure, no client signature;
- missing intermediate: server certificate verification failure (20);
- unrelated client root: server certificate verification failure (20);
- other valid trusted client: two signatures observed, exact identity
  rejected before application read (server exit 2);
- classical-only group: no suitable key share, client alert 40,
  no ServerHello or signatures.

Several negative BCJSSE clients reported broken pipe when the native
server closed the connection. This is an observed transport symptom,
not the rejection reason; the server's specific diagnostic and absent
application acceptance establish the refusal. Native binary SHA-256
observed at build and execution:
74cc202a075a3f0863b34f9bef1ad3f0944e2712604d4cfa082c8ef0d5a1b60c.
This identifies the observed build, not an independently reproduced
binary. Previously pinned four BC JAR digests were checked.
The existing BCJSSE disabled-curves include warning remains.

Together with R7.2f, both client/server role assignments now have
experimental mutual ML-DSA TLS evidence. No actual customer keys,
WAN tests, revocation, resumption qualification, production authority
integration or certification. No functional qryptpath engine change.
Alpha 15 remains a candidate series, not a published release.
