# R7.3b — Native post-quantum authority transport

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact qualified candidate b4666d9f2f032c0eb835e635a073e2df3ba1f61d.
[Successful campaign](https://github.com/mmxb88/QryptPath/actions/runs/47564516304),
job 145813121150. Legacy authority regression 12/12 in 0.337 s;
native PQ transport integration 16/16 in 0.320 s. No failures or skips.
The initial campaign 47564346106 compiled successfully but stopped
before tests because cmp was absent. Corrected workflow installs
diffutils and compares the exact historical qryptpath tree with
6d82159813b36e1160bfcbe82bbfdfdf06187019, and compares the embedded
native sources against the checkout.

Fedora 44 x86_64, Python 3.14.10, OpenSSL 3.5.9, GCC 16.2.1,
cryptography 50.0.0. Build with warnings as errors, PIC and no unresolved
symbols; immutable container, no external network, dropped capabilities,
no new privileges. The observed SHA-256 digests are:
- strict_profile.h: 5eafe3d66378dfe7b72f914e13d59283965079e06f25b687bab5ce8733d56a54
- native_transport.c: 80b4e1a865d48f3e388c5dac0df9730f4eae77244442954b879dcec02b739292
- libqp_transport.so: 6ea813ee7ef54ad1d1b5cb2a4857c5317681671c91ca7ea78b22a51b14d63ac2

The native library digest matched across the initial and corrected
builds, not a general reproducible-build guarantee. The native
connection gate requires TLS 1.3, X25519MLKEM768, both ML-DSA-65
CertificateVerify messages, verified trust, explicit leaf SHA-256 pin
and client-side configured DNS identity. No session tickets or early
data, no retry or classical fallback. One bounded canonical frame
per connection; native monotonic deadline covers handshake and frame
I/O after socket connection. The separate Python adapter reuses the
existing R6 dispatcher and exact successor contract without changing
the historical engine.

Actual WitnessStore durable read/CAS, stale CAS denial, replay of
local authority state rejected with the remote state retained, loss
of a response after durable commit, wrong identity, wrong peer pins,
wrong hostname, unavailable endpoint, TCP_NODELAY, reset and extra
field rejection, oversize frame rejection all passed. Wrong-client
and wrong-server pin CAS controls checked unchanged database bytes
and no dispatcher entry. Classical-only and missing-client-certificate
controls checked no dispatcher entry; independent OpenSSL CLI
diagnostics returned alerts 40 and 116 respectively. The latter
reported negotiated hybrid group and server ML-DSA-65 signature.
The integration gate checks both signatures internally; a separate
independent-provider authority RPC test has not been performed.

Scope: same-host loopback, synthetic certificates and keys, opt-in
experimental adapter. A failed acknowledgement does not roll back
a committed authority CAS. No automatic repair. No simultaneous
rollback protection for both stores, independent physical hosting,
hardware permanence, revocation, real WAN, full encrypted
portfolio/backup/restore end-to-end PQ qualification, or production
activation. No change to historical admission evidence.
The 16 PQ transport cases are new-profile executions; the 12
legacy regression executions are not added again to cumulative counts.
