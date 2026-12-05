# R8.4 — Bound TPM PCR quote laboratory

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact qualified candidate df57a2b96d40204b65d1fcff1029c971485baced.
[Qualification](https://github.com/mmxb88/QryptPath/actions/runs/47582164065),
job 145868867760, first campaign success.
8 discovery tests (0.002 s), 12 EK tests (0.117 s),
10 activation tests (0.681 s), 12 quote tests (0.899 s).
42/42, no skips or failures; 12 new tests over R8.3.
Fedora 44, Python 3.14.10, cryptography 50.0.0,
SWTPM 0.10.2, tpm2-tools 5.7, TSS2 4.1.7.
Image SHA256 63316f0167dc3e295e6a5a5bbf5027925408268efb6c24e86d5f2991c8fe8bdc.
Read-only container, network none, all capabilities dropped,
no physical TPM device nodes. Historical engine and attribution
unchanged from Alpha 15.

The verifier combines the one-shot EK/AK credential challenge
with a nonce derived from the token and activation secret.
It accepts only the narrow previously qualified RSA AK template,
145-byte TPMS_ATTEST quote and 262-byte TPMT_SIGNATURE,
TPM-generated magic, quote type, SHA256 signer-name format,
exact nonce, safe clock flag, single SHA256 PCR bank selecting
PCR 0 and 7, and an exact SHA256 digest of the independently
configured ordered 64-byte PCR baseline. RSASSA signature is
verified using the AK public modulus. No trailing bytes accepted.
Activation is consumed even when the quote is refused.

Actual simulator cases: valid quote and replay; signed wrong nonce,
wrong AK, wrong selection; wrong trusted reference; signature and
message tampering; trailing bytes; bad/expired activation; quote
from previous activation; actual PCR7 extension on ephemeral SWTPM.
The last case produces a valid signed changed measurement which
is denied by the original PCR reference.

Limits: the laboratory baseline comes from a synthetic simulator,
not independently validated firmware or measured boot event logs.
No general quote parser, manufacturer trust, physical origin,
channel binding against live relay, qualifiedSigner ancestry
verification, persistent challenge ledger, or clock-counter
continuity policy. A valid quote does not establish system safety
or authorize operation. No hardware/provisioning/runtime
authorization returned. No physical TPM commands or production
activation.

Next priority: separate simulator-only NV authorization and
interruption qualification, including explicitly protected index
metadata and denial of unauthorized mutation. Physical TPM
qualification remains blocked until independently authorized
hardware and provenance evidence are available.
