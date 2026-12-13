# TLS-EVIDENCE-03 — local native TLS and planner annex

The new local observer reuses the loopback-only R8 handshake helper; the original
R8 call and report keys are unchanged. R9 history and decision state are not
touched. No automatic probes, discovery, DNS, credentials, application requests,
fallback, certificate installation or changes to the system trust store.

The Windows offline Planner now exposes **TLS loopback…** after an inventory
analysis. Choose an exact asset, add an opaque lab context, choose the literal
loopback IP and port, choose one fixture PEM CA, and paste its separately supplied
lowercase SHA-256 fingerprint (of the DER certificate). Confirm the exact
connection. A second run requires a new confirmation. Reanalysis and lock
invalidate outstanding observations. Export the plaintext CycloneDX 1.6 annex
only by another explicit confirmation; the gate is a monotonic 5-minute limit
and clock-based evidence review. The annex is separate from any normal CBOM,
and never modifies the plan, inferred cryptographic dependencies, or permissions.
The Desktop evidence menu is Tk's offline planner, not the commercial WinForms
application or an installer qualification.

CPython validates certificate chain, IP SAN and validity against that single CA
using the host clock. The proof records the verified leaf and anchor hashes and
native protocol/cipher; it neither checks revocation nor attests external trust.
Group and server handshake signature are separate runtime fields and remain
unknown if the API does not disclose them. Certificate signature OID (if the
optional parser is available) is separate again. Do not infer group or signature
from the cipher, key, issuer, certificate signature, configured list or a
different handshake. Known groups only are classified. Hybrid and pure PQ
handshakes are not qualified here. Graph claims retain conservative provenance;
the runtime report is separately included, not a portable attestation.

Tests use fresh keys in private temporary storage, a fixture CA, a loopback
listener, exact client/server cipher comparison and no application data. Each
test makes only explicit local fixture connections; no fixture cert or key is
retained in the committed files. For the native test, use an existing OpenSSL
CLI and Python exposing the verified-chain API; set PYTHONPATH to the root and
run tests/test_tls_loopback_03.py. Windows-only desktop smoke is
tests/qryptpath_tls03_desktop_smoke.py. No prior R8 or R9 suite is replayed.
