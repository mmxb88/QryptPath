# Offline Desktop integration — TLS comparisons and PKI CRLs

The existing local TLS dialog has two in-memory slots, A and B. For each slot,
select the exact asset, context, loopback address/port, provider and pinned
fixture CA, then confirm this connection. Changing any value, including the
slot, clears consent. An attempted re-observation of a slot invalidates its
previous result; the other slot remains separate. No imported transcript or
arbitrary result is accepted. Unobserved protocol details stay unknown.
Side-by-side rows show independently captured scope, source and age. Export
requires two current observations (five-minute monotonic and wall-clock
limits) and explicit consent for plaintext, and writes a separate CycloneDX
1.6 comparison annex for the active inventory. It makes no common assurance or
migration claim. Reanalysis and session lock clear the dialog and its slots.

The existing Windows PKI dialog accepts two optional CRLs: the intermediate's
CRL for the server certificate and the root's CRL for the intermediate
certificate. It shows each result, the number of verified roles (out of two),
and the bounded aggregate separately. One missing CRL does not clear the path.
The pinned root is not covered. The same existing offline native trust,
freshness/expiry and export checks remain; changed input invalidates consent
and the previous proof. No OCSP, AIA, network fetch, system trust changes, or
production qualification.

Native test on an existing Windows Python with Tk and cryptography plus the
existing OpenSSL provider:
`python tests/qryptpath_desktop_integration_tls_pki.py` with the repository
on PYTHONPATH. This uses real Tk callbacks, disposable fixture data, explicit
dialog responses supplied by the test, and genuine local TLS and offline
OpenSSL chain/CRL verification. It is not an installable or commercial
WinForms qualification, and it does not qualify Windows native ML-DSA.
