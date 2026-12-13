# PKI-EVIDENCE-02 — optional offline laboratory CRL

The verifier accepts a separately selected optional CRL after verifying the same
pinned certificate path. It reads no CRL distribution point, contacts no OCSP
responder, and does not load or modify the system certificate store. This case
checks **only the server leaf** using its selected intermediate issuer. It says
nothing about the intermediate or production revocation.

Only one exact DER/PEM CRL (up to 128 KiB), a full direct issuer list with CRL
number and authority key identifier, and no delta, indirect, partial-distribution
or unknown extensions are accepted. A CRL must contain both dates, cover the
current UTC instant, and specify no more than seven days between updates.
Unexpected/duplicate entries and future revocation dates are refused. The
existing optional Python X.509 parser is required for these input gates.
If unavailable, the response records unknown, not success.
OpenSSL then re-verifies the pinned three-certificate path using that CRL with
the leaf-only revocation option. Signature, issuer and CRL signing authorization
are enforced by the native verification. Signed and current CRLs yield
`not-listed-in-verified-lab-crl` or `revoked-in-verified-lab-crl`, never an
unqualified “good.” Missing input is not checked; malformed, stale, future,
untrusted, wrongly signed or unsupported input remains unknown.
A valid cryptographic chain is a separate check and does not override revocation.

The Windows lab panel allows a separate explicit public CRL selection, then
reads it only on the same one-shot verification consent. Its status text and
CycloneDX annex distinguish those results. Export needs separate plaintext
consent and is refused at or past nextUpdate for previously verified CRL
evidence. No metadata grants permission to migrate.

Run with the repository root and tests directory on PYTHONPATH:
`python -m unittest -v test_pki_leaf_crl test_pki_native_chain_02`.
The Windows Tk test can use `tests/qryptpath_pki02_desktop_smoke.py --with-crl`
with existing, verified Python cryptography dependencies. Native dialogs in
this test return disposable fixture paths; verification and CBOM writing are
real. No actual secrets or public certificates are packaged.
