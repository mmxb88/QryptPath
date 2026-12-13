# PKI-EVIDENCE-02 — offline Windows Desktop panel

1. Open an inventory and approve its analysis in the offline Planner.
2. Choose **Chaîne PKI locale**, then choose three exact inventory assets and their
   three public lab certificate files on a local fixed disk.
3. Enter a reserved `.test` host and a root DER SHA-256 obtained independently.
4. Confirm this exact offline read. The checkbox is consumed when verification is
   attempted; the UI does not read certificate file contents before that consent.
5. The result states explicitly that trust is limited to the pinned lab root and
   revocation was not checked. The certificate signature is not a TLS handshake.
6. Export the separate CycloneDX 1.6 annex only after a second consent for plaintext.
   Selecting new inputs, closing the panel, reanalyzing or locking clears the
   actionable observation. The export does not claim a deployed asset binding.

The panel declines UNC, device and mapped-drive paths, and rejects reparse
points observed on the selected paths. These file checks do not guarantee
exclusion of malicious same-account changes after a check. No automated
certificate discovery or trust-store management is performed. Select only
disposable laboratory certificates. The native verification is the existing
PKI-EVIDENCE-02 provider; there is no OS trust injection or service connection.
This panel is not the commercial Desktop or a production trust validator.

Windows native smoke, using existing Python 3.14 with Tk and Git for Windows
OpenSSL. The harness substitutes the OS picker return values and consent dialog
choice with fixtures so it can run without user interaction. It invokes real
Tk controls, the native strict verification, real CBOM serialization, local disk
writing, reanalysis and lock. No real certificate material is persisted by it.

```powershell
$env:PYTHONPATH = "$PWD;$PWD/tests"
py -3.14 tests/qryptpath_pki02_desktop_smoke.py
```

Only this panel workflow is qualified on Windows. No Debian graphical proof,
full Windows installer test, or real Desktop–Keycloak–Stripe qualification.
