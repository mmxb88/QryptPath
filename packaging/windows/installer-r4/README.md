# QryptPath R8 / Installer R4 — private Windows qualification

R8 is a local Windows 10 pilot, unsigned and not approved for production.
The R7 source was synced separately; the existing installed Dashboard R4 and
task remained unchanged.

## Evidence from the integrated run

- The installed package uses pinned CPython 3.14.11 and locked dependencies,
  with system Python paths excluded in the lab qualification. All manifest
  entries are verified. Installed R8 is not tested on a clean Windows VM or
  Windows 11. It was uninstalled without changing the authenticated ledger.
- The ordinary scheduled inventory does not open TLS sockets. The explicit
  lab-only command binds to numeric loopback, trusts one separately provided
  public CA, validates the IP identity and holds an exact protocol. The two
  observations are real TLS handshakes to synthetic endpoints, not findings
  about the user's production services. Their versions/suites and verified
  chain sizes persist in the encrypted inventory and surface in the TLS view.
  Diagnostic proof compares a separate set of loopback negotiations with the
  OpenSSL CLI. No production key, trust store, config or network endpoint was used.
- The infrastructure CBOM is sourced from the authenticated complete inventory.
  It anonymizes identities and fingerprints, separates certificate signatures
  from public-key properties, and contains only the approved loopback TLS
  observations. The CycloneDX 1.6 schema check is a separate verifier from the
  installed package's software SBOM. The export is not assurance of trust chain,
  negotiated uses outside the lab or vulnerabilities. Local report PDF is
  generated via native application smoke mode.
- The context model separates observed flags (expiry, RSA sizes, signatures)
  from unknown exposure or usage. ML-KEM (FIPS 203) is for key establishment;
  ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) are signatures. These are pointers for
  verified use cases, not automatic replacement choices or risk scores.
- Interface automation reached the UI export control but did not prove the native
  confirmation and save dialog chain end to end. Don't count UI file selection
  or production PDF/A/signature as tested.
- Installer R4 lab exercises two exact **synthetic NTFS code slots**, not a real
  migration between full R7 and R8 installs. The retained AES-GCM ledger survived
  a lab upgrade/write/rollback; bounded interruption/recovery cases are in the
  native slot report. No wake, sleep, physical restart or power-loss claim.

## Release posture

Product Hunt remains scheduled for December 16; use a controlled pilot and the
proofs only. No public installer, no deployment, no paid service, no changes to
SmartScreen/Defender. Update/rollback of installed product, clean Windows VM/11,
signature, actual scheduled repetitions, SSH public-key discovery, wider endpoint
inventory, MSP multi-machine and Stripe Taskora Test remain release work.
