# Dashboard R7 / Installer R3 — private Windows lab

R6 reference c281bc1783ba9a40003019235e6685ada3926f07 is preserved. This
candidate uses the same pinned, independently verified Windows x64 CPython
3.14.11 embeddable archive and locked wheels. Stage.ps1 provides byte pins;
SBOM and installed file manifest are distinct. Setup and Dashboard are unsigned.

## Verified or instrumented paths

- Cryptographic inventory: preserve the previous complete session on failure.
  Additional public capability observations are stored inside the authenticated
  DPAPI/AES-GCM-backed snapshot. OpenSSH capabilities do not enumerate private
  keys, personal configuration, installed keys or negotiated algorithms.
  Schannel reports the local CNG priority list, not traffic. OpenSSL and the
  three libraries describe the packaged runtime, not every process on the PC.
  SSH public-key discovery and TLS service negotiation are not yet covered.
- Status: ownership by user, exact action and limited logon; distinguish a task
  absent from a task unavailable. Read short, local, DPAPI-protected receipts;
  missing values remain unknown. Verified completion time and task code come
  from different readings and must not be subtracted to derive durations.
- Repair lab: exact same payload only. Stage the validated tree, require the
  app closed and no lab scheduling receipt, retire previous tree and move staged
  tree; a catch can restore the old tree if publication throws. This is a
  controlled repair case, not a full crash-durable multi-step transaction.
  A directory-rename gap across power loss, concurrent actors and NTFS recovery
  are not qualified. Do not report cross-version update or rollback as tested.
- The Python policy tests model constraints for future repair and rollback. They
  do not qualify the Windows installer implementation, Windows Settings entry,
  version upgrades, an independent non-rollbackable floor or licence approval.

## Publication and trust

The [Microsoft signing documentation](https://learn.microsoft.com/windows/apps/package-and-deploy/code-signing-options)
distinguishes free Store signing after certification for MSIX from standalone
EXE/MSI publisher signing. [SignPath Foundation](https://signpath.org/terms.html)
is conditional on project and artifact eligibility. No eligibility, submission,
signature, trust-store change, guard change, subscription or expense occurred.
Don't bypass SmartScreen or Defender. No public package, no date change.

## PQ migration limits and source standards

Migration advice must be tied to observed usage and policy: identify key
establishment versus signature use first, then prioritize real exposures and
long-lived confidentiality where evidenced. Inventory-only observations are
not proof of usage or exploitable weaknesses. [ML-KEM, FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)
is for key encapsulation. [ML-DSA, FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)
and [SLH-DSA, FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) are signatures.
This release does not recommend an automated substitution or configure these algorithms.

Windows 11 and a clean VM are not qualified. Repeating 30-min/1-h/daily over
their full periods, sleep, logoff, reboot, missed invocations and recovery stay
open. R4's schedule is not modified. Remaining tracks include actual inventory
CBOM and PDF, inter-machine MSP isolation and Stripe Taskora Test.
