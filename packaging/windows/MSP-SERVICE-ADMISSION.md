# Windows MSP service — experimental admission record

## Independently executed native evidence

- Windows LTS and read-only TPM desktop: 88/88 tests, run https://github.com/mmxb88/QryptPath/actions/runs/47606981304 . No accessible TPM, no hardware key qualification.
- Separate native pipe admission: https://github.com/mmxb88/QryptPath/actions/runs/47608584350 . Three distinct standard accounts, exact two-entry protected DACL, client owner verification, actual additional instance denied, AccessCheck denies WRITE_DAC and WRITE_OWNER, outsider denied, bidirectional synthetic exchange.
- Audited dispatcher and SQLCipher broker: 23/23 tests, https://github.com/mmxb88/QryptPath/actions/runs/47608587430 .
- Integrated source de23ff1101b663d6e6a944e1b4f39d0517ac9df6; workflow af4ce0daa3a9b392b2d9a5078f3ef48a4affa3df; run https://github.com/mmxb88/QryptPath/actions/runs/47609140295 . Three distinct disposable standard Windows accounts, 8 RPC operations, 16 authenticated audit events, 3 expected authorization refusals, 0 unresolved intents. Alpha revisions increased to 2; beta remained 1. Client and outsider each denied access to four synthetic private files. Logout invalidated token. No live data or permanent service installation.

## Remaining admission gates

The transport is explicitly experimental: one authorized Windows client identity per endpoint, 16 KiB frames, synchronous client writes without a hard native cancellation deadline, serial operations, no automatic replay, no permanent SCM service or graphical client. The application roles are separate from the Windows account admission policy; no per-Windows-user identity binding of audit records or sessions is claimed. The local audit chain is not an independent freshness witness. Administrator or host compromise is outside this evidence.

Before exposing real credentials or inventories: qualify bounded cancellable native I/O and request/response size behavior, malformed frames, disconnects during operations, restart/revocation and stale-session behavior; verify service account storage ACLs for all three databases and keys and their recovery procedure. No automatic retries of mutations. Service registration and stop handling must be exercised on a disposable runner. Linux regressions are separate. No production approval, no audit or certification, no change to public LTS release.

Founder: Maher Daoud-Brikci. MIT project code.
