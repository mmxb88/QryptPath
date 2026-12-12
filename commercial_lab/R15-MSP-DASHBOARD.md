# Dashboard R15 / MSP reader qualification

Genuine existing WinForms dashboard, with a separate reader view, restricted to
an enrolled TLS 1.3 loopback lab endpoint. The independently provisioned pin is
checked in addition to CA and hostname/IP authentication. The reader profile
contains no collector certificate and the helper implements only the fixed
read operation. Opening the MSP section triggers a read; it refreshes every
15 seconds while the section is open. It empties inventories and disables
exports before refresh, on failed authorization/pin/transport and on leaving
the section. Local inventory and scheduler are not replaced.

Native Windows + Debian WSL2, one PC, fresh register: 91 Windows observations
and 150 Debian observations, 203 distinct certificates, 38 shared,
153 RSA / 50 ECC, 16 expired, 41 legacy signatures. Per-agent and search filters,
FR/EN and light/dark controls, indexed dates and filtered algorithm bars.
First provisional harness run showed a WinForms disposal/CreateHandle error
after reauthentication. The candidate now marshals results explicitly to the
UI thread and guards reentrant renders. The original exception cause is not
fully isolated; both logs are preserved. Final controls: nine PASS, first
refresh 503 ms; reauthentication 526 ms, pin mismatch and listener loss clear
both lists and disable exports. Not a load benchmark.

The compiled WinForms save method wrote actual PDF and CBOM and refused
overwrite. Validation: CycloneDX 1.6 with pinned official schema, PDF object
offsets and drawing text checked; modal Save As/confirmation was not driven
in this harness. Two DrawToBitmap images of the real form show the private lab
data. These are rendered native captures, not screenshots of the user's desktop.
The Windows installer was not rebuilt or qualified in this tranche.

Offline post-quantum report against the exact previously validated R3 CBOM:
eight controls passed. FIPS 203/204/205 scope is represented distinctly.
No reviewed usage, negotiation, HNDL conclusion, vulnerability proof or
automated migration is implied by presence in the trust stores.

R4 remains untouched; no modification to the daily or other scheduled tasks.
No public deployment, no Stripe, no spending. The detailed data level stays
closed. New roadmap: durable segmented storage with unchanged pseudonyms,
retention, authenticated pagination, contradiction quarantine, agent renewal
and richer evidence, then paid entitlements in Taskora Test only.