# Installer R6 | Windows pilot transaction laboratory

A separate .NET host stages the actual embedded Install action from the pinned
R8 and R9 executables and the pinned R10 application candidate package. It
does not exercise the old interactive installer entry point, which targets a
fixed installation root. The host invokes only a fresh, marked per-user lab
and creates no desktop shortcuts, scheduler registrations or product registry
entries. R10 candidate Setup is unsigned and not distributed.

The separate laboratory coordinator verifies the pinned manifest and every
file, takes an authenticated copy of the existing encrypted data and key
envelope, then uses the actual target runtime to check data compatibility.
SQLite must be quiet and the normal collector lock held. The MAC key is
derived from the existing DPAPI-protected ledger key; the snapshot is local to
this user. It is neither an independent freshness witness nor an off-device
backup. The code switch never replaces the live data or DPAPI key. A checked
journal and distinct sibling directories allow recovery after loss of the
coordinator process. Recovery never restores a backup or makes an old version
writable after a committed upgrade. An indeterminate marker is kept closed.
This is not a claim of power-loss durability or an automatic downgrade.

Production work remaining: connect the coordinator and launch gates to the
real installer UI, verify fixed-root side effects and app/scheduler quiescing,
qualify preserving existing settings, repair/uninstall, fault cases including
a terminated backup and journal write, a clean Windows VM/Windows 11, and
signing. Do not try this with a primary inventory or during the daily lab
schedule. The fixed lab root is never the installed application. R4 untouched.
