# Dashboard R11 / Installer R7 — isolated Windows admission qualification

The real candidate executable acquires an exclusive update lease to install,
repair and retire. The R11 dashboard and the packaged collector take
read-sharing leases, as does the scheduler runner. They refuse a live updater
and each unresolved marker for a pending transition, journal or backup.
The gate applies to the R11 family only; legacy binaries and tasks are not
claimed to honor it. A repair of this exact release writes a flushed pending
record before moving code and removes it only after the expected identity has
been read back. There is a basic free-space check before initial extraction.
An indeterminate marker is not removed or bypassed by normal entry points.

The exact unsigned Setup ran native lab install, same-version repair and
uninstall. It preserved the encrypted inventory and DPAPI envelope. The
scheduling entry point was launched directly, not by a registered task.
The historical R4 and R5 tasks stayed unchanged. Marker tests used artificial
pending records and Windows handle contention, not a power cut or OS reboot.
An initial harness attempt failed launching the positive runner case.
Re-invoking the exact native PowerShell entry directly succeeded; the complete
harness passed using the direct invocation. The exact cause of the first
wrapper exit is not asserted. No execution-policy or security settings changed.

Still needed: native interactive UI, full automatic recovery of a real
cross-version transition, authenticated backups in the Setup itself,
scheduler suspension/resumption with a real R11 task, power/reboot tests,
the multi-machine MSP path, clean Windows VM qualification, and signing.
No published installer and no changes to the existing installation.
