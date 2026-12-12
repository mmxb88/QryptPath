# Installer R8 | lock identity

The exact R12 Setup creates an admission lock and a local identity record
using the opened Windows handle (volume and file index). Setup, its dashboard
and the packaged Python collector check the real handle, parent directories,
canonical path, and single hard-link count; both lock and identity handles stay
open for the lease. No permissive exemption for a renamed installation or an
old installation without the identity record. A simple rename of the intact
folder keeps the same lock identity. A replacement file does not.

Native Windows 10: actual lab Setup first scan and retirement; same generation
remains readable when clean, refusals on registered pending test marker,
hard link, different empty lock, and junction. No existing tasks modified.
No malicious-administrator protection, system-update recovery after reboot,
power-cut durability, or compatibility with an active unguarded old runtime
is claimed. This is not a general migration or automatic recovery procedure.
The earlier R7 PowerShell-wrapper exit 1 still has no demonstrated cause.
