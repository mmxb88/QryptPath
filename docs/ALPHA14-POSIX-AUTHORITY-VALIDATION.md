# R7.1b — POSIX authority qualification

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.

[Final independent run](https://github.com/mmxb88/QryptPath/actions/runs/47558922595)
on workflow commit 95f8da99192cb5df967994c95f8c71ae8e99eb18,
testing exact candidate 30970f01678527c93ac97924969d03acadac4983.
The workflow verified no changes to qryptpath/ relative to released
Alpha 14 commit 2176907329a62391a3e10be2e1048cfda592f328.

Ubuntu 24.04 x86_64, Python 3.12.16: 32/32 in 0.923795415 s.
macOS 26.7.2 ARM64, Python 3.12.10: 32/32 in 0.581106792 s.
No failures, errors or skips in either final job. Identical test-ID
inventory SHA-256 d4567e7c68fdb48ec0d7bd6616167476c9f10f22977878c8b6733332029c44dc.
Modules: 11 authority-state tests, 12 TLS tests, 9 diagnostic tests.

Initial run 47558761311 failed during imports, before test execution;
the declared cryptography dependency was installed for run 47558860558.
That run passed 32/32 on Linux, 31/32 on macOS. Darwin returned
TCP_NODELAY flag 4 rather than Linux's 1. The final test checks two
nonzero flags instead of a Linux-specific integer representation; no
functional code or security controls were changed.

Scope: same-host POSIX authenticated witness storage, full-state
commitments, classical mutual TLS 1.3 with certificate pins on IPv4
loopback, and non-authorizing diagnostics. This does not qualify Linux
SO_PEERCRED isolation on macOS, SQLCipher on macOS, Windows ACLs,
hardware permanence, independent host operation or production use.
