# R7 local cryptographic capabilities

This module observes OpenSSH versions/cipher/MAC/KEX/key/signature capabilities,
ordered local Schannel context entries, Python/OpenSSL versions, and installed
metadata for three packaged runtime libraries. Each source has an explicit
state. It neither opens SSH key or config files nor makes network connections.
It does not measure TLS negotiation, endpoint exposure, policy on another
device, private-key use, cryptographic vulnerabilities or PQ remediation.

Windows Schannel uses the read-only CNG enumeration described by
[Microsoft](https://learn.microsoft.com/windows/win32/secauthn/prioritizing-schannel-cipher-suites#listing-supported-cipher-suites).
The independent qualification compares that ordering with the Windows
Get-TlsCipherSuite cmdlet. OpenSSH compiled capabilities are cross-checked
against the subset reported by ssh -G with no config and a literal loopback
description; this command prints settings and does not connect. The Python TLS
version is also compared against the initialized low-level _ssl module, and
the vendored distribution versions against their METADATA headers.

These comparisons are independent entry points into the same Windows and
packaged subsystems, not independent network measurements. No local service,
certificates, public key files, machine or organization identities are read.
