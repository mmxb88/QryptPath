# R9.1 — Windows TPM discovery / hardware admission preparation

Maher Daoud-Brikci — MIT. Alpha 16 release remains unchanged.

No TPM device nodes, TPM sysfs interface, tpm2_getcap, tpm2_readpublic
or SWTPM were available in the current Linux container. No device
command was issued. Native Windows PowerShell was also unavailable.
The new Windows diagnostic is a candidate, not physical qualification.

Default: no query. Explicit -Query requests Get-Tpm and local
Win32_Tpm.SpecVersion only. It outputs a bounded eight-field status
report; no owner authorization, keys, machine name, manufacturer
identifier or raw TPM records. No clearing, initialization, reset,
provisioning, PCR/NV writes, installation, privilege escalation or
policy changes. No remote commands. Windows reporting can describe
virtual or firmware TPMs; the report never grants hardware trust.

Microsoft documentation:
https://learn.microsoft.com/en-us/powershell/module/trustedplatformmodule/get-tpm
https://learn.microsoft.com/en-us/windows/win32/secprov/win32-tpm

From an inspected checkout on a dedicated Windows test host:
    powershell.exe -NoProfile -File experimental/tpm-authority/tpm_windows_readonly.ps1
    powershell.exe -NoProfile -File experimental/tpm-authority/tpm_windows_readonly.ps1 -Query

Do not bypass execution policy or elevate automatically. If Windows
denies access, record capability_unverified and stop. No actual device
query is authorized by a synthetic result. No operation on a primary
BitLocker/Windows Hello TPM beyond the explicitly requested read-only
diagnostic. Later gates require an independently identified disposable
test device, trusted manufacturer chain, independently pinned roots
and revocation, proof of possession, approved spare index and
authorization policy, and separate reviewed interruption/endurance
protocol. Never clear a production TPM or modify live NV/PCRs.

The synthetic tests exercise report normalization, including realistic
dotted revision strings, malformed reports and default no-query mode.
Physical device access and actual Windows query integration remain
unqualified. No recovery or production admission.
