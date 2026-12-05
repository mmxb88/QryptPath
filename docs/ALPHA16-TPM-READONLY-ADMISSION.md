# R8.1 — Read-only TPM discovery (Alpha 16 candidate)

Maher Daoud-Brikci — MIT — 2026-12-05.

The Alpha 15 prerelease is unchanged. This opt-in Linux-only collector
does not initialize, clear, provision, extend, undefine or alter NV
indices, hierarchy authorizations, PCRs or firmware. Default mode
checks only the character device and matching sysfs major/minor.
Explicit --query invokes one fixed GetCapability properties-fixed
command through device:/dev/tpmrm0 with a five-second timeout and
no transport fallback. Only aggregate status is printed. TPM
capability output is a report, not proof of a physical TPM, and
cannot authorize provisioning or runtime operation.

Local verification: 8/8 synthetic unit tests (0.003 s), including
missing/mismatched node, no query by default, fixed arguments and
environment, malformed capability reports, timeout, tool failure,
and unsupported platform. Real local diagnostic returned
device_unavailable, queried=false; no TPM command was issued.
The two locally tested file blobs match the GitHub copies:
4f8b18769bfe03806b00802254e2ca3ac7adca82 (collector),
a2cd114c7759a72542a9b85af80f3220732dc47e (tests).

From the repository root:
```sh
PYTHONPATH=experimental/tpm-authority python tests/tpm_readonly_admission_lab.py
python experimental/tpm-authority/tpm_readonly_admission.py
```
An explicitly authorized operator on a dedicated test machine may
use --query for read-only reporting. No automatic escalation,
installation, fallback to simulation, hardware enrollment or key
material collection. The host OS and local tool are trusted for
this diagnostic. Node checks and reported family alone do not
distinguish physical TPM, firmware TPM and virtual TPM.

Next gate: separately reviewed hardware identity and platform
provenance; isolated authorized test device and reserved NV index;
owner/deletion policy, exact NV public metadata and authenticated
sessions; controlled interruption/endurance protocol and recovery
design. No physical access, power-loss experiment, authorization
policy or runtime operation qualified here.
