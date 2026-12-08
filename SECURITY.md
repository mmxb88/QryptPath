# Security policy

## Scope and supported evaluation profiles

QryptPath is research and evaluation software, not approved for production.
The default branch is an offline planning and evidence-normalization core;
it does not connect to targets or perform migration. The published Windows
pilot is a separate local single-operator preview. Advanced Windows services,
cryptographic interoperability, audit, and recovery mechanisms are separate
research candidates with their own threat models and qualification receipts.
Do not assume a feature or security guarantee is shared by all versions.

Use fictional inventories and authorized evaluation environments only.
Tenant labels in the portable core are not an access-control boundary.
Evidence is caller-supplied, not attestation. No independent security audit,
universal rollback resistance, production certification or automated
remediation is established. Inputs and exports may remain plaintext.

## Reporting a security issue

Use the repository's [private vulnerability reporting page](https://github.com/mmxb88/QryptPath/security/advisories/new)
if private reporting is available for your account. If unavailable, ask the
maintainer for a private reporting channel before sharing details. Do not post
vulnerability details, exploit samples, credentials, recovery secrets, real
inventories or customer information in public issues or evaluation forms.

Provide the affected version, exact commit or archive digest, platform,
expected and observed behavior, and a minimal fictional-data reproduction
through the private channel. Do not test against third-party systems without
authorization. No response-time or remediation SLA is promised.

## Evaluation boundaries

Read-only collectors require explicit authorization. Do not bypass OS
protections, use production keys, or overwrite existing workspaces.
A checksum is not a publisher signature. Follow the specific release notes and
[capability map](docs/CAPABILITIES.md). A fix in one branch does not update an
existing release binary; affected profiles must be separately qualified.
