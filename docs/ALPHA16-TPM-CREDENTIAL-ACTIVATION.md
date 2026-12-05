# R8.3 — TPM credential activation laboratory

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact candidate b95ad3e3d077dd553e051b4730d35d31ed538ee3.
[Qualification](https://github.com/mmxb88/QryptPath/actions/runs/47579752455),
job 145861261437, success. Discovery 8/8 in 0.002 s,
EK evidence 12/12 in 0.160 s, credential activation 10/10
in 0.602 s. No skips or failures. 30 profile tests, 10 new
over R8.2. Fedora 44, Python 3.14.10, cryptography 50.0.0,
SWTPM 0.10.2, tpm2-tools 5.7, TSS2 4.1.7.
Image SHA256 2f2d6e7c13e8344ce0e74ff0935627c0831d1a80ae174442bbd4df4ee7136899.
Read-only container, no network, all capabilities dropped,
no physical TPM device nodes. Historical engine and attribution
unchanged from Alpha 15.

The offline registrar validates the synthetic direct-root RSA EK
certificate evidence, exact RSA-2048 EK SPKI, and a narrow
TPM2B_PUBLIC RSA-2048 restricted RSASSA SHA256 AK template.
It computes the AK Name from TPMT_PUBLIC and confirms the Name
against the actual simulator output in the fixture. It issues
a fresh 32-byte random secret via tpm2_makecredential with TCTI
none, and a distinct random token. The pending record binds the
secret to the token, AK Name and EK SPKI digest, expires after 60
seconds on the monotonic clock and is consumed on every attempted
completion under a process-local lock.

Actual tpm2_activatecredential with endorsement policy session
on dedicated synthetic SWTPM instances confirmed valid activation,
one-use replay refusal, wrong AK on same TPM refusal, wrong EK on
second TPM refusal, wrong response/token consumption, expiry,
fresh challenge uniqueness, AK substitution, invalid EK evidence,
pending challenge rejection and malformed AK template rejection.

Limits: laboratory-generated CA and EK certificate; not manufacturer
trust or a physical TPM. The response demonstrates successful
credential activation in this fixture, not physical origin or a
fresh PCR quote. Trusted verifier process, tools, clock, and a
protected response channel are assumed. A live relay or theft of
the response is not ruled out. Pending state is volatile; no
multi-process/distributed enrollment, persistent challenge service
or automatic recovery. No hardware/provisioning/runtime authorization
is ever returned. No actual physical access or production activation.
Next gate: bind a fresh signed TPM quote and explicit PCR selection
to the admitted AK, with strict parsing, and retain origin unverified.
