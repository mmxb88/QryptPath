# R7.5 — Simulated TPM NV extend authority

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact candidate 5c05867249d332d6259c1c137dc016b7005a2821.
[Successful campaign](https://github.com/mmxb88/QryptPath/actions/runs/47574756881),
job 145845431280: 7/7 in 0.679 seconds, no failures or skips.
Ubuntu 24.04, Python 3.12.3, SWTPM 0.7.3, tpm2-tools 5.6,
TSS2 SWTPM TCTI 4.0.1. Read-only container, network none,
all capabilities dropped, no-new-privileges. No physical TPM device
nodes were available. Explicit SWTPM Unix socket TCTI only.

The prototype uses actual TPM NV define/read/extend commands on an
isolated simulator, with SHA-256 cumulative event commitments bound
to identity, sequence and exact state digest. A bounded local history
(maximum 256 entries including genesis) is checked against the NV
digest on every read and mutation. Exact CAS, single trusted writer,
local file lock, fsync and atomic replacement. NV is advanced before
local history publication; a failed local commit leaves a mismatch
and blocks subsequent use. No automatic recovery or reset.

Qualified cases: exact successive CAS and refusal of stale/duplicate
state or wrong identity; simulator stop/start with persistent state;
old history replay; simultaneous witness database and history replay
while retaining simulator NV state; simulated local journal write
failure after NV advancement; unavailable simulator; refusal to
redefine an existing NV index after history removal.

This is an experimental generic AuthorityAnchor, not yet integrated
with the CRLRegistry or encrypted roundtrip. The simulator state
itself remains copyable and rollbackable. Empty owner authorization
is used only in the dedicated synthetic simulator; owner authorization,
NV deletion policy, TPM identity attestation, physical NV endurance,
power-loss semantics, physical reset resistance, hostile concurrent
writers, and hardware permanence are not qualified. No physical TPM
access, no production activation. Seven new profile-specific test
executions, not seven globally unique algorithms.
