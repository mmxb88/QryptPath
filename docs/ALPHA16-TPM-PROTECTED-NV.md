# R8.5 — Protected simulator NV authority

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact qualified candidate: 6f8d55c6459e5dee78bf80416d602d117727e5e7.
[Qualification](https://github.com/mmxb88/QryptPath/actions/runs/47582730846),
job 145870709911, first campaign success.
53/53 total: discovery 8 (0.002 s), EK 12 (0.098 s),
activation 10 (0.683 s), quotes 12 (0.852 s), protected NV
11 (1.053 s). No failures or skips. Eleven new profile tests.
Fedora 44, Python 3.14.10, cryptography 50.0.0,
SWTPM 0.10.2, tpm2-tools 5.7, TSS2 4.1.7.
Image SHA256 f438d470cf40d88046e973e701da1910be545322ddcddebf89126120e3490309.
Read-only container, no network, all capabilities dropped,
no physical TPM device nodes. Historical engine and attribution
unchanged from Alpha 15.

The separate ProtectedNV adapter uses an extend-type SHA256 index,
distinct generated owner/index secrets, index-only read/write,
and recomputed Name from the fixed public area including WRITTEN.
It refuses mismatched public metadata and uses temporary private
authorization files. The exact-state anchor inherits the bounded
history, exclusive lock and durable local replacement. The
protected adapter is not wired into the earlier CRL or runtime
profile.

Eleven actual simulator tests cover exact authenticated CAS;
empty/wrong index authorization; owner denied read/extend;
unauthenticated deletion denied; wrong owner/equal secrets;
wrong public profile; Name tampering; completed restart;
synthetic acknowledgment loss after actual NV extension;
synthetic local commit failure; missing history without reprovision.
The uncertain advancement cases deny subsequent reads/advances
when history and NV diverge. No automatic repair or retry.

Limits: trusted simulator socket, host, writer, CLI tools and
secret custody. Password authorization, not a salted encrypted
session. Authenticated owner deletion/redefinition, simulator
state rollback, malicious host, transport substitution and
secret theft are not prevented or qualified. No physical power
loss was induced. Simulated acknowledgment loss and local commit
failure are not physical interruption tests. No hardware trust,
production activation, or physical TPM provisioning. Next:
paired performance benchmark preserving every admission and
durability check; no caching of mutable NV trust evidence.
