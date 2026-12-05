# R8.6b — Native protected NV performance

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact qualified candidate da9b1d522450adc6c17c89ddd419bc544bc732a2.
[Corrected campaign](https://github.com/mmxb88/QryptPath/actions/runs/47583218896),
job 145872217879, success. 70/70, zero errors or skips.
Retained profiles: 8 discovery (0.002 s), 12 EK (0.119 s),
10 activation (0.599 s), 12 quote (0.869 s), 11 protected NV
(1.039 s). Native suite 17/17 (3.083 s): eleven corresponding
protected-NV checks, five native-specific checks and one paired benchmark.
The previous [campaign](https://github.com/mmxb88/QryptPath/actions/runs/47583094342)
passed 69/70, with the paired benchmark failing on a CLI read timeout.
The corrected fixture replaces unread simulator stderr pipes with private
temporary files. Pipe backpressure was a suspected cause, not a separately
proven diagnosis. The native C and Python adapters were unchanged.

Fedora 44; isolated read-only source, no network, all capabilities dropped,
no physical TPM device nodes. Image SHA256:
335d4cf0118f824b1d5aabe84680e4d56f51360b540e8822ccf292414ce6990f.
Native C source SHA256:
920fe101b513446c4475155b1a4b01beb221c311af571cfd5fe8d22858ffc610.
Compiled helper SHA256:
490f30247f08ae1bc154714802ce2500f3de40df1075b3ee66affa5529374045.
Helper digest unchanged between the two campaigns.

## Paired measurement

32 alternating-order pairs of read and exact successor CAS operations
on independent disposable SWTPM instances. 128 timed operations total.
The same ordered digests, bounded history and durable commit routine are
used. After each pair, history bytes and NV digests match exactly.
No caching of mutable NV metadata or reference digest.

| Operation | CLI median ms | Native median ms | CLI p95 ms | Native p95 ms |
|---|---:|---:|---:|---:|
| Read | 10.864677 | 2.095333 | 10.991070 | 2.187500 |
| CAS | 36.793774 | 6.5472505 | 37.309967 | 6.643185 |

Median reduction: 80.7% read, 82.2% CAS (approximately 5.19x and
5.62x speedup). P95 uses the nearest-rank 31st of 32 observations.
One runner, small sample, tmpfs-backed test state; not a hardware,
disk durability, WAN or production throughput claim.

The native helper uses explicit swtpm TCTI, bounded input, password
authorization via stdin, ESAPI NV metadata and recomputed Name checks.
No provisioning, deletion or device fallback in the helper.
The existing CLI provisioning path remains explicit.
The native Python adapter reuses the prior exact-state anchor, including
lock, local history validation, post-extend digest comparison and
fsync/replace/fsync sequence. Tests include wrong secret, wrong metadata,
missing helper without fallback, reopen and refusal after uncertain
advancement. No claim of resistance to a malicious host, fully
authorized administrator, state rollback of the entire simulator, or
transport substitution. No physical TPM or production qualification.

The native adapter remains separate from the Alpha 15 CRL/runtime
adapter; its integration is not implied by the benchmark. Alpha 15
public release remains unchanged.
