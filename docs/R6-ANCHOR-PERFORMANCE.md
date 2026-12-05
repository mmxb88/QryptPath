# R6.5 — Authority profile performance

Founder: Maher Daoud-Brikci. MIT. Base: R6.4, 80a0c984ab3e1a2bc0f12a8109fc2ac6a2385246.

This measurement compares three existing profiles without changing any functional code: R6.1 authenticated local WitnessStore; R6.3 full-state anchored store with a separate local authenticated WitnessStore adapter; and R6.4 full-state anchored store with actual mutually authenticated TLS 1.3 loopback. All profiles use the same 20 reads and 20 exact CAS transitions per fresh process, with either 2 or 64 configured scopes. Five repetitions per profile and scope count, alternating profile order, yield 30 independent process runs, 1,200 timed operations and 600 committed transitions. Each final scope receipt and global counter is verified. TLS profile uses 80 timed authenticated connections per process; admission and final verification are excluded from timed operations.

Report medians of run medians, medians of run nearest-rank p95, process CPU and wall time for timed operations, process peak RSS (including initialization and verification), and storage bytes of the actual state/anchor database pair. TLS peer runs in a thread in the same process, so process CPU/RSS include both sides, not independent server resource consumption. Certificate creation is outside the timed workload; no WAN or cross-host measurements. All data fictional. The plain baseline is weaker than anchored profiles; comparison measures the price of extra assurance, not an equivalent-security optimization. No guard removal, caching, batching, connection reuse or deployment. No physical anti-rollback or production throughput claim. Results verified below.


## Recorded R6.5 and R6.5b evidence

R6.5 exact benchmark commit f6c8f1536775270c073727d06f3c9b2878aa3db8:
https://github.com/mmxb88/QryptPath/actions/runs/47556210020
30 processes, 1200 operations, 600 committed transitions. For 64 scopes,
median read/advance latency (ms): plain 0.473282/0.822661; local anchor
0.713767/2.135829; TLS 43.132775/129.8920915.

R6.5b exact candidate 39beadcda93bb4e4156ee1b5b2795ff392dab57d:
https://github.com/mmxb88/QryptPath/actions/runs/47556598270
23/23 TLS and anchor regression tests, 0.835 s, no skips. Paired benchmark
12 processes, 480 operations, 240 transitions, three repetitions per
profile/scope count. Only functional change: TCP_NODELAY on both peers,
before TLS handshake. No authentication, pin, CAS, read-back or durability
checks removed.

| Scopes | Profile | Median read ms | Median CAS ms | p95 read ms | p95 CAS ms | CPU ms | Wall ms | RSS KiB | Bytes |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
|2|base|43.265315|131.210319|44.154186|132.559225|276.685268|3494.784747|34812|24576|
|2|candidate|2.457257|7.888502|2.547226|8.268059|208.14825|208.047171|34628|24576|
|64|base|43.867761|132.333749|44.212281|133.188069|307.192024|3527.76579|34636|49152|
|64|candidate|2.8467125|8.6290805|3.087178|9.033265|231.253876|231.215632|34824|49152|

For 64 scopes, median read and CAS latency decreased approximately 93.5%,
wall time decreased 93.4% and CPU decreased 24.7%; peak RSS increased
approximately 0.54%. These are loopback measurements on the same runner,
not WAN, independent-host or production throughput guarantees.
