# R5.43 — Paired sealed portfolio benchmark

Founder: Maher Daoud-Brikci. MIT for QryptPath code.

Parent fded7576a761aa6e9c213f190e1ee3f171008e58. R5.42 run 47542534907 passed 504 executed tests, with nine explicitly excluded PQC laboratory tests. This standalone benchmark compares the ordinary sealed portfolio and the encrypted sealed portfolio on synthetic identical inventories. One warmup per backend, five independent process repetitions per backend, alternating order; 32 writes and 32 corresponding reads, four assessments, reopen, final read, denied cross-tenant read and audit checkpoint per repetition. Reports per-operation median and nearest-rank p95, process CPU time, wall time, peak RSS and file size. No secrets or customer data in output. No production code modified.

The comparison measures whole implementation cost, not pure encryption overhead: encrypted implementation also checks cipher page integrity and the audit chain during transactions. RSS is process peak including interpreter and imports, not incremental allocation; small sample p95 for provisioning/login/reopen is only descriptive. Shared runner noise, synthetic bounded workload, one platform and no concurrency or long-duration throughput qualification. No SLA, performance optimization, production deployment or migration asserted. Qualification pending.
