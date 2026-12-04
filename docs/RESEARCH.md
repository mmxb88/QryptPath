# Research protocol: evidence-aware robust post-quantum migration

## Problem and prior work
The NSA advisory of 2026-12-02 addresses national security systems; Canadian government milestones and NIST transition policies have distinct applicability. Standards do not establish a date for a cryptographically relevant quantum computer (CRQC). Cryptographic inventory (IBM CBOM, CycloneDX), crypto agility and dependency scheduling already exist; the proposed contribution is the testable combination of uncertainty-aware evidence and resource-constrained, verification-gated planning for MSP estates. No novelty or patentability claim is established.

## Model
For a cryptographic use i, C_i is the confidentiality horizon, M_i the time to completion including prerequisites, Q the CRQC horizon. The Mosca margin C_i + M_i - Q > 0 flags potential timing exposure, not a probability of compromise. With Q in [q_min,q_max], interval is [C_i+M_i-q_max,C_i+M_i-q_min]. Signatures require a distinct integrity/trust-lifetime model. Symmetric primitives and hybrid protocols require separate role-aware policy checks. Reported algorithm support is not observed use or implementation validation.

Graph G=(V,E): vertices are cryptographic uses and migration tasks; edge u->v means u precedes v. For a DAG, earliest finish EF(v)=duration(v)+max EF(u), empty max=0. This is a lower bound with infinite resources. The prototype rejects cycles rather than claiming a feasible plan. Future strongly connected components need coordinated migration or explicit incompatibility.

Research optimizer: choose approved alternative a per task, start time s, completion f. Hard constraints: precedence, resource capacity per window, compatibility at every intermediate state, tenant boundary, rollback availability, policy deadlines. Minimize vector of worst-case confidentiality exposure over scenarios, service disruption, and cost; use Pareto frontier or lexicographic order, no hidden weights. Return infeasibility if constraints conflict. Do not invent CRQC probability distribution; sensitivity analysis across explicit scenarios. Evidence states: reported, observed, corroborated, conflicting, expired, unknown. Absence of evidence is not evidence of absence. Any missing safety precondition blocks change. Production actions not in scope.

## Falsifiable hypotheses and experimental protocol
H1: typed multi-source evidence improves recall without materially reducing precision over single-source collectors. H2: dependency-aware planning reduces hard-constraint violations and worst-case timing exposure compared with urgency-only greedy baseline. H3: explicit downgrade and trust-path verification catches more unsafe migrations than algorithm-name classification. H4: unknown evidence prevents false assurances under deliberately incomplete inventories. These are hypotheses, not results.

Build seeded synthetic estates (small exact oracle, medium and large) and separately authorized lab environments. Include TLS, SSH, CA chains, backup key wrapping, VPN, code signing, unsupported appliances, contradictory observations and missing telemetry. Ground truth must be independent of the collector. Separate tuning/test estates by topology; preregister scenarios, seeds, metrics and exclusion criteria. Compare with baseline scanners and planning algorithms on identical ground truth. Report precision, recall, unknown rate, false-safe rate, hard-constraint violations, worst-case margin, runtime, peak RSS, missed deadlines, p95 disruption and rollback success. Report denominators, confidence intervals (cluster bootstrap per estate when appropriate), paired effects and all failures. Stress tests: malformed input, cycles, stale/conflicting evidence, tenant crossover, downgrade, process interruption. Proposed acceptance: zero hard violations on tested instances, zero false-safe labels on unknown cases, exact agreement with oracle on small cases; thresholds for discovery recall and performance must be preregistered after pilot. No benchmark or security guarantee is established by R0.

## Primary references
- NSA, advisory release, 2026-12-02: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- NIST IR 8547 final, 2026-10-27: https://csrc.nist.gov/pubs/ir/8547/final
- NIST PQC project and FIPS 203/204/205: https://csrc.nist.gov/Projects/Post-Quantum-Cryptography
- NCCoE migration: https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc
- Canadian Cyber Centre roadmap ITSM.40.001: https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001
- G7 preparation: https://www.cyber.gc.ca/en/news-events/g7-cybersecurity-working-group-statement-preparing-post-quantum-cryptography-migration
- CycloneDX specification: https://ecma-tc54.github.io/ECMA-424/
- IBM CBOM: https://github.com/IBM/CBOM
- Mosca timing framework, contemporary review: https://www.frontiersin.org/journals/computer-science/articles/10.3389/fcomp.2026.1914634/full
- OpenSSL 3.5 protocol configuration: https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/
- Microsoft Windows TLS roadmap: https://techcommunity.microsoft.com/blog/microsoft-security-blog/preparing-for-a-post-quantum-future-with-tls-in-windows/4572619
