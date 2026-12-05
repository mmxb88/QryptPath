# R3.3 — Bounded synthetic alternative selection

Parent 74e9cbe9aca42825fb74262e2e0fbdb121e474f9. All 29 scoped historical Python/JSON files matched the R3.2 reference Git blob manifest before local execution. Python 3.13.5, isolated Linux environment. Complete regression: 113 methods passed, 0 failures/errors, 0.667 s. Log SHA-256 d26fcbc535910bf25799ebefca0a023028f521ec48b24598bc43a90e8cf0995f. Source blob ca0cce23955d1c93d363e80b53f64ce40f6c94c6; test blob bcf78f3c9dd801728eaf8a7a9b458e862f62329e.

600 seeded generated trials checked by independent exhaustive enumeration and single-choice parity with R3.2; 1,800 budget-limited search trials. Generated trials are not deduplicated. Six added test methods. No engine files changed.

Model: choose exactly one of up to four caller-supplied alternatives per mandatory task (eight tasks maximum). Fixed DAG, deadline, resource calendars and cost cap. Lexicographic objective is maximum nonnegative completion-plus-offset margin, then makespan, then total cost, then option identifiers and starts. Global work limit counts each alternative combination plus inner search nodes; not a CPU/time limit. Search-limit is not infeasibility or optimality. No compatibility checks, approval, real-world cryptographic assurance or production readiness. Next: explicit compatibility constraints and separately scoped adversarial validation.
