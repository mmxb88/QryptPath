# R3.5b — Deterministic scheduling portfolio

Parent 63da372f2b49ac7dc0bf1881a25efb7277a358b6. Linux Python 3.13.5. Targeted 3/3 in 0.545 s; full regression 169/169 in 10.264 s. Log SHA-256 63be9b93f2a6519cbb904dea08e716c102d326e15644201efc6aa2ca0d95d8aa.

600 seeded generated fixed-action instances with two variable resource calendars, 2–6 tasks, precedence, durations and deadlines, compared against the small exact solver. Exact: 157 optimal, 443 infeasible. Baseline: 153 feasible, 305 heuristic-blocked, 142 proven infeasible. Portfolio: 156 feasible, 302 heuristic-blocked, 142 proven infeasible. Three rescued instances; 18 improved objectives; 153 portfolio objectives equal exact optimum. No loss of baseline feasibility. Of the 302 heuristic-blocked cases one is feasible by exact reference. Generated instances not deduplicated. No general statistical or speedup claim.

Joint synthetic stress fixture: 1000 tasks, 19000 edges, 8 resources, 365 periods; feasible makespan 21. Simple layered unit-duration graph, not representative of all dense workloads. Independent feasibility/objective checks in tests.

Refactor baseline to use a private priority parameter; public baseline rule unchanged. Five deterministic rules, baseline always first, best lexicographic objective and start tie-break retained. At most five passes, not a CPU/time budget. No optimality guarantee. No compatibility, policy or rollback integration into large-scale solver, no production readiness. Next: improve search and bounds, qualify calendar-heavy workloads, then integrate alternative and policy constraints.
