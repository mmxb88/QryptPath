# R3.1b — Targeted reference-core and adversarial validation

Parent fddb3a929dcfaebc5caade1ffa8a20f3383ee238. Local Python 3.13.5, direct clone unavailable (DNS). Four exact Git blob matches: core.py c79b3876562b5eba1152ebb6a3c7fa6832b4a52b; __init__.py 2fa64171a4a0c03abb365233a1ef40e8c27ef5d4; scheduler.py 2cb5782e563ae73d6c571ec2265acbf7b8574bac; test_scheduler.py faaa362fcdf21ebcf6bd11afcf0292a5fff5f2dc.

Six existing scheduler methods pass with exact core (0.036 s). Expanded targeted suite: eight methods pass (0.228 s), including 150 existing seeded cases and 1000 additional seeded cases (299 feasible, 701 infeasible; distinct generated trials, not deduplicated input). Reversed input and dependency order; nonmutation; independent exhaustive oracle; 3000 budget-limited runs (1711 infeasible, 733 optimal, 556 search-limit) with incumbent checks. New test blob b539d4a14d67eabab23bdb105fadf95b5587f2d3. Local log SHA256 250d9ee94bd8ad651d3722f684e302040b0f36d9eb247ca91ca163825b216bd9. Durations are observations, not benchmarks.

No engine change, no full historical regression, no complete checkout, no production assurance. One resource pool; fixed task durations. Next full regression, then multi-resource model.
