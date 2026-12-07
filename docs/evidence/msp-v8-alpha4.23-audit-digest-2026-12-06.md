# Alpha 4.23 active audit digest optimization — 2026-12-06 (Toronto)

PASS for byte-compatible active audit digest fast path, native regression and same-run A/B benchmark.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Digest: 7df9259add4097427b0d283d617e8f841509d0d5
- Integration: 33b1afb5e00a8632bd37127475ce5a1731fbeff4
- Laboratory: a6901dfbf2b28f8448a32ee5ca2491480d2c89e2
- Workflow: aa00583f1482feda6addfe16b49cb227f48625e3
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47741002166
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47741002166/job/146371930201
- All seven job steps succeeded. CPython 3.14.10 x64, hash-pinned SQLCipher on hosted Windows NTFS. UTC December 7, Toronto December 6.

Actual markers:
```
Ran 14 tests in 3.668s
Ran 11 tests in 8.848s
ACTIVE_DIGEST_PARITY_OK cases=20006
ACTIVE_DIGEST_COMPATIBILITY_OK legacy_rows=16 candidate_rows=2 older_tamper_refused=true
Ran 2 tests in 0.851s
ACTIVE_DIGEST_AB_OK sizes=5 measurements=250 candidates=50 parity=20006 cleanup=true
ACTIVE_DIGEST_NATIVE_ACCEPTED regression_tests=27 parity_cases=20006 measurements=250 cleanup=true
```

Reference uses original digest on the current active class (not a complete separate historical build), candidate uses optimized digest. Both retain full authenticated scanning, authority checks and FULL synchronous DELETE-mode commits. Same runner, alternating measurement order, five independent candidates per role and size. Negative reductions indicate observed regression.

| Initial events | Operation | Reference median ms | Candidate median ms | Reduction |
|---:|---|---:|---:|---:|
| 100 | intent_commit | 24.044 | 24.527 | -2.01% |
| 100 | pending_receipt | 2.708 | 2.417 | 10.75% |
| 100 | reopen | 10.319 | 10.476 | -1.52% |
| 100 | terminal_commit | 21.687 | 24.965 | -15.12% |
| 100 | verify | 2.824 | 2.606 | 7.72% |
| 1000 | intent_commit | 31.228 | 26.747 | 14.35% |
| 1000 | pending_receipt | 7.410 | 6.347 | 14.35% |
| 1000 | reopen | 20.487 | 18.696 | 8.74% |
| 1000 | terminal_commit | 30.824 | 26.601 | 13.70% |
| 1000 | verify | 7.967 | 6.931 | 13.00% |
| 10000 | intent_commit | 79.982 | 64.976 | 18.76% |
| 10000 | pending_receipt | 57.539 | 43.004 | 25.26% |
| 10000 | reopen | 125.754 | 98.976 | 21.29% |
| 10000 | terminal_commit | 83.434 | 63.344 | 24.08% |
| 10000 | verify | 61.678 | 49.819 | 19.23% |
| 50000 | intent_commit | 303.149 | 233.940 | 22.83% |
| 50000 | pending_receipt | 278.774 | 218.182 | 21.74% |
| 50000 | reopen | 597.147 | 467.825 | 21.66% |
| 50000 | terminal_commit | 306.498 | 237.344 | 22.56% |
| 50000 | verify | 306.676 | 248.576 | 18.95% |
| 99998 | intent_commit | 598.528 | 445.999 | 25.48% |
| 99998 | pending_receipt | 550.158 | 426.815 | 22.42% |
| 99998 | reopen | 1194.547 | 946.361 | 20.78% |
| 99998 | terminal_commit | 571.225 | 448.375 | 21.51% |
| 99998 | verify | 637.236 | 511.546 | 19.72% |

At 100 events, intent and terminal commit and reopen medians were slightly or materially worse; do not claim universal improvement. At 99998 events all five median operations improved. Ten candidates reached 100000 events and refused additional intent. Prior Alpha 4.18 raw measurements remain an independent historical reference, not a controlled direct comparison across runners. No latency SLA, production throughput, actual power-loss claim, new binary or deployment. Full scans remain O(n); repeated append cost remains quadratic over growth. Original canonical JSON fallback preserves atypical input encoding. No caching or weakening of integrity checks.

## Complete actual measurements

```json
[
  {
    "role": "reference",
    "database_bytes": [
      36864,
      36864,
      36864,
      36864,
      36864
    ],
    "events": 100,
    "final_events": 102,
    "timings": {
      "intent_commit": {
        "max_ms": 40.055,
        "median_ms": 24.044,
        "samples_ms": [
          21.419,
          40.055,
          22.546,
          25.838,
          24.044
        ]
      },
      "pending_receipt": {
        "max_ms": 3.367,
        "median_ms": 2.708,
        "samples_ms": [
          2.987,
          2.708,
          2.481,
          3.367,
          2.542
        ]
      },
      "reopen": {
        "max_ms": 11.194,
        "median_ms": 10.319,
        "samples_ms": [
          10.319,
          11.121,
          10.14,
          11.194,
          10.259
        ]
      },
      "terminal_commit": {
        "max_ms": 23.067,
        "median_ms": 21.687,
        "samples_ms": [
          21.687,
          20.664,
          20.783,
          23.067,
          22.192
        ]
      },
      "verify": {
        "max_ms": 2.935,
        "median_ms": 2.824,
        "samples_ms": [
          2.935,
          2.824,
          2.66,
          2.735,
          2.833
        ]
      }
    }
  },
  {
    "role": "candidate",
    "database_bytes": [
      36864,
      36864,
      36864,
      36864,
      36864
    ],
    "events": 100,
    "final_events": 102,
    "timings": {
      "intent_commit": {
        "max_ms": 36.197,
        "median_ms": 24.527,
        "samples_ms": [
          36.197,
          21.465,
          32.389,
          24.527,
          23.419
        ]
      },
      "pending_receipt": {
        "max_ms": 5.64,
        "median_ms": 2.417,
        "samples_ms": [
          2.358,
          2.416,
          5.64,
          2.542,
          2.417
        ]
      },
      "reopen": {
        "max_ms": 10.801,
        "median_ms": 10.476,
        "samples_ms": [
          10.047,
          10.595,
          10.476,
          10.801,
          9.999
        ]
      },
      "terminal_commit": {
        "max_ms": 31.359,
        "median_ms": 24.965,
        "samples_ms": [
          28.68,
          22.258,
          31.359,
          24.965,
          21.451
        ]
      },
      "verify": {
        "max_ms": 3.729,
        "median_ms": 2.606,
        "samples_ms": [
          2.556,
          2.504,
          3.729,
          2.662,
          2.606
        ]
      }
    }
  },
  {
    "role": "candidate",
    "database_bytes": [
      180224,
      180224,
      180224,
      180224,
      180224
    ],
    "events": 1000,
    "final_events": 1002,
    "timings": {
      "intent_commit": {
        "max_ms": 27.988,
        "median_ms": 26.747,
        "samples_ms": [
          27.908,
          26.646,
          26.447,
          27.988,
          26.747
        ]
      },
      "pending_receipt": {
        "max_ms": 6.783,
        "median_ms": 6.347,
        "samples_ms": [
          6.326,
          6.6,
          6.783,
          6.312,
          6.347
        ]
      },
      "reopen": {
        "max_ms": 19.697,
        "median_ms": 18.696,
        "samples_ms": [
          18.821,
          19.697,
          18.696,
          18.481,
          18.178
        ]
      },
      "terminal_commit": {
        "max_ms": 39.463,
        "median_ms": 26.601,
        "samples_ms": [
          25.097,
          26.601,
          39.463,
          32.158,
          26.337
        ]
      },
      "verify": {
        "max_ms": 7.021,
        "median_ms": 6.931,
        "samples_ms": [
          7.021,
          6.905,
          6.931,
          6.975,
          6.86
        ]
      }
    }
  },
  {
    "role": "reference",
    "database_bytes": [
      180224,
      180224,
      180224,
      180224,
      180224
    ],
    "events": 1000,
    "final_events": 1002,
    "timings": {
      "intent_commit": {
        "max_ms": 39.612,
        "median_ms": 31.228,
        "samples_ms": [
          29.734,
          26.777,
          31.228,
          34.307,
          39.612
        ]
      },
      "pending_receipt": {
        "max_ms": 7.822,
        "median_ms": 7.41,
        "samples_ms": [
          7.822,
          7.251,
          7.293,
          7.529,
          7.41
        ]
      },
      "reopen": {
        "max_ms": 22.16,
        "median_ms": 20.487,
        "samples_ms": [
          22.16,
          21.376,
          20.365,
          20.487,
          19.855
        ]
      },
      "terminal_commit": {
        "max_ms": 36.76,
        "median_ms": 30.824,
        "samples_ms": [
          30.824,
          30.351,
          27.544,
          34.44,
          36.76
        ]
      },
      "verify": {
        "max_ms": 9.283,
        "median_ms": 7.967,
        "samples_ms": [
          9.283,
          7.967,
          7.795,
          7.794,
          7.996
        ]
      }
    }
  },
  {
    "role": "reference",
    "database_bytes": [
      1597440,
      1597440,
      1597440,
      1597440,
      1597440
    ],
    "events": 10000,
    "final_events": 10002,
    "timings": {
      "intent_commit": {
        "max_ms": 94.148,
        "median_ms": 79.982,
        "samples_ms": [
          78.673,
          81.798,
          79.982,
          94.148,
          75.857
        ]
      },
      "pending_receipt": {
        "max_ms": 58.544,
        "median_ms": 57.539,
        "samples_ms": [
          57.539,
          58.156,
          58.544,
          57.471,
          55.483
        ]
      },
      "reopen": {
        "max_ms": 126.779,
        "median_ms": 125.754,
        "samples_ms": [
          125.754,
          126.562,
          122.824,
          126.779,
          122.922
        ]
      },
      "terminal_commit": {
        "max_ms": 87.758,
        "median_ms": 83.434,
        "samples_ms": [
          87.758,
          87.67,
          83.434,
          82.21,
          77.665
        ]
      },
      "verify": {
        "max_ms": 64.051,
        "median_ms": 61.678,
        "samples_ms": [
          61.466,
          63.044,
          61.678,
          61.212,
          64.051
        ]
      }
    }
  },
  {
    "role": "candidate",
    "database_bytes": [
      1597440,
      1597440,
      1597440,
      1597440,
      1597440
    ],
    "events": 10000,
    "final_events": 10002,
    "timings": {
      "intent_commit": {
        "max_ms": 74.404,
        "median_ms": 64.976,
        "samples_ms": [
          64.976,
          62.485,
          74.404,
          63.705,
          66.557
        ]
      },
      "pending_receipt": {
        "max_ms": 43.824,
        "median_ms": 43.004,
        "samples_ms": [
          43.758,
          42.309,
          43.004,
          43.824,
          42.929
        ]
      },
      "reopen": {
        "max_ms": 101.399,
        "median_ms": 98.976,
        "samples_ms": [
          98.043,
          99.47,
          101.399,
          98.976,
          96.568
        ]
      },
      "terminal_commit": {
        "max_ms": 67.355,
        "median_ms": 63.344,
        "samples_ms": [
          63.344,
          67.355,
          65.953,
          62.89,
          63.27
        ]
      },
      "verify": {
        "max_ms": 50.502,
        "median_ms": 49.819,
        "samples_ms": [
          50.502,
          49.819,
          49.348,
          50.437,
          48.584
        ]
      }
    }
  },
  {
    "role": "candidate",
    "database_bytes": [
      7917568,
      7917568,
      7917568,
      7917568,
      7917568
    ],
    "events": 50000,
    "final_events": 50002,
    "timings": {
      "intent_commit": {
        "max_ms": 250.676,
        "median_ms": 233.94,
        "samples_ms": [
          228.391,
          233.94,
          232.483,
          238.302,
          250.676
        ]
      },
      "pending_receipt": {
        "max_ms": 222.32,
        "median_ms": 218.182,
        "samples_ms": [
          213.146,
          215.006,
          218.182,
          222.32,
          221.621
        ]
      },
      "reopen": {
        "max_ms": 472.776,
        "median_ms": 467.825,
        "samples_ms": [
          456.016,
          467.159,
          467.825,
          471.949,
          472.776
        ]
      },
      "terminal_commit": {
        "max_ms": 242.882,
        "median_ms": 237.344,
        "samples_ms": [
          230.101,
          235.723,
          242.882,
          237.344,
          239.43
        ]
      },
      "verify": {
        "max_ms": 251.613,
        "median_ms": 248.576,
        "samples_ms": [
          240.028,
          248.576,
          246.115,
          249.74,
          251.613
        ]
      }
    }
  },
  {
    "role": "reference",
    "database_bytes": [
      7917568,
      7917568,
      7917568,
      7917568,
      7917568
    ],
    "events": 50000,
    "final_events": 50002,
    "timings": {
      "intent_commit": {
        "max_ms": 307.87,
        "median_ms": 303.149,
        "samples_ms": [
          302.516,
          300.925,
          303.812,
          307.87,
          303.149
        ]
      },
      "pending_receipt": {
        "max_ms": 286.438,
        "median_ms": 278.774,
        "samples_ms": [
          278.774,
          280.653,
          274.21,
          286.438,
          276.394
        ]
      },
      "reopen": {
        "max_ms": 601.167,
        "median_ms": 597.147,
        "samples_ms": [
          600.124,
          597.147,
          591.459,
          601.167,
          596.774
        ]
      },
      "terminal_commit": {
        "max_ms": 319.126,
        "median_ms": 306.498,
        "samples_ms": [
          309.749,
          297.419,
          306.498,
          319.126,
          304.521
        ]
      },
      "verify": {
        "max_ms": 310.399,
        "median_ms": 306.676,
        "samples_ms": [
          310.399,
          310.371,
          304.582,
          304.685,
          306.676
        ]
      }
    }
  },
  {
    "role": "reference",
    "database_bytes": [
      15814656,
      15814656,
      15814656,
      15814656,
      15814656
    ],
    "events": 99998,
    "final_events": 100000,
    "timings": {
      "intent_commit": {
        "max_ms": 617.175,
        "median_ms": 598.528,
        "samples_ms": [
          563.787,
          617.175,
          607.232,
          598.528,
          560.337
        ]
      },
      "pending_receipt": {
        "max_ms": 553.882,
        "median_ms": 550.158,
        "samples_ms": [
          549.536,
          552.911,
          550.158,
          548.493,
          553.882
        ]
      },
      "reopen": {
        "max_ms": 1199.988,
        "median_ms": 1194.547,
        "samples_ms": [
          1199.988,
          1197.151,
          1186.172,
          1188.361,
          1194.547
        ]
      },
      "terminal_commit": {
        "max_ms": 588.345,
        "median_ms": 571.225,
        "samples_ms": [
          567.496,
          571.225,
          572.399,
          571.11,
          588.345
        ]
      },
      "verify": {
        "max_ms": 689.788,
        "median_ms": 637.236,
        "samples_ms": [
          634.875,
          637.113,
          637.236,
          689.788,
          640.131
        ]
      }
    }
  },
  {
    "role": "candidate",
    "database_bytes": [
      15814656,
      15814656,
      15814656,
      15814656,
      15814656
    ],
    "events": 99998,
    "final_events": 100000,
    "timings": {
      "intent_commit": {
        "max_ms": 657.435,
        "median_ms": 445.999,
        "samples_ms": [
          442.514,
          438.015,
          445.999,
          657.435,
          482.096
        ]
      },
      "pending_receipt": {
        "max_ms": 440.444,
        "median_ms": 426.815,
        "samples_ms": [
          435.835,
          426.815,
          421.883,
          423.45,
          440.444
        ]
      },
      "reopen": {
        "max_ms": 965.06,
        "median_ms": 946.361,
        "samples_ms": [
          965.06,
          946.361,
          930.825,
          946.109,
          962.353
        ]
      },
      "terminal_commit": {
        "max_ms": 637.376,
        "median_ms": 448.375,
        "samples_ms": [
          441.942,
          446.568,
          449.673,
          637.376,
          448.375
        ]
      },
      "verify": {
        "max_ms": 577.396,
        "median_ms": 511.546,
        "samples_ms": [
          497.93,
          506.986,
          511.546,
          577.396,
          537.983
        ]
      }
    }
  }
]
```

Next: active-segment archive qualification and bounded operational rotation, rather than weakening full authentication or pursuing unsafe cache shortcuts.
