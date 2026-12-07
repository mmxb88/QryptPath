# Alpha 4.18 active audit benchmark — 2026-12-06 (Toronto)

PASS: all five sizes, 25 independent SQLCipher candidates, 125 timed observations, 25 durable intent/terminal pairs. Hosted Windows NTFS, CPython 3.14.10 x64, exact hash-pinned SQLCipher. All seven job steps succeeded.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Laboratory: ae5e51ee2693aab7b24428fd022c347095ec4698
- Workflow: d6c0f2263317cad6d2c33472fdcedd09dededcf7
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47731143031
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47731143031/job/146340546198
- UTC execution December 7, Toronto December 6.

Median milliseconds:

| Initial events | Verify | Intent commit | Pending receipt | Terminal commit | Reopen |
|---:|---:|---:|---:|---:|---:|
| 100 | 3.942 | 20.624 | 3.549 | 21.431 | 16.688 |
| 1000 | 14.164 | 36.683 | 14.008 | 30.727 | 36.776 |
| 10000 | 114.242 | 129.233 | 111.657 | 127.054 | 229.598 |
| 50000 | 555.601 | 560.668 | 544.532 | 554.226 | 1104.512 |
| 99998 | 1215.222 | 1093.778 | 1070.101 | 1097.625 | 2287.987 |

Actual final markers:
```
ACTIVE_AUDIT_BENCHMARK_ACCEPTED sizes=5 candidates=25 measurements=125 durable_write_pairs=25 capacity=100000 cleanup=true
ACTIVE_AUDIT_NATIVE_BENCHMARK_OK measurements=125 cleanup=true
```

Five independent candidates reached exactly 100000 events, refused an additional intent and retained verified heads. Final database size 15814656 bytes each. The fixture uses authenticated bulk construction, not measured per-event history ingestion. All actual timed writes use existing FULL synchronous DELETE-mode transactions, and predecessor/archive hashes were checked unchanged in each candidate. Maximum observed terminal commit 4990.613 ms. No latency SLA or throughput inference from five samples. No SCM/RPC end-to-end timing, concurrency/load, production hardware or physical power-loss measurement.

## Complete machine-readable observations from actual execution

```json
[
  {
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
        "max_ms": 32.01,
        "median_ms": 20.624,
        "samples_ms": [
          20.998,
          20.624,
          20.407,
          32.01,
          19.108
        ]
      },
      "pending_receipt": {
        "max_ms": 3.742,
        "median_ms": 3.549,
        "samples_ms": [
          3.694,
          3.487,
          3.549,
          3.742,
          3.343
        ]
      },
      "reopen": {
        "max_ms": 28.225,
        "median_ms": 16.688,
        "samples_ms": [
          16.092,
          17.515,
          16.688,
          28.225,
          15.893
        ]
      },
      "terminal_commit": {
        "max_ms": 25.263,
        "median_ms": 21.431,
        "samples_ms": [
          19.911,
          24.775,
          21.431,
          25.263,
          18.687
        ]
      },
      "verify": {
        "max_ms": 4.17,
        "median_ms": 3.942,
        "samples_ms": [
          4.149,
          3.942,
          3.942,
          4.17,
          3.548
        ]
      }
    }
  },
  {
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
        "max_ms": 38.628,
        "median_ms": 36.683,
        "samples_ms": [
          36.683,
          33.191,
          38.628,
          37.055,
          28.658
        ]
      },
      "pending_receipt": {
        "max_ms": 14.369,
        "median_ms": 14.008,
        "samples_ms": [
          13.679,
          14.008,
          13.143,
          14.232,
          14.369
        ]
      },
      "reopen": {
        "max_ms": 61.447,
        "median_ms": 36.776,
        "samples_ms": [
          36.198,
          35.329,
          61.447,
          39.518,
          36.776
        ]
      },
      "terminal_commit": {
        "max_ms": 39.043,
        "median_ms": 30.727,
        "samples_ms": [
          32.153,
          28.654,
          29.517,
          39.043,
          30.727
        ]
      },
      "verify": {
        "max_ms": 19.619,
        "median_ms": 14.164,
        "samples_ms": [
          19.619,
          13.995,
          13.552,
          14.925,
          14.164
        ]
      }
    }
  },
  {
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
        "max_ms": 150.443,
        "median_ms": 129.233,
        "samples_ms": [
          126.161,
          131.551,
          123.262,
          129.233,
          150.443
        ]
      },
      "pending_receipt": {
        "max_ms": 134.98,
        "median_ms": 111.657,
        "samples_ms": [
          109.607,
          111.657,
          108.734,
          134.98,
          118.183
        ]
      },
      "reopen": {
        "max_ms": 295.12,
        "median_ms": 229.598,
        "samples_ms": [
          240.739,
          229.598,
          228.894,
          226.398,
          295.12
        ]
      },
      "terminal_commit": {
        "max_ms": 417.042,
        "median_ms": 127.054,
        "samples_ms": [
          123.559,
          133.801,
          127.054,
          124.157,
          417.042
        ]
      },
      "verify": {
        "max_ms": 135.821,
        "median_ms": 114.242,
        "samples_ms": [
          118.409,
          114.242,
          110.872,
          111.428,
          135.821
        ]
      }
    }
  },
  {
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
        "max_ms": 584.169,
        "median_ms": 560.668,
        "samples_ms": [
          554.436,
          561.558,
          584.169,
          560.668,
          557.229
        ]
      },
      "pending_receipt": {
        "max_ms": 639.479,
        "median_ms": 544.532,
        "samples_ms": [
          544.532,
          547.914,
          639.479,
          541.344,
          541.39
        ]
      },
      "reopen": {
        "max_ms": 1268.744,
        "median_ms": 1104.512,
        "samples_ms": [
          1104.512,
          1100.65,
          1268.744,
          1105.524,
          1094.402
        ]
      },
      "terminal_commit": {
        "max_ms": 699.099,
        "median_ms": 554.226,
        "samples_ms": [
          562.63,
          551.176,
          699.099,
          551.547,
          554.226
        ]
      },
      "verify": {
        "max_ms": 604.199,
        "median_ms": 555.601,
        "samples_ms": [
          567.755,
          552.575,
          555.601,
          604.199,
          549.655
        ]
      }
    }
  },
  {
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
        "max_ms": 1100.727,
        "median_ms": 1093.778,
        "samples_ms": [
          1094.876,
          1100.727,
          1090.472,
          1072.56,
          1093.778
        ]
      },
      "pending_receipt": {
        "max_ms": 1072.002,
        "median_ms": 1070.101,
        "samples_ms": [
          1072.002,
          1054.801,
          1070.101,
          1064.987,
          1070.984
        ]
      },
      "reopen": {
        "max_ms": 2301.825,
        "median_ms": 2287.987,
        "samples_ms": [
          2292.985,
          2285.561,
          2301.825,
          2264.065,
          2287.987
        ]
      },
      "terminal_commit": {
        "max_ms": 4990.613,
        "median_ms": 1097.625,
        "samples_ms": [
          1090.826,
          4990.613,
          1085.435,
          1118.746,
          1097.625
        ]
      },
      "verify": {
        "max_ms": 1225.1,
        "median_ms": 1215.222,
        "samples_ms": [
          1212.96,
          1225.1,
          1215.222,
          1211.57,
          1222.626
        ]
      }
    }
  }
]
```

Next: preserve full authentication, separate external checkpoint policy from performance optimization, and evaluate a bounded authenticated state strategy without silently weakening tamper detection.
