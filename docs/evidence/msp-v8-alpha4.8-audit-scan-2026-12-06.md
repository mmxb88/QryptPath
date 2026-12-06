# Alpha 4.8 native SQLCipher audit scan benchmark — 2026-12-06

PASS for synthetic native Windows NTFS scan benchmark.
- Base: ceb4df085d28572859039fb3003364a175bd8a97
- Laboratory: 87ac4e89a15e17cf57521281d57e5de282bac66c
- Workflow: a500330b46b63215f06c97282e35751c851b0697
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47701133083
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47701133083/job/146245227739
- All seven job steps succeeded; CPython 3.14.10 x64, hash-pinned SQLCipher wheel.

## Original measurements
All values in milliseconds, five samples per operation at each size.

| Initial events | Verify samples | Pending receipt samples | Database bytes after two appends |
|---:|---|---|---:|
|100|1.385,1.240,1.068,1.048,1.102|1.234,1.086,1.108,1.050,1.125|28672|
|1000|11.907,7.173,7.070,9.217,7.036|7.371,7.010,7.233,7.091,7.122|172032|
|10000|68.718,68.130,68.863,67.563,67.636|67.157,67.864,67.313,68.198,68.408|1589248|
|50000|344.553,335.740,341.711,336.154,340.068|340.235,336.588,338.387,342.716,359.340|7909376|
|99998|669.385,670.026,680.323,688.532,668.297|680.606,668.569,676.054,674.239,670.067|15806464|

Verified markers:
```
AUDIT_SCAN_BENCHMARK_ACCEPTED sizes=5 samples_per_scan=5 capacity=100000 synthetic=true
AUDIT_SCAN_NATIVE_RUN_ACCEPTED measurements=50 cleanup=true
```

Median complete scan at 99,998 events: 670.026 ms. Median pending-intent scan at 99,999 events: 674.239 ms. Final authenticated scan at 100,000 events succeeded but was not separately timed. The fixture was bulk-created using the actual audit MAC algorithm; it did not benchmark per-operation fsync or full RPC latency. Results are from one hosted runner and five repeated measurements per condition, not a production SLA or worst-case bound. No weakened verification, no executable rebuild. Cleanup succeeded; nonfatal Node punycode warning.

## Capacity hazard and next gate

The journal currently admits an intent at sequence 100,000 if it previously contains 99,999 events, leaving no room for the corresponding terminal event. Even ordinary paired traffic reaches a hard stop at 100,000. Before upgrade admission, reserve terminal capacity when admitting intents and refuse any operation that cannot be durably audited. Preserve existing unresolved records without inventing a terminal state; design an authenticated archival/rotation policy separately. Do not silently discard history or relax full-chain verification. At the current measured scale, retain the complete scan until a validated optimization is justified.
