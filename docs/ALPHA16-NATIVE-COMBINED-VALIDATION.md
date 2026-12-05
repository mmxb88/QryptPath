# R8.7 — Native protected NV combined security

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact candidate e0a886598ed4f4ef1c9c043db27bc4b80c853c08.
[Qualification](https://github.com/mmxb88/QryptPath/actions/runs/47583898648),
job 145874364091. All recorded test steps successful: retained R7.6
9/9 in 13.541 s; native combined R8.7 10/10 in 13.960 s.
No failures or skips. Nine corresponding profile cases and one
new interruption scenario; 80 Alpha 16 profile checks including
70 previously qualified in R8.6b, not a single 80-test campaign.
The nine R7.6 repetitions are not added to this count.

Fedora 44, Python 3.12.16, OpenSSL 3.5.9, SWTPM 0.10.2,
SQLCipher 4.20.0 community. Image SHA256
28304c8b2cb97b64f663065e8365df7cf55511e24c73cccbbe2bc6f573d4ffc5.
Previously qualified native binaries reproduced:
- libqp_pinned_crl_transport.so: 36d1f40cd24354038c7cdcc723c88edd17f3087911e0b5968293ab0602a815d9
- qp-native-nv: 490f30247f08ae1bc154714802ce2500f3de40df1075b3ee66affa5529374045

Read-only source and container, no network, no physical TPM device
nodes. Orchestrator retains only CHOWN, SETUID, SETGID, DAC_OVERRIDE,
FOWNER and KILL capabilities for the synthetic four-UID setup.
Service 65534, witness authority 65533, backup operator 65532,
external authority 65530; reserved denied user 65531.
Distinct simulated NV indices and separate generated owner/index
credentials for each CRL registry. Witness/external workers verify
that the other worker's private state and index secret are inaccessible.

| Scenario | External state transitions | Outcome |
|---|---:|---|
| Authority unavailable | 0 | unchanged |
| Interrupted native NV rotation | 0 | unchanged |
| Lost CAS acknowledgment | 1 | reopen denied |
| Pending transaction replay | 1 | reopen denied |
| Portfolio replay | 2 | reopen denied |
| Backup policy revocation replay | 6 | denied |
| Complete encrypted roundtrip | 8 | byte-identical restored database |
| CRL + registry + history replay | 0 | unchanged |
| Revoked TLS certificate | 0 | unchanged |
| Simulator unavailable | 0 | unchanged |

The new interruption test performs actual native NV extension during
signed CRL rotation, injects a local history commit failure, confirms
the local CRL registry and history remain unchanged while NV advances,
then checks the complete service refuses mutation with no data output.
No automatic recovery. The positive roundtrip records portfolio
counter 2 and backup-policy counter 6; no runtime authorization.

Limits: native authenticated NV anchors the CRL registry only, not
every application transaction. No physical TPM, manufacturer trust,
fresh PCR-based runtime admission, real power loss, complete simulator
rollback resistance, malicious host resistance, independent audit or
production qualification. Test timings are not a controlled end-to-end
performance benchmark. The source comparison against R8.6b showed
five additions and zero changes/deletions. Alpha 15 public release
remains intact.
