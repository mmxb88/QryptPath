# Alpha 18 — consolidated experimental qualification

Maher Daoud-Brikci — MIT. 1684 passed / 1698 scheduled profile/platform executions, 14 expected skips, zero failures/errors, eight successful jobs. Counts are executions rather than distinct tests.
[Global campaign](https://github.com/mmxb88/QryptPath/actions/runs/47595726144).
Exact tested source: b245f80945a6de94169a22acabb125f4734b534c.
Workflow commit: b72ad0e66172211c80b88f5f1751af7f6f341e05.

| Profile | Passed | Scheduled |
| --- | ---: | ---: |
| Historical baseline | 496 | 510 |
| SQLCipher 4.20.0 | 83 | 83 |
| Separate UID historical | 52 | 52 |
| Portable Linux, Windows, macOS | 681 | 681 |
| POSIX Linux and macOS | 64 | 64 |
| Native experimental | 296 | 296 |
| Windows TPM synthetic | 12 | 12 |
| Total | 1684 | 1698 |

Native job 145912134186: 37 retained separate-UID encrypted cases and 8 new same-UID cases; 170 retained PQ/TPM cases and 81 new independent freshness cases (57 comparison/signature/persistence, 12 anchored reader, 12 coordinated recovery). All completed with OK; new portfolio cases 1.683 seconds, 57 cases 0.159 seconds, anchored 0.642 seconds, coordinated 0.658 seconds. Native NV binary SHA256 reproduced: 490f30247f08ae1bc154714802ce2500f3de40df1075b3ee66affa5529374045.

Against Alpha 17 release, exact tested source adds 17 files with no prior file modified or deleted; the global workflow is one additional file. No historical engine changes. See [scope and limits](ALPHA18-FRESHNESS-SCOPE.md). The new same-UID adapter does not establish independent process isolation, does not recover interrupted application CAS/SQLCipher mutations, and does not prevent complete simulator and authority rollback. No physical TPM, production certification, real power-loss qualification, independently trusted manufacturer provenance or audit. Publication requires archive preflight and separate release verification.
