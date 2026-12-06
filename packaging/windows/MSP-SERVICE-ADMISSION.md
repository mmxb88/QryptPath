# Windows MSP service — experimental admission record

## Independently executed native evidence (2026-12-06)

| Scope | Evidence |
| --- | --- |
| Windows LTS desktop and read-only TPM | [88/88 tests](https://github.com/mmxb88/QryptPath/actions/runs/47606981304); no accessible physical TPM |
| Native pipe access control | [Windows cross-SID qualification](https://github.com/mmxb88/QryptPath/actions/runs/47608584350); distinct standard accounts, exact protected DACL, extra instance and outsider denied |
| SQLCipher broker and audit dispatcher | [23/23](https://github.com/mmxb88/QryptPath/actions/runs/47608587430) |
| Configured frozen client/server | [20 operations, 40 audit events](https://github.com/mmxb88/QryptPath/actions/runs/47612590199); 7 expected denials, no unresolved intents, six private files preserved during uninstall |
| Coordinated offline recovery | [24/24 Windows and Linux](https://github.com/mmxb88/QryptPath/actions/runs/47613059429) |
| Administrative recovery CLI | [36/36 Windows and Linux](https://github.com/mmxb88/QryptPath/actions/runs/47613224567) |
| Frozen administration GUI | [22/22 and actual EXE recovery](https://github.com/mmxb88/QryptPath/actions/runs/47613575874) |
| Three-program V2 archive | [278 files, 42,687,193 bytes](https://github.com/mmxb88/QryptPath/actions/runs/47613764416); SHA-256 c5a3b36c9fafd52e249611303b2984db94a7933d67c8c392d9e8f35b542477d7 |
| Restored SCM service cutover | [31 operations, 62 audit events](https://github.com/mmxb88/QryptPath/actions/runs/47613887299); 3 cycles, 10 expected denials, zero unresolved intents, 6 original files unchanged |
| Dashboard and revision tracking | [18/18](https://github.com/mmxb88/QryptPath/actions/runs/47614227421); native Tk with simulated transport and actual local synthetic inventory comparisons |

| Frozen dashboard, history and export | [33 tests, 23 operations, 46 audit events](https://github.com/mmxb88/QryptPath/actions/runs/47614446764); 7 expected denials, zero unresolved intents, actual frozen client and server, six files preserved |

| Native 1 MiB transport | [10/10](https://github.com/mmxb88/QryptPath/actions/runs/47614817234); bidirectional maximum frame and blocked write cancellation under a standard account |
| Large inventory service | [42 operations, 84 audit events](https://github.com/mmxb88/QryptPath/actions/runs/47614949741); synthetic 100, 500 and 1000 assets; exact persisted reports after restart |
| Frozen full inventory lifecycle | [41 tests, 29 operations, 58 audit events](https://github.com/mmxb88/QryptPath/actions/runs/47615339477); actual CSV/JSON import, comparison and export, 7 expected denials, zero unresolved intents |

Each result applies only to its exact source, environment and scope. The V2 archive contains the separately qualified original client/server pair and admin executable; later cutover and dashboard work do not retroactively qualify its archive as a whole.

## Remaining admission gates

The transport is experimental: one authorized Windows client SID per endpoint, 1 MiB frames in the qualified capacity/lifecycle candidates (earlier V3 pair: 16 KiB), serial operations, no automatic mutation replay. Overlapped native I/O supports cancellation; a hard worst-case cancellation bound is not established. The service was registered and removed on disposable hosted runners, not customer machines. The application roles are separate from the Windows account admission policy; per-Windows-user audit attribution is not claimed.

Offline recovery requires exclusion of all writers, independent retention of three database keys and a distinct recovery key. Manual staging and cutover were exercised in a disposable lab; crash-safe automatic rollback and external freshness are not established. A valid older backup may be replayed. Runtime ACL admission, multi-identity support, representative larger inventories, failure injection during cutover, clean-machine installer qualification and signing remain open. Exported HTML is plaintext. Neither the synthetic-only flag nor the report label guarantees that supplied data are fictional.

No production approval, independent security audit, compliance certification, physical TPM qualification or change to the existing public release. Host or administrator compromise remains outside this evidence.

Founder: Maher Daoud-Brikci. MIT project code.
