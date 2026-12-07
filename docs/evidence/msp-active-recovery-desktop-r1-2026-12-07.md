# Active portfolio recovery desktop — verified result, 2026-12-07

PASS [run 47879453077](https://github.com/mmxb88/QryptPath/actions/runs/47879453077), [job 146839936355](https://github.com/mmxb88/QryptPath/actions/runs/47879453077/job/146839936355), exact candidate 9b71ced00237fbaabd0c48ef0a15b945239b1d7c. Retrieved logs: three tests passed in 5.485 seconds.

```
ACTIVE_RECOVERY_GUI_OK snapshots=3 native_tk=true service_started=false
```

Actual Tk widgets invoked the administrative adapter and real SQLCipher backup and restore, including a new DPAPI envelope, confirmation refusal, invalid path refusal and existing destination preservation.

Next candidate: unified first-run provisioning, generating three independent DPAPI-protected database keys and a separate random 32-byte recovery key in four pre-existing private empty directories. The recovery key is stored as a raw binary secret in its explicitly designated offline directory; operator custody and ACL review are required. The encrypted recovery envelope is verified before initial state creation. Partial output is preserved, never automatically replayed. Native Tk assistant masks and clears password fields but does not guarantee memory erasure. Four tests scheduled. No SCM installation, automatic ACL provisioning, second-machine recovery, full dependency hash lock, production or redistribution approval.
