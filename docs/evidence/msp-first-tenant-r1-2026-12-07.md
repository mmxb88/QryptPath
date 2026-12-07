# First tenant lifecycle — verified result, 2026-12-07

PASS: [run 47875812339](https://github.com/mmxb88/QryptPath/actions/runs/47875812339), [job 146827043380](https://github.com/mmxb88/QryptPath/actions/runs/47875812339/job/146827043380), exact source 163a334041d531015d80d34bc2dda022188531ad. All six recorded job steps succeeded. Retrieved job logs report one integration test in 1.318 seconds, OK.

```
FIRST_TENANT_LIFECYCLE_OK revisions=2 cross_tenant_denied=true stale_revision_denied=true unresolved=0 service_started=false
```

Real SQLCipher stores and the in-process receipt dispatcher exercised empty initialization, administrator authentication, first tenant save, analyst enrollment through RPC dispatch, database reopening, scoped analyst revision, cross-tenant refusal, stale revision refusal, and audit verification. The test does not run an actual Windows service, named pipe or a frozen executable. Synthetic data only.

Next candidate: current-user Windows DPAPI keyset custody (three distinct keys with fixed role layout, exclusive creation, separate caller-provisioned private directory and fresh-process reopen). This uses one Windows-user protection authority, not three independent authorities. ACL provisioning, account-loss recovery, backup, service identity, hardware protection and production approval are not established. No new result is asserted until native logs are verified.
