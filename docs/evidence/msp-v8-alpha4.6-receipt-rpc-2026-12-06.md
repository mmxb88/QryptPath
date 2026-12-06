# Alpha 4.6 native receipt RPC reconciliation — 2026-12-06

PASS for hosted Windows NTFS, source-level opt-in receipt broker and dispatcher with actual SQLCipher databases.
- Server base: ceb4df085d28572859039fb3003364a175bd8a97
- Laboratory: 89bd1501138228abb20aea5b942233354e1ffb5c
- Workflow: 9bac0a9e6e21d68aed1f5fe54036165755e5ffc8
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47696573581
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47696573581/job/146230796944
- All seven recorded steps succeeded. CPython 3.14.10 x64, hash-pinned SQLCipher dependency.

Verified log markers:
```
Ran 8 tests in 1.437s
OK
Ran 3 tests in 0.984s
OK
test_changed_head_refused ... ok
RPC_RECEIPT_RECOVERED committed=true duplicate=false reply_not_claimed=true
test_committed_audit_failure_reconcile ... ok
test_explicit_authorization ... ok
test_legacy_intent_refused ... ok
test_missing_receipt_remains_pending ... ok
test_normal_rpc ... ok
test_permission_refusal ... ok
test_wrong_binding_refused ... ok
Ran 8 tests in 8.638s
OK
RPC_RECEIPT_RECONCILIATION_ACCEPTED tests=19 new_tests=8 legacy_audit_blocked=true cleanup=true
```

The receipt-enabled dispatcher authenticated a save against the existing account scope, bound the receipt to the exact authenticated audit intent, and reconciled an injected terminal audit write failure with a distinct recovered-commit event. The test reopened all stores, refused admission before reconciliation, admitted after explicit authorized reconciliation, and verified that the revision was not duplicated. Missing receipts, legacy intents, wrong bindings and changed audit heads were refused. The previous five real subprocess interruptions were repeated as regressions (two receipt tests and three write tests); the RPC audit failure itself was injected in-process, not an abrupt SCM process termination. No customer data, frozen binary, automatic service startup recovery, migration approval, external freshness witness or performance qualification. Full audit chain scanning per receipt save may be costly at scale; benchmark and optimize without weakening verification. A nonfatal Node punycode deprecation warning appeared in post-job cleanup.

Next gate: explicitly opt in to receipt-enabled server startup with isolated new stores, conservative recovery before opening the named pipe, and real process interruption at the commit/terminal-audit boundary. Do not silently migrate existing customer databases or claim client receipt delivery.
