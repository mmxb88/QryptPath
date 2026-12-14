# Consolidation 08 · laboratory review

This branch is **not a distributable build**. C07, RC02 and af3ca15 remain distinct. The workflow targets standard hosted Windows and Ubuntu runners, doesn't sign or publish a binary, and has no live commercial access.

The Windows Setup candidate records an intent before writing, then binds the slot to its Windows volume and file identity. If an interruption occurs before that binding exists, an otherwise ambiguous directory is preserved, not erased. Restart and cleanup must fail closed on a substituted identity or unknown files. The test covers abandoned processes and installation recovery; it is not a physical power-loss or a same-user hostile concurrency guarantee.

For the installed candidate, commercial admission is disabled unless an exact trusted deployment configuration exists. The lab tests do not activate production accounts, portable recovery or a restored generation. See the [redistribution and CRT matrix](CONSOL08-REDISTRIBUTION-CRT.md) for admission blockers.