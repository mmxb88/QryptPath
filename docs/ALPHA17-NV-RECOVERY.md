# R9.4 — Explicit native simulator NV history recovery

Maher Daoud-Brikci — MIT. Experimental candidate; Alpha 16 unchanged.

The separate RecoverableAnchor extends NativeAnchor with a durable
write-ahead intent authenticated by a separately managed 32-byte
HMAC-SHA256 key. The record binds identity, complete bounded
predecessor history and exact successor. Intent is published
exclusively and directory-synced before NV extension. Normal read
and advance deny while an intent exists. No automatic recovery.

Explicit offline recovery requires the independently recorded
predecessor receipt. It reads actual NV and compares exact old/new
chain commitments and exact local history bytes. Old NV plus old
history permits discarding the intent; new NV plus old or new history
permits completing or confirming the local history. Other combinations
deny. Recovery never extends, provisions, resets or undefines NV.
The intent is cleared only after the applicable durable history state.
A missing journal is not reconstructed.

Fourteen planned simulator cases cover successful commit, before
extension, after actual extension, after history commit before clear,
lost acknowledgment, wrong key, wrong predecessor, modified intent,
unexpected NV or history, stale intent replay, missing intent, symlink
intent and interrupted recovery write. The existing 70 test executions
are retained in the isolated qualification. No physical device access.

Limits: this reconciles only the NV-backed history, not the enclosing
SQLite witness, CRL rotation, certificate state or portfolio mutation.
No integration with those higher-level profiles yet. A separately
managed journal key and trusted exclusive writer, private directory,
trusted OS and simulator are prerequisites. HMAC does not prove
freshness by itself; complete simulator rollback, malicious host,
secret theft and fully authorized TPM administration remain outside
scope. An interrupted intent publication leaving multiple hard links
can deny recovery; no automatic repair. Genesis interruption is not
recoverable by this protocol. Fault injection and simulator restart
are not real power-loss or filesystem endurance qualification.
The local environment has no SWTPM or TPM device; targeted GitHub
qualification is required. No production authorization.
