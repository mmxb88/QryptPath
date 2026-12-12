# R12 MSP | native Windows–Debian WSL2 one-host pilot

Two enrolled lab clients made real TLS 1.3 connections to a server bound to
IPv4 loopback on Debian WSL2. Mutual CA verification and both leaf pins apply.
The server derives tenant, agent and scope from its pre-provisioned local
roster, not from client labels. One committed sequence per scope+agent and a
separate tenant view come from SQLite. The Windows client submits the live
count of an authenticated, previously collected Windows lab inventory; Debian
submits the count of distinct certificates in the authorized public CA bundle.
No certificate identities, host names or private data appear in payloads.
OpenSSL independently observed 150 Debian certificates.

The second tenant saw no rows. Replay and a revoked Windows identity were
refused. After server restart the tenant report and revocation persisted.
No credentials are bundled; all ephemeral lab private key files were removed.
One physical PC, no public listener or infrastructure cost. No dashboard
integration, full CBOM transport, confidential multi-tenant persistence on
separate hosts, remote enrollment automation or production release claimed.
