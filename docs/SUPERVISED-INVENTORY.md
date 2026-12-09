# Supervised recurring inventory (candidate)

The periodic collection CLI accepts a single UTF-8 passphrase line from a trusted
supervisor through a pipe, only with explicit --authorized, --checkpoint and
--supervisor-secret-pipe. The writer must close after the line. A regular file,
terminal, oversized input and multiple lines are refused. Never put a real
passphrase in shell history, command arguments, a manifest or logs. A supervisor
must obtain the secret from its separately configured secure credential provider
and pass it to the child process without echoing it.

Run directory, interval, cycle count and manifest are explicitly configured.
Use --resume-from with an explicitly chosen authenticated checkpoint and a fresh
output directory. The existing limits of 96 cycles and 60–86400 seconds between
cycles remain in force. The supplied manifest is fixed during each invocation.
A failed collection stops the run; prior complete encrypted snapshots remain.

No Windows service, systemd unit, secret-vault adapter, automatic restart,
latest-checkpoint selection, anti-rollback witness, network discovery or
deployment is provided by this change. The supervisor and its credential
provider remain trusted; the pipe does not prove the sender's identity.
Use a private account and private output directory. No production qualification
is claimed.
