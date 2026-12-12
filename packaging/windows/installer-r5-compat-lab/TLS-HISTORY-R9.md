# QryptPath R9 - preserve observed TLS without asserting freshness

The authenticated encrypted ledger retains one bounded summary of successful
loopback TLS per inventory scope. It stores protocol, cipher suite, verified
chain length, original sequence and original observation time. It does not
retain certificate identities in this summary or infer a key exchange group
from a cipher. A certificate-only generation must not label TLS as reobserved.
An incomplete observation and an incompatible scope cannot replace it.

On Windows, an isolated rebuilt R9 package started from a copy of the
authenticated R8 lab ledger, verified the prior two observations, ran the
real Windows collector, and reopened generation 2. The original state was
byte-identical. Reflection of the actual compiled WinForms formatter checked
current French, historical French/English, and stale-view suppression.
No live window capture, clean VM installation, public release, Windows task
change, production TLS service or downgrade writer qualification is claimed.
The (unsigned) build remains only on the PC. The older release can read legacy
fields, but writable downgrade is still not approved.
