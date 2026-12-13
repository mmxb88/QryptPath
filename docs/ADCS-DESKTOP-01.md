# ADCS-DESKTOP-01 — review signed exports on Windows

Analyze an explicitly authorized inventory in the offline Tk planner, then
open **Comparaison AD CS signée…**. Supply the existing signed baseline and
candidate, each with publications JSON, optional policies JSON, the exact
manifest JSON and a raw 64-byte Ed25519 signature. Supply the raw 32-byte
public key. Enter separately obtained lowercase SHA-256 pins for that key and
the baseline manifest. The window does not learn pins from the inputs.

The one-use checkbox is required before any selected artifact is read. A
changed input clears consent and the current result. Selected artifacts must
be regular bounded files on local fixed Windows storage; observed reparse
points and mapped or UNC paths are refused. Paths inside manifests are not
followed. This is not a boundary against a hostile same-account process or an
administrator.

After verifying both signatures against the inventory, the planner shows
declared drift and prioritized examples for the comparable case. Missing and
unresolved evidence does not become evidence of absence. Replayed,
out-of-order, ambiguous and stale candidates cannot be exported via this
dialog. The 24-hour freshness check concerns the signer's declared timestamp,
not externally authenticated time or the state of AD DS.

Saving the derived JSON report requires a distinct plaintext confirmation and
a new local JSON filename. Inputs and private signer material are not bundled
into the derived report. Protect that report: its declared identifiers and
differences can still be sensitive. Export is available for at most five
minutes from the comparison and only while the candidate remains within its
freshness window. Changing the inventory or locking the planner revokes the
current result. No existing report is overwritten.

Run tests/qryptpath_adcs_desktop_native.py on Windows with Tk and an already
qualified local cryptography runtime. Its file-dialog and confirmation
responses are controlled by the harness, but the window, menu, verification,
reads and writes are real. The artifacts and one in-memory signer are fictional
lab fixtures. This lot does not attest AD CS, an installation build, enrollment
rights, directory state, removal, migration readiness, or provider revocation.
