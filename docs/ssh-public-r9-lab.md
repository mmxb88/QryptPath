# R9 SSH public key inventory (explicit lab opt-in)

Run with the isolated Python distribution and the existing pinned cryptography module:

    python -m qryptpath.offline_ssh_public_r9 --authorized-lab ABSOLUTE_LAB_DIRECTORY first.pub second.pub

The directory must be an existing absolute, nonredirected `QryptPath-SSH-Lab-*` directory. Inputs must be explicitly named, single-line canonical OpenSSH public-key files with a .pub suffix. There is no recursive or personal-home discovery, SSH config read, connection, private-key parsing, or write to source. Limit: 16 entries, 16 KiB each. Run only in an owner's isolated lab with trusted writers; these read-only guards are not a directory access-control boundary against a concurrent privileged actor. Algorithms supported: Ed25519, RSA, and ECDSA NIST P-256/P-384/P-521. Qualification covers only the first two and P-256. Any invalid input refuses the whole batch; fingerprints deduplicate. Output omits comments, file names, directories, original blobs and host identities. Treat fingerprints as identifiers and publish only synthetic proof.

`tests/qryptpath_ssh_public_r9_lab.py` generates disposable public fixtures without writing any private fixture, runs the inventory and CLI entry points, and compares the fingerprints, algorithms and bit lengths against native `ssh-keygen -l -E sha256`. An RSA key type is not evidence of SHA-1 negotiation. This observer establishes no link between a public key, a real service, its trust status, its authentication policy, or a session's negotiated algorithms. No automatic scheduled inventory activation.
