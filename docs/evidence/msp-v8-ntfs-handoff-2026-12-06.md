# Native NTFS recovery qualification handoff — 2026-12-06

Source reference: b1ae290ea9e430597e40ed6c92832f28288164b6.
Five local source blobs were compared to the repository: restart lab 02a61664545c8fdb82888cd404054560ad66ffa5; tests 13ae5502f7c9d8d5de1e6023be5bc1452cf605a2; stage 606b53f77ba4af937be79c09110159cbf61478bd; uninstall 42a93c40d1b7a2ef3533e5c0b1b19452b3c04867; preflight c785460dcd63603cc8ad67326f90004540c0825f.

Linux rerun: six tests, 17.097 seconds, zero errors or failures. Original archive SHA-256 values rechecked:
- V8 client: f0d61d2e0dc32ae5491f604b72eec42a06f880b02bbf4a12d046885dda8bac60
- V7 server: 2d2dd816617c4499d4a452f782878ae3463291b3f894c203dd797604979bed52

A private ten-member handoff kit was assembled outside the public repository. ZIP SHA-256: dd22e5261e06ca1ec7589e8df6ddfde222b9c37c8fe264ded8535361907a2cad. ZIP CRC verified; kit launcher refuses Linux (exit 2). No native Windows execution yet.

## Native qualification protocol

Use an already available native Windows x64 Python interpreter and a temporary directory on NTFS. Run the six existing tests with the original archives, using the kit's launcher (run_ntfs_qualification.py). Retain platform, interpreter, filesystem, complete stdout/stderr, exit code and original hashes. Do not install dependencies, elevate privileges, alter developer mode, or modify any service, account or ACL. If symbolic-link creation is denied, report the actual failure; do not lower the six-test acceptance criteria.

This is synthetic process-restart recovery only. It does not qualify power loss, actual SQLCipher databases, SCM interoperability, or permanent installation/uninstallation. No public binary distribution or deployment. The prior failed interoperability workflow remains inactive.
