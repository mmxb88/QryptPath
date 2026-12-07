# Local distribution review R1 — reference admission failure, 2026-12-07

[Run 47886396552](https://github.com/mmxb88/QryptPath/actions/runs/47886396552), job 146864531977, source 9289f268b2eb682fdb5e89f0e6d466108dcc2542.

The locked wheel install, frozen application build, native window smoke, lifecycle diagnostic, system-runtime derivative and portable ZIP roundtrip all passed. The ZIP was 19,399,224 bytes, SHA-256 37322d2a27dcb009f9788b84ef8a86b2a867c2ac22be46b3fd2c85359c6c4807. No binary or report artifact was retained by this failed review run.

The review failed at review_local_suite_distribution.py line 75, regular(p), while enumerating base CPython native reference files. The logged exception was "ordinary file required". The specific file and underlying rejected attribute were not recorded, so no claim of a confirmed hardlink or reparse-point cause is made.

Correction 806f3a6da646502d291f624923bdcf2512de0be0: use explicit exclusion records for inadmissible reference files, preserving the strict package and wheel checks. Refuse invalid reference directories or an empty admitted reference inventory; report all unmatched native package members. Workflow revision 2195eb00055c92a767103f9afbdebc830c19c841. Requalification pending. Exclusion is not provenance proof. License and redistribution flags remain false.
