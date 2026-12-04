# R1.4a — AD CS publication inventory

Offline importer of one normalized, synthetic tenant/forest snapshot. Models enterprise, standalone and unknown authority types, and reported CA-to-template publication relations. Unresolved template references are retained; an empty snapshot is not proof of absence. Publication is not an issuance record, trust chain, access-control result, algorithm capability, compatibility check or migration precedence constraint. No LDAP, AD DS or CA access. No native collector or credential handling. The parser assumes decoded JSON with unique keys and caller-assigned opaque, case-sensitive identifiers; it is not a name resolver, anonymizer or tenant-isolation mechanism. Limits: 4096 authorities, 4096 templates, 16384 edges. All results remain unverified and not migration-ready.

References:
- https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/manage-certificate-templates
- https://learn.microsoft.com/en-us/windows/win32/adschema/a-certificatetemplates

Validation on 2026-12-04: Python 3.13.5, local isolated ChatGPT container, PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v: 57 methods, 0 failures, 0.082 s (48 prior + 9 new). All prior Python source/test Git blob hashes checked against main before execution. New tested blobs:
- qryptpath/adcs.py bb988882b58c6ef4d57a88b5a6197a0036727c1d
- tests/test_adcs.py fbe4453944150cb31d5f0856fae2b10a97a9eb84

Native Windows and AD CS qualifications remain pending. Next: typed evidence graph separating reported relations from verified migration precedence; resolve conflict and missing evidence without promoting assurance.
