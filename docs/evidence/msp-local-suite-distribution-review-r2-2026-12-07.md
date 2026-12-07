# Local distribution review R2 — verified result, 2026-12-07

PASS [run 47886952725](https://github.com/mmxb88/QryptPath/actions/runs/47886952725), job 146866478838, exact source 2195eb00055c92a767103f9afbdebc830c19c841. All 11 steps succeeded. Portable candidate: 19,401,006 bytes, SHA-256 79830c775a01fdba33a1e145a63266b033977eea03130c4b0e7945315a324177. No binary retained.

Artifact 16088853933 was downloaded and opened. ZIP SHA-256 15f93cfcd3700324316e4c0097f12510e9ba9ccfc6727cbc1fb9f764b6b94102, 129,984 bytes. All 48 notice candidate hashes and sizes independently verified. The excluded runtime reference is python3.exe; the precise rejected file attribute remains unknown.

## Origin review

| Retained native group | Count | Evidence |
| --- | ---: | --- |
| Base CPython runtime | 23 | Exact SHA-256 matches to reference files |
| cffi backend | 1 | Exact locked wheel member match |
| cryptography Rust binding | 1 | Exact locked wheel member match |
| SQLCipher extension | 1 | Exact locked wheel member match |
| Generated QryptPath executable | 1 | No direct upstream file match; expected build-generated output |

26 of 27 retained native files have exact-byte reference candidates. The generated executable is the only unmatched native item. This is not independently authenticated source provenance.

Embedded PYZ: 229 entries (154 stdlib-name, 42 project-name, 33 third-party-name candidates from cryptography or sqlcipher3); base library ZIP: 155 entries. Names are not a source-origin proof; counts are entries, not unique modules across archives.

29 wheel notices and 19 repository notices. Remaining work: review obligations for the exact CPython build, bundled OpenSSL/SQLCipher and cryptography Rust transitive components, PyInstaller bootloader exception applicability and all required attribution/source terms. The wheel-level matches do not establish the licenses of statically linked dependencies. A legal release decision has not been made.

The original executable window and isolated diagnostics were qualified on hosted Windows; the portable derivative was tested by diagnostic, not full GUI interaction. No independent physical workstation test, signing or redistribution approval.
