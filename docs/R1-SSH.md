# R1.1 — Offline OpenSSH KEX evidence adapter (experimental)

Status: additive research module, not an active collector. No SSH execution, network connection, filesystem collection, production data, configuration modification or compliance conclusion.

The API parse_kex(source, text) consumes only sanitized, explicitly supplied fragments:
- capability: one algorithm name per line, in the style of ssh -Q kex;
- configuration: one lowercase kexalgorithms line containing an expanded, comma-separated list;
- negotiation: one extracted debug1: kex: algorithm: line.

No source is authenticated, no freshness established, and no authentication or host-key security is assessed. A hybrid KEX name does not establish secure implementation, actual use or policy compliance. Unknown names are not safe. A finite allowlist classifies exact names; do not supply full configuration, logs, credentials or customer data. This is not a secret detector. Order is preserved, duplicates and unsupported syntax rejected. Input length and list size are bounded.

Example:
    from qryptpath.ssh_evidence import parse_kex
    result = parse_kex('capability', 'mlkem768x25519-sha256\ncurve25519-sha256\n')

Source reference: https://www.openssh.org/pq.html

Validation on 2026-12-04: Python unittest discover -s tests -v, 26/26 passing (19 R0 + 7 R1 methods, including subcases). Execution in the ChatGPT isolated container, synthetic inputs only, no live interoperability or Windows/macOS native tests. R0 code and tests unchanged. Tested Git blob IDs:
- qryptpath/ssh_evidence.py: 64f547d4f8fd8329eb6febdf926f297ef9fc5d1f
- tests/test_ssh_evidence.py: ef5f9e0acc37eaf242af2b8bfb6796852c503671

Next gate: typed evidence contract and offline TLS adapter; retain unknown/conflicting evidence, separate capability/configuration/negotiation. No automatic migration.
