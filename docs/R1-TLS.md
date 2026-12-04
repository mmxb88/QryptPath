# R1.2 — TLS 1.3 normalized evidence adapter

Experimental, additive, offline. No network collection, handshake execution, certificate validation or configuration changes. API: parse_tls(source, field, text). Source is capability, configuration or negotiation; field is group or cipher-suite. Input is a sanitized LF/CRLF-separated list of exact names, not raw provider configuration or handshake logs. Negotiation requires exactly one reported name. The protocol and source are caller-declared. Freshness and authenticity are unknown. No security or compliance conclusion.

Finite group vocabulary covers the three RFC 10024 hybrids and selected classical groups. Draft, additional or unrecognized names require review; unknown does not mean vulnerable or safe. Cipher-suite classification is independent of key establishment. Signatures, PSK, resumption, downgrade, identity verification, certificate chains and provider implementation validation are not assessed. No automatic mapping into migration decisions.

References:
- https://www.rfc-editor.org/rfc/rfc10024.html
- https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/
- https://www.iana.org/assignments/tls-parameters

Validation, 2026-12-04: Python 3.13.5, ChatGPT isolated container, PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v: 33 tests, 0 failures, 0.005 s. 19 R0 + 7 SSH + 7 TLS methods. All synthetic; no native Windows or live TLS tests. Prior core and SSH test/source Git blob IDs verified against main before test. New tested blob IDs:
- qryptpath/tls_evidence.py: 62613ff20fa4a393a3e2ecec0fe74b58cbfd31ef
- tests/test_tls_evidence.py: 79b03e9db3940fc035eceec069b129a3bf16fa27

Next: shared typed evidence envelope and Windows certificate metadata adapter. Independent provider interoperability is a later gate.
