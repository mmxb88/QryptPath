# Independent TLS 1.3 loopback observation — 2026-12-06

QryptPath MSP candidate — supplemental laboratory evidence, not Python or packaged Windows qualification.

Environment: Debian amd64, OpenSSL 3.5.5 (27 Jan 2026); Python 3.13.5 used only to orchestrate the OpenSSL processes. No external endpoint, application payload, or persistent certificate. A temporary self-signed RSA-2048 certificate with IP SAN 127.0.0.1 was generated and used as the explicit trust anchor. Server restricted to exactly one group per experiment, TLS 1.3, no session tickets; client default group negotiation, strict certificate verification and IP identity verification.

Server command: `openssl s_server -accept 127.0.0.1:<ephemeral-port> -cert c.pem -key k.pem -tls1_3 -groups <group> -num_tickets 0 -naccept 1 -quiet`

Client command: `openssl s_client -connect 127.0.0.1:<ephemeral-port> -verify_ip 127.0.0.1 -verify_return_error -CAfile c.pem -tls1_3 -brief` (empty stdin).

Observed client output, classical:

```
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=127.0.0.1
Hash used: SHA256
Signature type: rsa_pss_rsae_sha256
Verification: OK
Peer Temp Key: X25519, 253 bits
DONE
```

Observed client output, hybrid:

```
CONNECTION ESTABLISHED
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=127.0.0.1
Hash used: SHA256
Signature type: rsa_pss_rsae_sha256
Verification: OK
Negotiated TLS1.3 group: X25519MLKEM768
DONE
```

Both client and server exited with code 0 for each experiment; server stdout contained zero application payload bytes. The signature is classical RSA-PSS; hybrid key agreement does not establish post-quantum authentication or overall assurance. This is a recorded local terminal observation, not signed independent attestation; raw certificates and ephemeral keys were discarded. The Python API and desktop product qualification remain separate and pending.
