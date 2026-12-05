# R7.3a — Native PQ TLS admission laboratory

Maher Daoud-Brikci — MIT — 2026-12-05.

The standard Python 3.13.5 ssl API in the local environment lacks
explicit TLS group and signature scheme controls. This separate C
prototype leaves the existing R6 authority implementation unchanged.
It is not a production backend.

Local execution on Debian 13, GCC 14.2.0, OpenSSL runtime 3.5.5
(headers/pkg-config report 3.5.7). Seven cases passed over local Unix
socketpairs using synthetic certificates and two native OpenSSL peers.
Both source Git blob IDs were compared with the local tested files.

| Case | Client admitted | Server admitted |
|---|---|---|
| Authorized mutual hybrid | yes | yes |
| Wrong client pin | yes | no |
| Missing client certificate | no | no |
| Classical-only group | no | no |
| Wrong server pin | no | yes |
| Missing server hostname | no | yes |
| Wrong server hostname | no | no |

The positive case exchanges Q/A bytes; negative scenarios deliberately
send no application bytes. Individual peer admission is not global
authorization. The next integration must enforce the gate on each peer
before its own application I/O, and only return a receipt after an
authorized durable store transaction. No automatic retry or fallback.
The header observes both actual CertificateVerify messages, exact
ML-DSA-65 scheme 0x0905 and 3309-byte signature length. It checks the
negotiated group, full TLS handshake, verification result, peer key
type and pinned leaf digest; rejects reused sessions. The caller must
configure the exact expected hostname and explicit trust before
handshake. The callback evidence must be private to the connection.
Configuration must not be altered after admission. No independent
library interoperability claim for this particular local test;
R7.2 separately establishes that evidence.

Tested SHA-256:
- strict_profile.h: 5eafe3d66378dfe7b72f914e13d59283965079e06f25b687bab5ce8733d56a54
- profile_lab.c: 5d52d521c5745ee0145e1c450e70c141cf18291941ebabccd93360f3de8cfb23

Reproduction on a disposable POSIX environment with OpenSSL 3.5
and compiler development files (synthetic keys only):

```sh
set -eu
umask 077
src="$PWD"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
gcc -std=c11 -Wall -Wextra -Werror -O2 "$src/profile_lab.c" -o profile_lab -lssl -lcrypto
openssl req -x509 -newkey ML-DSA-65 -nodes -keyout ca.key -out ca.pem \
  -subj '/CN=QryptPath fictional CA' -days 1 \
  -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign'
for role in server client; do
  openssl req -new -newkey ML-DSA-65 -nodes -keyout "$role.key" -out "$role.csr" -subj '/CN=qryptpath.local'
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%sAuth\nsubjectAltName=DNS:qryptpath.local\n' "$role" > "$role.ext"
  if [ "$role" = server ]; then serial=2; else serial=3; fi
  openssl x509 -req -in "$role.csr" -CA ca.pem -CAkey ca.key -set_serial "$serial" -days 1 -extfile "$role.ext" -out "$role.pem"
done
for i in 0 1 2 3 4 5 6; do ./profile_lab "$i"; done
```

No actual authority CAS, database, recovery, remote host, revocation,
resumption attack test or hardware anti-rollback qualification in R7.3a.
No GitHub Actions required for this local campaign.
