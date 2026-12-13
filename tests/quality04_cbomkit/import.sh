#!/usr/bin/env bash
# Run only on the ephemeral authorized Linux amd64 qualification runner.
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
backend='ghcr.io/cbomkit/cbomkit:2.5.0@sha256:15da241c8fc9f34380d90eef2f857fb58f86b6ad81484d4fb5a7e6ca62223d92'
postgres='docker.io/library/postgres:16-alpine@sha256:5d522d0586817f1c679d9ae2c1952fc2989fefe65d48738982b48501c558f6ee'
[ "$(uname -s):$(uname -m)" = Linux:x86_64 ] || { echo 'Requires Linux x86_64'; exit 2; }
for tool in docker curl openssl python3 timeout; do command -v "$tool" >/dev/null; done
[ "${GITHUB_ACTIONS:-}" = true ] || [ "${QRYPTPATH_APPROVED_EPHEMERAL_LAB:-}" = yes ] || { echo 'Explicit ephemeral lab opt-in required'; exit 2; }
temp=$(mktemp -d)
net="qp04-$(openssl rand -hex 10)"
db="${net}-pg"
app="${net}-app"
cleanup() {
  docker container rm -fv "$app" "$db" >/dev/null 2>&1 || :
  docker network rm "$net" >/dev/null 2>&1 || :
  rm -r -- "$temp"
}
trap cleanup EXIT
# Internet is needed only to fetch immutable public images, before test containers exist.
for image in "$postgres" "$backend"; do
  timeout 155 docker image pull --platform linux/amd64 "$image"
  docker image inspect "$image" --format '{{join .RepoDigests ","}}' | grep -F -- "${image##*@}" >/dev/null
done
docker network create --internal "$net" >/dev/null
pass=$(openssl rand -hex 24)
docker run --pull never --detach --name "$db" --network "$net" --network-alias db \
  -e POSTGRES_USER=qp_laboratory -e POSTGRES_PASSWORD="$pass" -e POSTGRES_DB=postgres \
  "$postgres" >/dev/null
for attempt in {1..50}; do
  if timeout 4 docker exec "$db" pg_isready -h 127.0.0.1 -U qp_laboratory -d postgres >/dev/null 2>&1; then break; fi
  [ "$attempt" -lt 50 ] || { echo 'Database startup timed out'; exit 1; }
  sleep 1
done
docker run --pull never --detach --name "$app" --network "$net" \
  --publish 127.0.0.1::8081 \
  -e CBOMKIT_DB_TYPE=postgresql -e CBOMKIT_DB_JDBC_URL=jdbc:postgresql://db:5432/postgres \
  -e CBOMKIT_PORT=8081 -e CBOMKIT_DB_USERNAME=qp_laboratory -e CBOMKIT_DB_PASSWORD="$pass" \
  "$backend" >/dev/null
unset pass
bind=$(docker port "$app" 8081/tcp)
[[ "$bind" =~ ^127\.0\.0\.1:[0-9]+$ ]] || { echo 'Refusing non-loopback API binding'; exit 1; }
base="http://${bind}"
request=(curl --noproxy '*' --silent --show-error --connect-timeout 2 --max-time 8)
for attempt in {1..60}; do
  if "${request[@]}" --fail "$base/api" > "$temp/health.json" 2>/dev/null &&
      python3 -c 'import json,sys; sys.exit(json.load(open(sys.argv[1])).get("status")!="ok")' "$temp/health.json"; then break; fi
  [ "$attempt" -lt 60 ] || { echo 'CBOMkit health startup timed out'; exit 1; }
  sleep 1
done
fixture="${1:-fixture.cdx.json}"
route="$base/api/v1/cbom/qp04-fixture-${net}"
post=$("${request[@]}" -o "$temp/post" -w '%{http_code}' -X POST -H 'Content-Type: application/json' --data-binary "@$fixture" "$route")
[ "$post" = 200 ] || { printf 'Unexpected CBOMkit POST HTTP %s\n' "$post"; exit 1; }
get=$("${request[@]}" -o "$temp/retrieved.json" -w '%{http_code}' "$route")
[ "$get" = 200 ] || { printf 'Unexpected CBOMkit GET HTTP %s\n' "$get"; exit 1; }
python3 - "$temp/retrieved.json" "$fixture" <<'PY'
import hashlib
import json
import sys
with open(sys.argv[2],"rb") as f:
    raw=f.read()
sent=json.loads(raw)
with open(sys.argv[1],encoding="utf-8") as f:
    received=json.load(f)["bom"]
if isinstance(received,str):
    received=json.loads(received)
assert received["specVersion"] == sent["specVersion"] and received["bomFormat"] == sent["bomFormat"]
seen={r["bom-ref"]:r for r in received["components"]}
assert len(seen)==len(received["components"])==3
for expected in sent["components"]:
    ref=expected["bom-ref"]
    for k,v in expected.items():
        if k=="properties":
            assert all(item in seen[ref][k] for item in v),(ref,k)
        else:
            assert seen[ref][k]==v,(ref,k)
legacy=[r for r in seen.values()
        if r.get("bom-ref")=="legacy" or any(p.get("value")=="nonpositive-serial-fingerprint-only" for p in r.get("properties",[]))]
assert len(legacy)==1 and "signatureAlgorithmRef" not in legacy[0]["cryptoProperties"]["certificateProperties"]
assert all(dep in received.get("dependencies",[]) for dep in sent.get("dependencies",[]))
assert all(p in received["metadata"]["properties"] for p in sent["metadata"]["properties"])
print(json.dumps({"import":"success","post":200,"get":200,"sha256_fixture":hashlib.sha256(raw).hexdigest(),
                  "components_preserved":3,"historical_metadata_unknown_preserved":True,"synthetic":True},sort_keys=True))
PY
