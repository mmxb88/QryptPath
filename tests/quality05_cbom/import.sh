#!/usr/bin/env bash
# Run only on the ephemeral authorized Linux amd64 qualification runner.
set -Eeuo pipefail
umask 077
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
backend='ghcr.io/cbomkit/cbomkit:2.5.0@sha256:15da241c8fc9f34380d90eef2f857fb58f86b6ad81484d4fb5a7e6ca62223d92'
postgres='docker.io/library/postgres:16-alpine@sha256:5d522d0586817f1c679d9ae2c1952fc2989fefe65d48738982b48501c558f6ee'
[ "$(uname -s):$(uname -m)" = Linux:x86_64 ] || { echo 'Requires Linux x86_64'; exit 2; }
for tool in docker openssl python3 timeout; do command -v "$tool" >/dev/null; done
[ "${GITHUB_ACTIONS:-}" = true ] || [ "${QRYPTPATH_APPROVED_EPHEMERAL_LAB:-}" = yes ] || { echo 'Explicit ephemeral lab opt-in required'; exit 2; }
temp=$(mktemp -d)
net="qp05-$(openssl rand -hex 10)"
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
  -e CBOMKIT_DB_TYPE=postgresql -e CBOMKIT_DB_JDBC_URL=jdbc:postgresql://db:5432/postgres \
  -e CBOMKIT_PORT=8081 -e CBOMKIT_DB_USERNAME=qp_laboratory -e CBOMKIT_DB_PASSWORD="$pass" \
  "$backend" >/dev/null
unset pass
# A Docker internal network cannot publish a host port. Read via an ephemeral
# client sharing only the API container's network namespace, on its loopback.
fixture_dir="$(realpath -- "${1:?provide fixture directory}")"
base="http://127.0.0.1:8081"
client=(docker run --pull never --rm --network "container:$app" --read-only
        --mount "type=bind,source=$fixture_dir,target=/fixtures,readonly"
        --entrypoint /bin/busybox "$postgres" wget -S -O - -T 7)
for attempt in {1..40}; do
  if timeout 10 "${client[@]}" "$base/api" > "$temp/health.json" 2>"$temp/health-http" &&
      python3 -c 'import json,sys; sys.exit(json.load(open(sys.argv[1])).get("status")!="ok")' "$temp/health.json"; then break; fi
  [ "$attempt" -lt 40 ] || { echo 'CBOMkit private health startup timed out'; tail -10 "$temp/health-http"; exit 1; }
  sleep 1
done
route="$base/api/v1/cbom/qp05-fixture-${net}"
for revision in 1 2; do
  timeout 12 "${client[@]}" --header="Content-Type: application/json" --post-file="/fixtures/revision-$revision.cdx.json" "$route" >"$temp/post" 2>"$temp/post-http" || { cat "$temp/post-http"; exit 1; }
  grep -Eq 'HTTP/[0-9.]+ 200([[:space:]]|$)' "$temp/post-http" || { cat "$temp/post-http"; exit 1; }
  timeout 12 "${client[@]}" "$route" >"$temp/get-$revision.json" 2>"$temp/get-http" || { cat "$temp/get-http"; exit 1; }
  grep -Eq 'HTTP/[0-9.]+ 200([[:space:]]|$)' "$temp/get-http" || { cat "$temp/get-http"; exit 1; }
done
python3 verify.py "$fixture_dir" "$temp"
