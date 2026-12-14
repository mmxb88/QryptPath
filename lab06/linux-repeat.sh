#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796083200
dir="${RUNNER_TEMP:?}/qryptpath-c09-06-linux"
mkdir "$dir"
cd "$dir"
curl -fLsS --retry 2 --max-time 180 https://www.openssl.org/source/openssl-3.5.10.tar.gz -o source.tar.gz
echo '809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03  source.tar.gz' | sha256sum -c
gcc --version | sed -n '1p'
common='-O2 -g0 -ffile-prefix-map=.=/usr/src/openssl'
for build in final redundant-pic; do
  mkdir "$build"
  tar -xzf source.tar.gz --strip-components=1 -C "$build"
  (
    cd "$build"
    export CFLAGS="$common"
    if [ "$build" = redundant-pic ]; then export CFLAGS="$CFLAGS -fPIC"; fi
    perl Configure linux-x86_64 no-shared no-module --prefix=/opt/qryptpath-c09/openssl --openssldir=/opt/qryptpath-c09/ssl > config.log 2>&1 || { tail -60 config.log; exit 1; }
    if [ "$build" = redundant-pic ]; then
      make -j2 libcrypto.a libssl.a > build.log 2>&1 || { tail -90 build.log; exit 1; }
    else
      make -j2 > build.log 2>&1 || { tail -90 build.log; exit 1; }
      ./apps/openssl version -a
    fi
  )
done
python3 "$GITHUB_WORKSPACE/lab06/compare.py" pic "$dir/final" "$dir/redundant-pic" "$GITHUB_WORKSPACE/lab/c09-ar-compare.py"
export C09_OPENSSL="$dir/final"
for rep in 1 2; do
  export C09_WORK="$dir/round-$rep"
  mkdir "$C09_WORK"
  bash "$GITHUB_WORKSPACE/lab/c09-wheels.sh" > "$dir/round-$rep.log" 2>&1 || { tail -160 "$dir/round-$rep.log"; exit 1; }
  grep -E 'CROSS_DRIVER_PASS|NATIVE_MATRIX_|"median"|dist/sqlcipher3|cpython-312' "$dir/round-$rep.log"
done
python3 "$GITHUB_WORKSPACE/lab06/compare.py" wheels "$dir/round-1" "$dir/round-2"
