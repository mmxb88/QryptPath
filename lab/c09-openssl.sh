#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796083200
mode=${1:?repro or wheel}
root=${RUNNER_TEMP:?}/qryptpath-execution05-$mode
mkdir "$root"
cd "$root"
curl -fLsS --retry 2 --max-time 180 https://www.openssl.org/source/openssl-3.5.10.tar.gz -o source.tar.gz
echo '809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03  source.tar.gz' | sha256sum -c
gcc --version | sed -n '1p'
perl -e 'print "$^V\n"'
build() {
 name=$1
 cflags=$2
 mkdir "$name"
 tar -xzf source.tar.gz --strip-components=1 -C "$name"
 (
  cd "$name"
  export CFLAGS="$cflags"
  perl Configure linux-x86_64 no-shared no-module --prefix=/opt/qryptpath-c09/openssl --openssldir=/opt/qryptpath-c09/ssl > configure.log 2>&1 || { tail -80 configure.log; exit 1; }
  make -j2 > build.log 2>&1 || { tail -80 build.log; exit 1; }
  ./apps/openssl version -a | tee version.log
  grep -Eq '^OpenSSL 3\.5\.10 ' version.log
  sha256sum libcrypto.a libssl.a crypto/buildinf.h
 )
}
common='-O2 -g0 -ffile-prefix-map=.=/usr/src/openssl'
case "$mode" in
 repro)
  for d in c09-first c09-second; do
   build "$d" "$common"
   (
    cd "$d"
    make -j2 test TESTS='test_evp test_rand test_cmac' > test.log 2>&1 || { tail -80 test.log; exit 1; }
    grep -q 'Result: PASS' test.log
    grep -E 'Tests=119|Result: PASS' test.log
    { ./apps/openssl list -providers; ./apps/openssl list -cipher-algorithms -provider default; } > crypto-capabilities.txt
   )
  done
  python3 "${GITHUB_WORKSPACE:?}/lab/c09-ar-compare.py" c09-first c09-second
  ;;
 wheel)
  build wheel-openssl "$common -fPIC"
  export C09_OPENSSL="$root/wheel-openssl"
  export C09_WORK="$root/wheels"
  mkdir "$C09_WORK"
  bash "${GITHUB_WORKSPACE:?}/lab/c09-wheels.sh"
  ;;
 *) exit 2 ;;
esac
