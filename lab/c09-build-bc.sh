#!/usr/bin/env bash
# C09 Linux lab only: never upload or install globally.
set -euo pipefail
umask 077
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796083200 PYTHONHASHSEED=0
: "${C09_WORK:?Fresh scratch directory}" "${C09_OPENSSL:?Built OpenSSL source tree (static PIC)}" "${C09_PYTHON:?Absolute Python with isolated setuptools/wheel}"
root=$(realpath "$C09_WORK")
crypto=$(realpath "$C09_OPENSSL")
test -f "$crypto/libcrypto.a"
"$crypto/apps/openssl" version | grep -E '^OpenSSL 3\.5\.10 '
cd "$root"
[[ ${C09_TARGET:-} == B || ${C09_TARGET:-} == C ]]
test -f sqlcipher3-0.6.5.tar.gz
echo '368a77f1bc8f6a5b88a7b0774bcf681dc8127511948727a359223629efd9d634  sqlcipher3-0.6.5.tar.gz' | sha256sum -c
for v in "$C09_TARGET"; do
  test ! -e "$v"
  case "$v" in
    B) tag=v4.20.0; sha=355d4db92d3404e71faa8088d071a71d767807f4; tree=b3aa6f0a71413a40df4c968d357bbbbee61b42cb ;;
    C) tag=v4.21.0; sha=367f8d64f4252a7c1dd478a56ebe4b31c66b1867; tree=84efba483e08cd6f6bd51611c48c9f6ca3c6f23f ;;
  esac
  mkdir "$v"
  git init -q "$v/src"
  git -C "$v/src" fetch -q --no-tags --depth=1 https://github.com/sqlcipher/sqlcipher.git "refs/tags/$tag"
  test "$(git -C "$v/src" rev-parse 'FETCH_HEAD^{commit}')" = "$sha"
  test "$(git -C "$v/src" rev-parse 'FETCH_HEAD^{tree}')" = "$tree"
  git -C "$v/src" checkout -q --detach "$sha"
  mkdir "$v/amalgam" "$v/wrapper"
  (
    cd "$v/amalgam"
    CPPFLAGS="-I$crypto/include" LDFLAGS="-L$crypto" \
      sh ../src/configure --with-tempstore=yes > configure.log 2>&1 || { tail -60 configure.log; exit 1; }
    make -j1 sqlite3.c > amalgam.log 2>&1 || { tail -60 amalgam.log; exit 1; }
    sha256sum sqlite3.c sqlite3.h
  )
  tar -xzf sqlcipher3-0.6.5.tar.gz --strip-components=1 -C "$v/wrapper"
  cp "$v/amalgam/"sqlite3.{c,h} "$v/wrapper/vendor/"
  (
    cd "$v/wrapper"
    export C09_STATIC_CRYPTO="$crypto/libcrypto.a" C09_CRYPTO_HEADERS="$crypto/include"
    "$C09_PYTHON" - <<'PY'
from pathlib import Path
import importlib.util
p = Path("setup.py")
s = p.read_text(encoding="utf-8")
if importlib.util.find_spec("conan") is not None:
    raise SystemExit("unexpected Conan; cannot pin provider")
old = "extra_link_args.extend(['-lm', '-lcrypto'])"
new = ("include_dirs.append(os.environ['C09_CRYPTO_HEADERS'])\n"
       "        extra_link_args.extend(['-lm', os.environ['C09_STATIC_CRYPTO'], '-Wl,--exclude-libs,ALL'])")
if s.count(old) != 1:
    raise SystemExit("wrapper linkage block differs from the pinned recipe")
p.write_text(s.replace(old, new), encoding="utf-8")
PY
    export CFLAGS="-O2 -g0 -ffile-prefix-map=$PWD=/usr/src/sqlcipher"
    "$C09_PYTHON" -m pip wheel --no-deps --no-build-isolation --no-index . -w dist > wheel.log 2>&1 || { tail -80 wheel.log; exit 1; }
    shopt -s nullglob
    wheels=(dist/*.whl)
    test "${#wheels[@]}" -eq 1
    sha256sum "${wheels[0]}"
    "$C09_PYTHON" -m zipfile -e "${wheels[0]}" probe
    libs=(probe/sqlcipher3/_sqlite3*.so)
    test "${#libs[@]}" -eq 1
    readelf -d "${libs[0]}" | tee module-dynamic.txt
    if grep -Ei 'NEEDED.*(libcrypto|libssl|libsqlite)' module-dynamic.txt; then exit 31; fi
    cd probe
    "$C09_PYTHON" -I -c 'import sys;sys.path.insert(0,".");from sqlcipher3 import dbapi2;m=dbapi2.connect(":memory:");m.execute("PRAGMA key = "+chr(39)+"C09-provider-probe-fiction-only"+chr(39));m.execute("create table provider_probe(i)");print(m.execute("pragma cipher_version").fetchone());print(m.execute("pragma cipher_provider_version").fetchone())' |
      tee version.txt
    grep -F "${tag#v}" version.txt
    grep -F 'OpenSSL 3.5.10' version.txt
  )
done
