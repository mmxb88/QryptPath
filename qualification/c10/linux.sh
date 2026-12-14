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
mkdir final
tar -xzf source.tar.gz --strip-components=1 -C final
(cd final; export CFLAGS="$common"; perl Configure linux-x86_64 no-shared no-module --prefix=/opt/qryptpath-c09/openssl --openssldir=/opt/qryptpath-c09/ssl > config.log 2>&1 || { tail -60 config.log; exit 1; }; make -j2 > build.log 2>&1 || { tail -90 build.log; exit 1; })
export C09_OPENSSL="$dir/final" C09_WORK="$dir/round-1"
mkdir "$C09_WORK"
cd "$C09_WORK"
download() {
 curl -fLsS --retry 2 --max-time 90 "$3" -o "$1"
 printf '%s  %s\n' "$2" "$1" | sha256sum -c
}
download sqlcipher3-0.6.5.tar.gz 368a77f1bc8f6a5b88a7b0774bcf681dc8127511948727a359223629efd9d634 https://files.pythonhosted.org/packages/8b/89/6f67a4ea4e837f32b837808665c03b9caca82b3df699c870676b362d6df5/sqlcipher3-0.6.5.tar.gz
download setuptools-80.9.0-py3-none-any.whl 062d34222ad13e0cc312a4c02d73f059e86a4acbfbdea8f8f76b28c99f306922 https://files.pythonhosted.org/packages/a3/dc/17031897dae0efacfea57dfd3a82fdd2a2aeb58e0ff71b77b87e44edc772/setuptools-80.9.0-py3-none-any.whl
download wheel-0.45.1-py3-none-any.whl 708e7481cc80179af0e556bbf0cc00b8444c7321e2700b8d8580231d13017248 https://files.pythonhosted.org/packages/0b/2c/87f3254fd8ffd29e4c02732eee68a83a1d3c346ae39bc6822dcbcb697f2b/wheel-0.45.1-py3-none-any.whl
python3.12 -m venv "$C09_WORK/buildenv"
export C09_PYTHON="$C09_WORK/buildenv/bin/python"
"$C09_PYTHON" -m pip install --no-index --no-deps ./setuptools-80.9.0-py3-none-any.whl ./wheel-0.45.1-py3-none-any.whl
"$C09_PYTHON" -c 'import sys,sysconfig;assert sys.version_info[:2]==(3,12);print(sys.version,sysconfig.get_config_var("SOABI"))'
command -v tclsh
printf 'puts [info patchlevel]\n' | tclsh

C09_TARGET=C bash "$GITHUB_WORKSPACE/qualification/c10/linux-wheel.sh"
cd "$GITHUB_WORKSPACE"
shopt -s nullglob
wheels=("$C09_WORK"/C/wrapper/dist/*.whl)
test "${#wheels[@]}" -eq 1
printf '%s  %s\n' c817f6e9689fab5913b80d2e0f47f4456d15e3cac613c820a5bbd862615725da "${wheels[0]}" | sha256sum -c
python3.12 -m venv --system-site-packages "$dir/tests"
p="$dir/tests/bin/python"
if ! command -v xvfb-run >/dev/null || ! "$p" -c 'import tkinter,cryptography'; then
 sudo apt-get update -qq
 sudo apt-get install -y --no-install-recommends xvfb xauth python3-tk python3-cryptography
fi
"$p" -m pip install --no-index --no-deps "${wheels[0]}"
"$p" -m pip install --require-hashes --only-binary=:all: --no-deps -r tests/requirements-pdf-consol02.txt
export PYTHONPATH=.:tests PYTHONNOUSERSITE=1 QRYPTPATH_TEST_TK=1
"$p" "$GITHUB_WORKSPACE/qualification/c10/linux-runtime.py"
mapfile -t modules < qualification/c10/linux-modules.txt
xvfb-run -a "$p" -B -m unittest -v "${modules[@]}"
echo "C10_LINUX_GLOBAL_PASS revision=$GITHUB_SHA"
