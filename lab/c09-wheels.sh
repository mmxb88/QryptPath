#!/usr/bin/env bash
set -euo pipefail
: "${C09_WORK:?}" "${C09_OPENSSL:?}" "${GITHUB_WORKSPACE:?}"
cd "$C09_WORK"
download() {
 curl -fLsS --retry 2 --max-time 90 "$3" -o "$1"
 printf '%s  %s\n' "$2" "$1" | sha256sum -c
}
download sqlcipher3-0.6.5.tar.gz 368a77f1bc8f6a5b88a7b0774bcf681dc8127511948727a359223629efd9d634 https://files.pythonhosted.org/packages/8b/89/6f67a4ea4e837f32b837808665c03b9caca82b3df699c870676b362d6df5/sqlcipher3-0.6.5.tar.gz
download setuptools-80.9.0-py3-none-any.whl 062d34222ad13e0cc312a4c02d73f059e86a4acbfbdea8f8f76b28c99f306922 https://files.pythonhosted.org/packages/a3/dc/17031897dae0efacfea57dfd3a82fdd2a2aeb58e0ff71b77b87e44edc772/setuptools-80.9.0-py3-none-any.whl
download wheel-0.45.1-py3-none-any.whl 708e7481cc80179af0e556bbf0cc00b8444c7321e2700b8d8580231d13017248 https://files.pythonhosted.org/packages/0b/2c/87f3254fd8ffd29e4c02732eee68a83a1d3c346ae39bc6822dcbcb697f2b/wheel-0.45.1-py3-none-any.whl
download sqlcipher3-0.6.5-cp312-cp312-manylinux_2_28_x86_64.whl fc60aa16b9fe676797cdfcb9988f0b7cc0fda1fe1b2d7fc31a8648c7c786ebf1 https://files.pythonhosted.org/packages/b8/dc/8603d222b573013b92c64ea118db2c45d07ff81d5f5d459b3e0bfe446357/sqlcipher3-0.6.5-cp312-cp312-manylinux_2_28_x86_64.whl
python3.12 -m venv "$C09_WORK/buildenv"
export C09_PYTHON="$C09_WORK/buildenv/bin/python"
"$C09_PYTHON" -m pip install --no-index --no-deps ./setuptools-80.9.0-py3-none-any.whl ./wheel-0.45.1-py3-none-any.whl
"$C09_PYTHON" -c 'import sys,sysconfig;assert sys.version_info[:2]==(3,12);print(sys.version,sysconfig.get_config_var("SOABI"))'
command -v tclsh
printf 'puts [info patchlevel]\n' | tclsh
"$C09_PYTHON" -m zipfile -e sqlcipher3-0.6.5-cp312-cp312-manylinux_2_28_x86_64.whl ./baseline-A
result=0
for v in B C; do
 if C09_TARGET="$v" bash "$GITHUB_WORKSPACE/lab/c09-build-bc.sh" > "$v-build.log" 2>&1; then
  tail -35 "$v-build.log"
 else
  tail -90 "$v-build.log"
  echo "WHEEL_FAILED_$v"
  result=1
 fi
done
for lab in A B C; do
 case "$lab" in
 A) p="$C09_WORK/baseline-A"; version=4.20.0; ssl=3.6.0 ;;
 B) p="$C09_WORK/B/wrapper/probe"; version=4.20.0; ssl=3.5.10 ;;
 C) p="$C09_WORK/C/wrapper/probe"; version=4.21.0; ssl=3.5.10 ;;
 esac
 test -d "$p" || { result=1; continue; }
 echo "NATIVE_MATRIX_$lab"
 PYTHONPATH="$p" "$C09_PYTHON" "$GITHUB_WORKSPACE/lab/c09-driver-fixture.py" "$version" "$ssl" || result=1
done
if [ "$result" = 0 ]; then
 "$C09_PYTHON" "$GITHUB_WORKSPACE/lab/c09-cross-driver.py" "$C09_WORK"
fi
exit "$result"
