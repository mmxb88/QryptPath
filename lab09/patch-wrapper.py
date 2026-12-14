import importlib.util,os
from pathlib import Path
if importlib.util.find_spec("conan") is not None:
    raise SystemExit("unexpected Conan in build environment")
p=Path("setup.py")
s=p.read_text(encoding="utf-8")
old="extra_link_args.append('libcrypto.lib')"
new=(
 "include_dirs.append(os.environ['C09_CRYPTO_HEADERS'])\n"
 "        extra_link_args.extend([os.environ['C09_STATIC_CRYPTO'], '/Brepro'])\n"
 "        extra_compile_args.append('/pathmap:' + os.environ['C09_REPRO_WRAPPER'] + '=C:/qryptpath-wheel')"
)
if s.count(old)!=1:
    raise SystemExit("wrapper source mismatch")
p.write_text(s.replace(old,new),encoding="utf-8")
