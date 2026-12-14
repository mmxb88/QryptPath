import importlib.util,os
from pathlib import Path
if importlib.util.find_spec("conan") is not None:
    raise SystemExit("unexpected Conan in the isolated environment")
p=Path("setup.py")
s=p.read_text(encoding="utf-8")
old="extra_link_args.append('libcrypto.lib')"
new=("include_dirs.append(os.environ['C09_CRYPTO_HEADERS'])\n"
     "        extra_link_args.append(os.environ['C09_STATIC_CRYPTO'])")
if s.count(old)!=1: raise SystemExit("wrapper source mismatch")
p.write_text(s.replace(old,new),encoding="utf-8")
