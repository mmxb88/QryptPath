from pathlib import Path
from hashlib import file_digest
import ctypes
import os
import secrets
import sqlcipher3
from sqlcipher3 import _sqlite3

p=Path(_sqlite3.__file__).resolve()
with p.open("rb") as fp:
    digest=file_digest(fp,"sha256").hexdigest()
if digest!=os.environ["Q09_PINNED_PYD_SHA256"].lower():
    raise SystemExit("Unexpected native extension")
if expected_root:=os.environ.get("Q09_PINNED_WHEEL_ROOT"):
    if p.parent.parent != Path(expected_root).resolve():
        raise SystemExit("Unexpected native extension root")
c=sqlcipher3.connect(":memory:")
try:
    raw=secrets.token_hex(32)
    c.execute(f"""PRAGMA key = "x'{raw}'" """)
    del raw
    c.execute("CREATE TABLE check_q09(a INTEGER)")
    actual={}
    for key in ("cipher_version","cipher_provider_version","cipher_page_size","kdf_iter","cipher_kdf_algorithm","cipher_hmac_algorithm"):
        actual[key]=c.execute("PRAGMA "+key).fetchone()[0]
    if not actual["cipher_version"].startswith(os.environ["Q09_SQLCIPHER"]+" ") or not actual["cipher_provider_version"].startswith("OpenSSL 3.5.10 "):
        raise SystemExit("Unexpected cipher version or provider")
    for k,v in dict(cipher_page_size="4096",kdf_iter="256000",cipher_kdf_algorithm="PBKDF2_HMAC_SHA512",cipher_hmac_algorithm="HMAC_SHA512").items():
        if str(actual[k])!=v:
            raise SystemExit("Unexpected cryptographic setting "+k)
    print("C09_PINNED_RUNTIME",digest,c.execute("SELECT sqlite_version()").fetchone()[0],actual,flush=True)
    if os.name=="nt":
        from ctypes import wintypes as w
        dll=ctypes.WinDLL("kernel32",use_last_error=True)
        dll.GetModuleHandleW.argtypes=[w.LPCWSTR];dll.GetModuleHandleW.restype=w.HMODULE
        dll.GetModuleFileNameW.argtypes=[w.HMODULE,w.LPWSTR,w.DWORD];dll.GetModuleFileNameW.restype=w.DWORD
        for name in ("vcruntime140.dll","vcruntime140_1.dll","ucrtbase.dll","libcrypto-3-x64.dll","sqlite3.dll"):
            h=dll.GetModuleHandleW(name)
            if h:
                b=ctypes.create_unicode_buffer(32768)
                if not dll.GetModuleFileNameW(h,b,len(b)): raise ctypes.WinError(ctypes.get_last_error())
                f=Path(b.value).resolve()
                with f.open("rb") as fp:
                    print("C09_LOADED_DLL",name,str(f),file_digest(fp,"sha256").hexdigest(),flush=True)
finally:
    c.close()
