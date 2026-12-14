"""Report runtime providers separately; never infer their redistribution clearance."""
import json
import sqlite3
import ssl
import tkinter
from cryptography.hazmat.backends.openssl.backend import backend
from PIL import features
from sqlcipher3 import dbapi2
from contextlib import closing

with closing(dbapi2.connect(":memory:")) as db:
    db.execute("PRAGMA key='fixture-only'")
    db.execute("CREATE TABLE t(id INTEGER)")
    sqlcipher={"sqlite_source_id":db.execute("SELECT sqlite_source_id()").fetchone()[0],
         "version":db.execute("PRAGMA cipher_version").fetchone()[0],
         "openssl":db.execute("PRAGMA cipher_provider_version").fetchone()[0]}
tk=tkinter.Tk()
try:
    details={"sqlcipher":sqlcipher,"stdlib_tls":ssl.OPENSSL_VERSION,"stdlib_sqlite":sqlite3.sqlite_version,
             "cryptography_tls":backend.openssl_version_text(),"tcl":tk.call("info","patchlevel"),
             "tk":tk.call("package","provide","Tk"),
             "pillow":{k:features.version(k) for k in features.get_supported()}}
finally:
    tk.destroy()
print("C10_RUNTIME_CONSTITUENTS "+json.dumps(details,sort_keys=True))
