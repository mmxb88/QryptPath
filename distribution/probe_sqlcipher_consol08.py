"""Record the runtime engine behind the exact sqlcipher3 extension, in memory."""
import hashlib
import json
import platform
from pathlib import Path
import secrets

import sqlcipher3
from sqlcipher3 import _sqlite3

extension = Path(_sqlite3.__file__)
with extension.open("rb") as native:
    extension_sha = hashlib.file_digest(native, "sha256").hexdigest()
con = sqlcipher3.connect(":memory:")
try:
    # Synthetic ephemeral key: needed by cipher provider builds that attach
    # the provider at first keying. Never recorded or used for user data.
    key = secrets.token_hex(32)
    con.execute(f'''PRAGMA key = "x'{key}'"''')
    del key
    con.execute("CREATE TABLE check_table(id INTEGER)")
    values = {}
    for name in ("cipher_version", "cipher_provider", "cipher_provider_version"):
        result = con.execute("PRAGMA " + name).fetchone()
        values[name] = result[0] if result else None
    if not values["cipher_version"]:
        raise RuntimeError("SQLCipher version not observed")
    sqlite, src = con.execute("SELECT sqlite_version(), sqlite_source_id()").fetchone()
    print("C08_SQLCIPHER " + json.dumps(dict(platform=platform.system(),
          sqlite_version=sqlite, sqlite_source_id=src, extension_sha256=extension_sha, **values),
          sort_keys=True))
finally:
    con.close()
