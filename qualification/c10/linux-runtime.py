from pathlib import Path
from hashlib import file_digest
from sqlcipher3 import _sqlite3, dbapi2
from contextlib import closing
import sys

p=Path(_sqlite3.__file__).resolve()
if not p.is_relative_to(Path(sys.prefix).resolve()) or dbapi2.sqlite_version != "3.54.1":
    raise SystemExit("Unexpected Linux candidate binary")
with closing(dbapi2.connect(":memory:")) as db:
    db.execute("PRAGMA key='fixture-only'")
    db.execute("CREATE TABLE t(id integer)")
    values = [db.execute("PRAGMA "+k).fetchone()[0] for k in
              ("cipher_version","cipher_provider_version","cipher_page_size","kdf_iter","cipher_kdf_algorithm","cipher_hmac_algorithm")]
if values[:2]!=["4.21.0 community","OpenSSL 3.5.10 1 Dec 2026"] or list(map(str,values[2:])) != [
    "4096","256000","PBKDF2_HMAC_SHA512","HMAC_SHA512"
]:
    raise SystemExit("Linux C provider or cipher parameters changed")
with p.open("rb") as f:
    print("C10_LINUX_C",file_digest(f,"sha256").hexdigest(),values)
