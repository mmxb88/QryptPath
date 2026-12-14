"""C09 driver-level qualification; accepts only C09 fixture databases."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import statistics
import tempfile
import time

from sqlcipher3 import dbapi2 as db

KEY = "qryptpath-C09-fixture-only-012"
MARKER = "QRYPTPATH_C09_TEST_ONLY"
ROWS = [(i, f"fixture-asset-{i % 79:03}", hashlib.sha256(str(i).encode()).hexdigest())
        for i in range(2000)]

def require(condition, label):
    if not condition:
        raise RuntimeError(label)

def connect(path, key=KEY):
    con = db.connect(str(path), timeout=3)
    con.execute("PRAGMA key = '" + key + "'")
    return con

def rows(con):
    return con.execute("SELECT id, asset, proof FROM measurements ORDER BY id").fetchall()

def verify(con):
    require(con.execute("SELECT marker FROM fixture").fetchone() == (MARKER,), "fixture identity")
    require(rows(con) == ROWS, "logical provenance differs")
    require(con.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "SQLite integrity")
    require(con.execute("PRAGMA cipher_integrity_check").fetchall() == [], "cipher integrity")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("expected_cipher")
    parser.add_argument("expected_openssl")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="qryptpath-c09-fixture-") as tmp:
        root = Path(tmp)
        measurements = []
        for i in range(5):
            path = root / f"iteration-{i}.db"
            with connect(path) as first:
                c = first
                cipher = c.execute("PRAGMA cipher_version").fetchone()[0]
                provider = c.execute("PRAGMA cipher_provider_version").fetchone()[0]
                require(cipher.split()[0] == args.expected_cipher, f"Wrong SQLCipher: {cipher}")
                require(provider.split()[:2] == ["OpenSSL", args.expected_openssl], f"Wrong crypto: {provider}")
                c.execute("CREATE TABLE fixture(marker TEXT NOT NULL)")
                c.execute("INSERT INTO fixture VALUES(?)", (MARKER,))
                c.execute("CREATE TABLE measurements(id INTEGER PRIMARY KEY, asset TEXT NOT NULL, proof TEXT NOT NULL)")
                c.commit()
                start = time.perf_counter_ns()
                c.executemany("INSERT INTO measurements VALUES(?,?,?)", ROWS)
                c.commit()
                import_ns = time.perf_counter_ns() - start
                start = time.perf_counter_ns()
                for j in range(30):
                    require(bool(c.execute("SELECT proof FROM measurements WHERE asset=?", (f"fixture-asset-{j:03}",)).fetchall()), "query")
                search_ns = (time.perf_counter_ns() - start) // 30
                verify(c)
                target = root / f"backup-{i}.db"
                start = time.perf_counter_ns()
                # Export creates an independently encrypted target; no plaintext intermediate.
                c.execute("ATTACH DATABASE ? AS c09_backup KEY ?", (str(target), KEY))
                c.execute("SELECT sqlcipher_export('c09_backup')").fetchone()
                c.execute("DETACH DATABASE c09_backup")
                restored = root / f"restored-{i}.db"
                shutil.copyfile(target, restored)
                good = connect(restored)
                try:
                    verify(good)
                finally:
                    good.close()
                restore_ns = time.perf_counter_ns() - start
            c.close()
            require(path.read_bytes()[:16] != b"SQLite format 3\0", "plaintext header")
            bad = connect(path, "qryptpath-C09-wrong")
            try:
                try:
                    bad.execute("SELECT COUNT(*) FROM measurements").fetchone()
                except db.DatabaseError:
                    pass
                else:
                    raise RuntimeError("wrong key accepted")
            finally:
                bad.close()
            measurements.append([import_ns, search_ns, restore_ns])
        result = {"driver": cipher, "provider": provider, "sqlite": db.sqlite_version,
                  "samples": measurements, "row_count": len(ROWS),
                  "units": "ns", "metrics": ["import", "query_mean", "backup_restore_verified"],
                  "median": list(map(statistics.median, zip(*measurements))),
                  "p95_nearest_rank": list(map(max, zip(*measurements))),
                  "rss_hwm_kib": next((line.split()[1] for line in Path("/proc/self/status").read_text().splitlines()
                                      if line.startswith("VmHWM:")), None) if os.name == "posix" and Path("/proc/self/status").is_file() else None}
        print(json.dumps(result, sort_keys=True))

if __name__ == "__main__":
    main()
