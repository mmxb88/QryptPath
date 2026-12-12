import hashlib
import json
import os
from pathlib import Path

APP = {"old": b'print("QRYPTPATH-R8-OLD")\n', "new": b'print("QRYPTPATH-R8-NEW")\n'}


def wire(obj):
    return (json.dumps(obj, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")


if __name__ == "__main__":
    for slot, rank in (("old", 7), ("new", 8)):
        h = hashlib.sha256
        data = wire({"rank": rank, "schema": 3, "probe.py": h(APP[slot]).hexdigest()})
        print(slot, h(data).hexdigest())
