"""Compare two independently retrieved imports to the fixtures, failing on data loss."""
from hashlib import sha256
import json
from pathlib import Path
import sys


def by_ref(doc):
    refs = {c["bom-ref"]: c for c in doc["components"]}
    assert len(refs) == len(doc["components"]), "duplicate refs"
    return refs


def check(sent, retrieved, revision):
    got = retrieved["bom"]
    if isinstance(got, str):
        got = json.loads(got)
    for field in ("bomFormat", "specVersion", "version"):
        assert got[field] == sent[field], (revision, field)
    assert got["version"] == revision
    expected, actual = by_ref(sent), by_ref(got)
    assert set(expected) == set(actual), (revision, "stale, missing or unexpected components")
    for r, row in expected.items():
        for k, v in row.items():
            if k == "properties":
                assert all(p in actual[r][k] for p in v), (revision, r, k)
            else:
                assert actual[r][k] == v, (revision, r, k)
    assert all(p in got["metadata"]["properties"] for p in sent["metadata"]["properties"])
    assert len(sent["dependencies"]) == 2
    assert all(dependency in got.get("dependencies", []) for dependency in sent["dependencies"]), (revision, "lost edges")
    unknown = [c for c in actual.values() if any(
        p.get("value") == "nonpositive-serial-fingerprint-only" for p in c.get("properties", [])
    )]
    assert len(unknown) == 1
    props = unknown[0]["cryptoProperties"]["certificateProperties"]
    assert set(props) == {"certificateFormat"}, (revision, "unknown metadata was fabricated")
    return set(actual)


def run(fixtures, retrieved):
    results = []
    for revision in (1, 2):
        raw = (fixtures / f"revision-{revision}.cdx.json").read_bytes()
        got = (retrieved / f"get-{revision}.json").read_bytes()
        refs = check(json.loads(raw), json.loads(got), revision)
        results.append((refs, dict(revision=revision, components=len(refs), declared_edges=2,
                                   fixture_sha256=sha256(raw).hexdigest(), response_sha256=sha256(got).hexdigest())))
    first, second = (r[0] for r in results)
    assert (len(first-second),len(second-first),len(first&second)) == (2,3,5)
    print(json.dumps(dict(synthetic_inputs=True, unknown_preserved=True,
                          stable=5, removed=2, added=3, revisions=[r[1] for r in results]), sort_keys=True))


if __name__ == "__main__":
    run(Path(sys.argv[1]), Path(sys.argv[2]))
