# R3.7b — Bidirectional ML-KEM-768 interoperability (draft comparator)

Base: 83f26fa2051b4e23373081ddc8ef2d6f84470c3f. Linux amd64; Go 1.23.2 and OpenSSL 3.5.5. Two directional subtests passed, 8 exchanges per direction, plus 8 implicit-rejection checks on Go decapsulation. Go test reports 0.117 s. Test blob dc77b29b43113d94dbaf9cec6732c9f44ba6b9c8, SHA-256 3a0c6cc6baf1bd20bd183aee394174fc65cf8606f627e490e106ac2de67ac248. Log SHA-256 8afc62849d07a0f1f1bf0a2b227d1935ae49c4eb2a70596884f3f74d91ce9d72. Go comparator source SHA-256 892e6de3ad1759a271a7b53398672ae5a41411aec39fb5f9d2968c905f642fca.

Reproduce with Go 1.23.2 and OpenSSL 3.5.5 already installed. From repository root, generate overlay in a temporary directory using Python:

```python
import json, pathlib, subprocess, tempfile, os
src = pathlib.Path("labs/r3.7b/interop_test.go").resolve()
env = dict(os.environ, GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off", CGO_ENABLED="0")
root = subprocess.check_output(["go", "env", "GOROOT"], env=env, text=True).strip()
with tempfile.TemporaryDirectory() as d:
    overlay = pathlib.Path(d) / "overlay.json"
    overlay.write_text(json.dumps({"Replace": {str(pathlib.Path(root) / "src/crypto/internal/mlkem768/qryptpath_interop_test.go"): str(src)}}))
    subprocess.run(["go", "test", "-overlay", str(overlay), "-vet=off", "-count=1", "-run", "^TestQryptPathInterop$", "-v", "crypto/internal/mlkem768"], env=env, check=True, timeout=120)
```

Overlay adds a test without editing installed Go sources; vet disabled for the overlay only. Keys are ephemeral; no secret material retained in evidence. The Go implementation explicitly targets the FIPS 203 draft and differs in key generation. Successful wire exchange is not final-FIPS conformance, seed equivalence, all-parameter interoperability, ML-DSA interoperability, or production migration readiness. No production engine changes, no full engine regression rerun. Next: final-standard independent implementation and ML-DSA interoperability; then read-only planner interface.
