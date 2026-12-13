"""Build the actual QryptPath CycloneDX export from deterministic synthetic evidence."""
from pathlib import Path
import sys
from qryptpath.offline_observation_register import ObservationRegister,encode
from qryptpath.offline_cbom import export_cbom
reg=ObservationRegister("sample-organization")
reg.add("lab",encode(dict(schema="qryptpath-public-certificates-2",total=2,rows=[
    dict(sha256="a"*64,public_key_oid="1.2.840.10045.2.1",signature_oid="1.2.840.10045.4.3.2",status="metadata-read"),
    dict(sha256="b"*64,public_key_oid=None,signature_oid=None,status="nonpositive-serial-fingerprint-only")
])),authorized=True)
export_cbom(reg,Path(sys.argv[1]),plaintext_confirmed=True)
