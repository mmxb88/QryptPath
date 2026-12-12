"""Component inventory for the offline R2 distribution; file completeness uses SHA256SUMS."""
import hashlib,json,ssl,sqlite3,sys
from pathlib import Path
import cryptography,cffi,pycparser
from cryptography.hazmat.backends.openssl.backend import backend

def component(ref,name,version,files=(),licenses=(),kind="library"):
    d={"type":kind,"bom-ref":ref,"name":name,"version":version}
    if licenses:d["licenses"]=[{"license":{"id":one}} for one in licenses]
    if files:
        d["hashes"]=[{"alg":"SHA-256","content":hashlib.sha256(x.read_bytes()).hexdigest()} for x in files]
        d["properties"]=[{"name":"qryptpath:component-file","value":x.name} for x in files]
    return d

def main(stage,inputs):
    stage,inputs=Path(stage),Path(inputs)
    win=stage/"runtime"
    packages={"cryptography":cryptography.__version__,"cffi":cffi.__version__,"pycparser":pycparser.__version__}
    entries=[component("cpython","CPython",sys.version.split()[0],
                (inputs/"python-3.14.11-embed-amd64.zip",),("Python-2.0",),"framework")]
    for key,ver in packages.items():
        wheels=list((inputs/"wheelhouse").glob(f"{key}-{ver}-*.whl"))
        if len(wheels)!=1:raise ValueError("exact wheel required")
        entries.append(component(key,key,ver,wheels))
    entries.append(component("sqlite","SQLite",sqlite3.sqlite_version,(win/"sqlite3.dll",)))
    entries.append(component("openssl-cp","OpenSSL (CPython)",ssl.OPENSSL_VERSION.split()[1],
                             tuple(sorted(win.glob("lib{ssl,crypto}*.dll")) or sorted(x for x in win.glob("*.dll") if x.name.startswith(("libssl","libcrypto"))))))
    entries.append(component("openssl-crypto","OpenSSL (cryptography)",backend.openssl_version_text().split()[1]))
    entries.append(component("msvc","Microsoft Visual C++ runtime","redistributable in PSF bundle",
                             tuple(sorted(win.glob("vcruntime*.dll")))))
    data={"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
          "metadata":{"component":component("qryptpath","QryptPath","R7-Installer-R3",licenses=("MIT",),kind="application")},
          "components":entries,
          "dependencies":[{"ref":"qryptpath","dependsOn":["cpython","cryptography","cffi","pycparser"]},
            {"ref":"cpython","dependsOn":["sqlite","openssl-cp","msvc"]},
            {"ref":"cryptography","dependsOn":["openssl-crypto"]},{"ref":"cffi","dependsOn":["pycparser"]}]}
    (stage/"SBOM.cdx.json").write_text(json.dumps(data,sort_keys=True,indent=2)+"\n",encoding="utf-8")
if __name__=="__main__":main(*sys.argv[1:])
