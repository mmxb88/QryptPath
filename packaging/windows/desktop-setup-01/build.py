"""Build private Windows console Setup with an embedded standalone payload."""
from hashlib import file_digest
from pathlib import Path
import os
import subprocess
import sys
from zipfile import ZipFile, ZIP_DEFLATED

HERE=Path(__file__).resolve().parent


def sha(path):
    with path.open("rb") as f:
        return file_digest(f,"sha256").hexdigest()


def build(stage,out):
    if not (stage/"READY").is_file():
        raise ValueError("complete verified staging required")
    out.mkdir(exist_ok=False)
    payload=out/"payload.zip"
    with ZipFile(payload,"x",ZIP_DEFLATED,compresslevel=5) as z:
        for f in sorted(stage.rglob("*")):
            if f.is_file():
                z.write(f,f.relative_to(stage).as_posix())
    archive=sha(payload)
    manifest=sha(stage/"SHA256SUMS")
    pins=out/"Pins.cs"
    pins.write_text(f'internal static class Pins {{ internal const string Archive="{archive}"; internal const string Manifest="{manifest}"; }}')
    csc=Path(os.environ["WINDIR"])/"Microsoft.NET/Framework64/v4.0.30319/csc.exe"
    exe=out/"QryptPath-Desktop-Setup.exe"
    subprocess.run([str(csc),"/nologo","/target:exe","/platform:x64","/optimize+",
                    "/reference:System.IO.Compression.dll","/reference:System.IO.Compression.FileSystem.dll",
                    f"/resource:{payload},QryptPath.Desktop",f"/out:{exe}",str(HERE/"Setup.cs"),str(pins)],check=True)
    print(f"Setup SHA256={sha(exe)}; archive SHA256={archive}; manifest SHA256={manifest}; exe_bytes={exe.stat().st_size}")


if __name__=="__main__":
    build(*(Path(p).resolve() for p in sys.argv[1:]))
