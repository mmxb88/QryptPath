"""Verify exact extracted contents of retained Windows artifacts, no execution."""
import hashlib
import json
from pathlib import Path

EXPECTED = (
    ('QryptPath-MSP-Client', 73, 'b1d52c2dbf560fc860c61d51a8b4302c66b5dfaa61e1a702b2f82578ad62e98d'),
    ('QryptPath-MSP-Server', 92, '1d56ce86821c6bca562e35560983852f30e07ef9346397f60aa4c55df246c456'),
)

def verify():
    for name, count, expected in EXPECTED:
        root = Path('dist') / name
        assert root.is_dir() and not root.is_symlink()
        entries = list(root.rglob('*'))
        assert not any(p.is_symlink() or getattr(p.lstat(),'st_file_attributes',0)&0x400 for p in entries)
        files = sorted((p for p in entries if p.is_file()), key=lambda p:p.relative_to(root).as_posix())
        manifest = []
        for p in files:
            data = p.read_bytes()
            manifest.append(dict(path=p.relative_to(root).as_posix(),size=len(data),sha256=hashlib.sha256(data).hexdigest()))
        digest = hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(',',':'),ensure_ascii=True).encode()).hexdigest()
        assert len(files)==count and digest==expected,(name,len(files),digest)
        assert (root/(name+'.exe')).is_file()
        print('EXACT_CONTENT_OK',name,'files='+str(count),digest,flush=True)
if __name__=='__main__':verify()
