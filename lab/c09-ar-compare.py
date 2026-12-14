"""Compare GNU archives member by member; include headers and symbol/string tables."""
import hashlib
from pathlib import Path
import sys

def sha(x):
    return hashlib.sha256(x).hexdigest()

def parts(data):
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not a regular GNU archive")
    pos, rows = 8, []
    while pos < len(data):
        hdr = data[pos:pos+60]
        if hdr[58:] != b"`\n":
            raise ValueError("invalid archive header")
        size = int(hdr[48:58])
        body = data[pos+60:pos+60+size]
        if len(body) != size:
            raise ValueError("truncated archive member")
        rows.append((hdr[:16].decode("ascii").strip(),sha(hdr),sha(body)))
        pos += 60+size+(size%2)
    if pos != len(data):
        raise ValueError("archive length mismatch")
    return rows

def names(root, fname):
    import subprocess
    return iter(subprocess.check_output(["ar","t",root/fname],text=True).splitlines())

def main():
    a,b=map(Path,sys.argv[1:])
    failed=False
    for f in ("crypto/buildinf.h","crypto-capabilities.txt","libcrypto.a","libssl.a"):
        aa,bb=(a/f).read_bytes(),(b/f).read_bytes()
        same=aa==bb
        print("COMPARE",f,sha(aa),sha(bb),"IDENTICAL" if same else "DIFFERENT")
        failed |= not same
        if f.endswith(".a"):
            pn,qn=parts(aa),parts(bb)
            ar,br=names(a,f),names(b,f)
            def tag(rows,it):
                # ar t prints only ordinary members, not symbol or filename tables.
                return [(name if name in {"/","//","/SYM64/"} else next(it),h,x) for name,h,x in rows]
            pl,ql=tag(pn,ar),tag(qn,br)
            diffs=0
            for i in range(max(len(pl),len(ql))):
                before=pl[i] if i<len(pl) else None
                after=ql[i] if i<len(ql) else None
                if before!=after:
                    diffs+=1
                    if diffs<=120:
                        print("MEMBER_MISMATCH",f,i,before,after)
            print("MEMBERS",f,len(pl),len(ql),"divergent",diffs)
    return 1 if failed else 0

if __name__=="__main__":
    raise SystemExit(main())
