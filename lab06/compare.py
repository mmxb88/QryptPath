from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
from subprocess import check_output
import runpy, sys

def digest(path):
    return sha256(path.read_bytes()).hexdigest()

def represented(path, f, helpers):
    raw=path.joinpath(f).read_bytes()
    table=helpers["parts"](raw)
    labels=helpers["names"](path,f)
    return [(name if name in {"/","//","/SYM64/"} else next(labels),hdr,body) for name,hdr,body in table]

def pic(a,b,script):
    helpers=runpy.run_path(str(script))
    for f in ("crypto/buildinf.h","libcrypto.a","libssl.a"):
        print("PIC_COMPARE",f,digest(a/f),digest(b/f),flush=True)
        if f.endswith(".a"):
            x,y=represented(a,f,helpers),represented(b,f,helpers)
            assert len(x)==len(y) and all(i[0]==j[0] for i,j in zip(x,y)), "archive member order"
            dif=[(i[0],i[1]!=j[1],i[2]!=j[2]) for i,j in zip(x,y) if i!=j]
            print("PIC_MEMBER_DIFF",f,dif,flush=True)
    h=digest(a/"libcrypto.a")
    print("FINAL_LIBCRYPTO_MATCH_EXEC05",h=="d2c9c73812e8542baf43b09770a12f8c0f4497865757b04127cbfd2d08e19cf1")
    print("DUPLICATE_PIC_MATCH_EXEC05",digest(b/"libcrypto.a")=="4ce7782bea46c1a44d02ba75826602d1a278973ff5c40186d44dac71408cf63f")
    if digest(a/"libssl.a")!=digest(b/"libssl.a"):
        raise SystemExit("unexpected TLS archive difference")

def wheels(a,b):
    failed=False
    for model in "BC":
        p,q=[next((x/model/"wrapper/dist").glob("*.whl")) for x in (a,b)]
        hp,hq=digest(p),digest(q)
        print("WHEEL_REPRO",model,p.name,hp,hq,"IDENTICAL" if hp==hq else "DIFFERENT",flush=True)
        failed |= hp!=hq
        with ZipFile(p) as x, ZipFile(q) as y:
            if x.testzip() or y.testzip(): raise SystemExit("bad wheel CRC")
            xp={i.filename:(sha256(x.read(i)).hexdigest(),i.date_time,i.external_attr) for i in x.infolist()}
            yp={i.filename:(sha256(y.read(i)).hexdigest(),i.date_time,i.external_attr) for i in y.infolist()}
            for n in sorted(xp.keys()|yp.keys()):
                if n.endswith(".so") or n.endswith(("METADATA","WHEEL","RECORD")) or xp.get(n)!=yp.get(n):
                    print("WHEEL_MEMBER",model,n,xp.get(n),yp.get(n),flush=True)
        for root in (a,b):
            obj=next((root/model/"wrapper/probe/sqlcipher3").glob("*.so"))
            print("NATIVE_DEPS",model,digest(obj),[l.strip() for l in check_output(["readelf","-d",obj],text=True).splitlines() if "(NEEDED)" in l],flush=True)
    if failed: raise SystemExit("some definitive wheels not byte-reproducible")
if __name__=="__main__":
    mode,a,b,*args=sys.argv[1:]
    if mode=="pic": pic(Path(a),Path(b),Path(args[0]))
    elif mode=="wheels": wheels(Path(a),Path(b))
    else: raise SystemExit(2)
