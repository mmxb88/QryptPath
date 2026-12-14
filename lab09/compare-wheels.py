import hashlib,json,pathlib,sys,zipfile
def hd(b): return hashlib.sha256(b).hexdigest()
def collect(path):
    with zipfile.ZipFile(path) as arc:
        if arc.testzip() is not None or len(arc.namelist())!=len(set(arc.namelist())):
            raise ValueError("invalid wheel archive")
        return {i.filename:[hd(arc.read(i)),i.date_time,i.external_attr,i.compress_type] for i in arc.infolist()}
def main(label,a,b):
    pa,pb=map(pathlib.Path,(a,b))
    u,v=collect(pa),collect(pb)
    changes={k:[u.get(k),v.get(k)] for k in sorted(u.keys() | v.keys()) if u.get(k)!=v.get(k)}
    selected={k:h for k,h in u.items() if k.endswith((".pyd","/METADATA","/RECORD","/WHEEL","/LICENSE"))}
    x,y=hd(pa.read_bytes()),hd(pb.read_bytes())
    print("C09_WINDOWS_REPRO " + json.dumps(dict(candidate=label,one=x,two=y,member_differences=changes,
                                               reference_members=selected),sort_keys=True))
    if x!=y or changes:
        raise SystemExit(4)
if __name__=="__main__": main(*sys.argv[1:])
