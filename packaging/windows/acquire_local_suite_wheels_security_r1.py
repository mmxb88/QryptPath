"""Acquire exact Windows wheels and nonbinary license evidence, without installing them."""
import hashlib,json,os,re,sys,sysconfig,subprocess,urllib.request,zipfile
from pathlib import Path
PINS={"rotki-pysqlcipher3":"2026.12.1","pyinstaller":"6.22.3","pyinstaller-hooks-contrib":"2026.10","altgraph":"0.17.5","packaging":"26.4","pefile":"2024.8.26","pywin32-ctypes":"0.2.3","setuptools":"84.2.1","cryptography":"51.0.1","cffi":"2.1.1","pycparser":"3.12"}
KNOWN={"cffi":"3222ba5d678f80a030e6afbcc33dc1ae5cb45facabb61cee2c7016b8432fde48","pycparser":"a076f3f489b39b43ed13563a1dafe42447445bec2e294154ec5c57fcdda4c85e","rotki-pysqlcipher3":"159798fd6bd19267934c40d25e78ca2934c74ae19bbb1856a8455003e8b37345","pyinstaller":"500bd58c7bf7e584a8435adccbd763a0b918d5c12b08d74ff50fd79b2915458b","pyinstaller-hooks-contrib":"dfc3cde20a7ce6c92e803016e66eed4b7050467e2c5f886a3745d89b258c6d6d","altgraph":"f3a22400bce1b0c701683820ac4f3b159cd301acab067c51c653e06961600597","packaging":"81383611a09c1bc0b08b76e0fd5829d7c6824c65b27a6aee339da133f4233ea2","pefile":"76f8b485dcd3b1bb8166f1128d395fa3d87af26360c2358fb75b80019b957c6f","pywin32-ctypes":"8a1513379d709975552d202d942d9837758905c8d01eb82b8bcc30918929e7b8","setuptools":"ca140b45d5325a9478f880e351484f62fef15f336462e449ca0c03c873d589c2"}
def sha(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def main(root):
    if sys.platform!="win32" or sys.version_info[:3]!=(3,14,10) or sysconfig.get_platform()!="win-amd64":
        raise ValueError("exact Windows x64 interpreter required")
    root=Path(root).absolute()
    root.mkdir(exist_ok=False)
    wheels=root/"wheels";wheels.mkdir()
    evidence=root/"evidence";evidence.mkdir()
    notices=evidence/"wheel-notices";notices.mkdir()
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(("PIP_","PYTHON"))}
    env["PIP_CONFIG_FILE"]=os.devnull
    records={}
    for name,version in sorted(PINS.items()):
        before=set(wheels.iterdir())
        subprocess.run([sys.executable,"-I","-m","pip","--isolated","--disable-pip-version-check","--no-input","download","--index-url","https://pypi.org/simple","--only-binary=:all:","--no-deps","--no-cache-dir","--dest",str(wheels),name+"=="+version],env=env,check=True,timeout=90)
        added=set(wheels.iterdir())-before
        if len(added)!=1:raise ValueError("one wheel required")
        p=added.pop()
        if not re.fullmatch(r"[A-Za-z0-9_.-]+\.whl",p.name):raise ValueError("wheel name")
        url=f"https://pypi.org/pypi/{name}/{version}/json"
        with urllib.request.urlopen(url,timeout=30) as response:
            if response.geturl()!=url:raise ValueError("metadata redirect")
            raw=response.read(4194305)
        if len(raw)>4194304:raise ValueError("metadata capacity")
        data=json.loads(raw)
        if data["info"]["version"]!=version or re.sub(r"[-_.]+","-",data["info"]["name"]).lower()!=name:
            raise ValueError("metadata identity")
        matches=[x for x in data["urls"] if x["filename"]==p.name and x["packagetype"]=="bdist_wheel" and not x.get("yanked")]
        h=sha(p)
        if len(matches)!=1 or matches[0]["digests"]["sha256"]!=h or matches[0]["size"]!=p.stat().st_size or (name in KNOWN and KNOWN[name]!=h):
            raise ValueError("wheel hash or identity refused")
        found=[]
        with zipfile.ZipFile(p) as z:
            members=z.infolist()
            if len(members)>20000 or len({m.filename for m in members})!=len(members):raise ValueError("wheel member capacity")
            for m in members:
                parts=m.filename.lower().split("/")
                last=parts[-1]
                if m.is_dir() or not any(x.endswith(".dist-info") for x in parts) or not ("licenses" in parts or last.startswith(("license","copying","notice","copyright"))):
                    continue
                if m.file_size>2097152 or len(found)>=128:raise ValueError("notice capacity")
                body=z.read(m)
                dest=notices/(name+"-"+str(len(found)+1)+".txt")
                dest.write_bytes(body)
                found.append(dict(member=m.filename,file=dest.name,sha256=sha(dest),bytes=len(body)))
        records[name]=dict(version=version,filename=p.name,sha256=h,bytes=p.stat().st_size,notice_candidates=found,previous_hash_matched=name in KNOWN)
        print("WHEEL_REVIEW",name,version,h,"notices="+str(len(found)),flush=True)
    lock=dict(schema="qryptpath-local-wheel-review-1",python="3.14.10",platform="win-amd64",wheels=records,license_review_complete=False,redistribution_authorized=False)
    (evidence/"wheel-review.json").write_text(json.dumps(lock,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    (evidence/"requirements-locked.txt").write_text("".join(f"{n}=={r['version']} --hash=sha256:{r['sha256']}\n" for n,r in sorted(records.items())),encoding="ascii")
    print("LOCAL_WHEEL_REVIEW_OK wheels=11 prior_hashes=10 new_hashes=1 redistribution_authorized=false")
if __name__=="__main__":main(sys.argv[1])
