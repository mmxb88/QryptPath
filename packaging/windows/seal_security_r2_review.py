"""Encrypt the exact qualified R2 ZIP for restricted owner review, not public release."""
import hashlib,json,os,struct,sys
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding,rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FINGERPRINT="55de9b93283e3ce188b0c74cd500ad6d9dfca9c92c4612495a0d85a497683c30"
SOURCE="c78f3c0aaa89136de55a70b22ec264bbe13de1af"
MAGIC=b"QPR2SEAL1"
LIMIT=64*1024*1024
def require(ok,msg):
    if not ok:raise ValueError(msg)
def sha(raw):return hashlib.sha256(raw).hexdigest()
def encode(d):return json.dumps(d,sort_keys=True,separators=(",",":")).encode("ascii")
def oaep():return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=MAGIC)
def load_public(raw):
    require(sha(raw)==FINGERPRINT,"recipient key changed")
    key=serialization.load_pem_public_key(raw)
    require(isinstance(key,rsa.RSAPublicKey) and key.key_size==3072,"recipient key type")
    return key
def read(path,limit=LIMIT):
    p=Path(path)
    require(p.is_file() and 0<p.stat().st_size<=limit,"input size")
    return p.read_bytes()
def seal_bytes(data,key):
    session=AESGCM.generate_key(bit_length=256)
    nonce=os.urandom(12)
    header=encode(dict(schema="qryptpath-sealed-r2-1",source=SOURCE,recipient=FINGERPRINT,bytes=len(data),sha256=sha(data),nonce=nonce.hex(),wrapped_key=key.encrypt(session,oaep()).hex()))
    aad=MAGIC+struct.pack(">I",len(header))+header
    return aad+AESGCM(session).encrypt(nonce,data,aad)
def open_bytes(raw,key):
    require(raw.startswith(MAGIC) and len(raw)>len(MAGIC)+4,"envelope magic")
    n=struct.unpack(">I",raw[len(MAGIC):len(MAGIC)+4])[0]
    end=len(MAGIC)+4+n
    require(0<n<=8192 and end+16<len(raw),"envelope header")
    d=json.loads(raw[len(MAGIC)+4:end])
    require(d["schema"]=="qryptpath-sealed-r2-1" and d["source"]==SOURCE and d["recipient"]==FINGERPRINT,"envelope scope")
    pub=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
    require(sha(pub)==FINGERPRINT,"wrong private key")
    require(0<d["bytes"]<=LIMIT and len(raw)-end==d["bytes"]+16,"ciphertext length")
    data=AESGCM(key.decrypt(bytes.fromhex(d["wrapped_key"]),oaep())).decrypt(bytes.fromhex(d["nonce"]),raw[end:],raw[:end])
    require(len(data)==d["bytes"] and sha(data)==d["sha256"],"plaintext integrity")
    return data
def seal(archive,receipt,pub,dest):
    data=read(archive);r=json.loads(read(receipt,65536))
    require(r["schema"]=="qryptpath-notice-bearing-zip-2" and r["source"]==SOURCE and r["files"]==167 and r["notices"]==115 and r["native_window_smoke"] is True and r["redistribution_authorized"] is False and r["license_review_complete"] is False,"qualification scope")
    require(r["archive"]["sha256"]==sha(data) and r["archive"]["bytes"]==len(data),"candidate digest")
    sealed=seal_bytes(data,load_public(read(pub,8192)))
    with Path(dest).open("xb") as f:f.write(sealed)
    print("R2_SEALED_REVIEW_OK ciphertext_sha256="+sha(sealed)+" plaintext_sha256="+sha(data)+" plaintext_uploaded=false")
def unseal(archive,priv,dest):
    key=serialization.load_pem_private_key(read(priv,16384),password=None)
    data=open_bytes(read(archive,LIMIT+16384),key)
    with Path(dest).open("xb") as f:f.write(data)
    print("R2_UNSEALED_OK sha256="+sha(data)+" bytes="+str(len(data)))
if __name__=="__main__":
    if len(sys.argv)==6 and sys.argv[1]=="seal":seal(*sys.argv[2:])
    elif len(sys.argv)==5 and sys.argv[1]=="open":unseal(*sys.argv[2:])
    else:raise SystemExit("use seal ZIP RECEIPT PUBLIC_KEY OUTPUT or open SEALED PRIVATE_KEY OUTPUT")
