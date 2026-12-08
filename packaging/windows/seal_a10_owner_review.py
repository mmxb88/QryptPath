"""Restricted owner review envelope for a qualified A10 installer.

No release authorization or signing. The recipient must independently verify
the trusted GitHub receipt, and retain the private key outside GitHub.
"""
import argparse,base64,getpass,hashlib,json,os,re,struct
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import padding,rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC=b'QPA10SEAL1'
LIMIT=64*1024*1024
HEX=re.compile(r'[0-9a-f]{64}')
SOURCE=re.compile(r'[0-9a-f]{40}')
def require(ok,msg):
    if not ok:raise ValueError(msg)
def sha(data):return hashlib.sha256(data).hexdigest()
def canonical(d):return json.dumps(d,sort_keys=True,separators=(',',':'),allow_nan=False).encode('ascii')
def read(path,limit):
    with Path(path).open('rb') as f:data=f.read(limit+1)
    require(0<len(data)<=limit,'input size refused')
    return data
def write_new(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0),0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())
def public_bytes(key):
    return key.public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=MAGIC)
def qualify_receipt(r):
    require(r['schema']=='qryptpath-a10-installed-evidence-1' and SOURCE.fullmatch(r['source']) is not None,'receipt scope')
    require(type(r['files']) is int and r['files']==166,'payload coverage')
    for name in ('existing_destination_refused','extended_diagnostics_verified','external_data_preserved','untracked_data_preserved'):
        require(r[name] is True,'qualification incomplete')
    require(r['service_installed'] is False and r['redistribution_authorized'] is False,'evaluation scope')
    require(HEX.fullmatch(r['installer_sha256']) and HEX.fullmatch(r['executable_sha256']),'receipt digest')
def seal_bytes(data,receipt_raw,key):
    r=json.loads(receipt_raw);qualify_receipt(r)
    require(0<len(data)<=LIMIT and sha(data)==r['installer_sha256'],'installer digest mismatch')
    require(isinstance(key,rsa.RSAPublicKey) and key.key_size==3072,'RSA-3072 required')
    session=AESGCM.generate_key(bit_length=256);nonce=os.urandom(12)
    h=canonical(dict(schema='qryptpath-a10-owner-review-1',source=r['source'],recipient=sha(public_bytes(key)),bytes=len(data),sha256=sha(data),receipt_sha256=sha(receipt_raw),nonce=nonce.hex(),wrapped=key.encrypt(session,oaep()).hex()))
    aad=MAGIC+struct.pack('>I',len(h))+h
    return aad+AESGCM(session).encrypt(nonce,data,aad)
def open_bytes(raw,receipt_raw,key,expected_ciphertext_sha):
    require(HEX.fullmatch(expected_ciphertext_sha) and sha(raw)==expected_ciphertext_sha,'sealed digest mismatch')
    r=json.loads(receipt_raw);qualify_receipt(r)
    require(raw.startswith(MAGIC) and len(raw)>len(MAGIC)+4,'envelope magic')
    n=struct.unpack('>I',raw[len(MAGIC):len(MAGIC)+4])[0];end=len(MAGIC)+4+n
    require(0<n<=8192 and end+16<len(raw),'header bounds')
    h=json.loads(raw[len(MAGIC)+4:end])
    require(set(h)=={'schema','source','recipient','bytes','sha256','receipt_sha256','nonce','wrapped'} and canonical(h)==raw[len(MAGIC)+4:end],'canonical header required')
    require(h['schema']=='qryptpath-a10-owner-review-1' and h['source']==r['source'] and h['receipt_sha256']==sha(receipt_raw),'receipt binding')
    require(isinstance(key,rsa.RSAPrivateKey) and key.key_size==3072 and h['recipient']==sha(public_bytes(key.public_key())),'recipient mismatch')
    require(type(h['bytes']) is int and 0<h['bytes']<=LIMIT and len(raw)-end==h['bytes']+16,'ciphertext size')
    require(h['sha256']==r['installer_sha256'],'expected installer digest')
    nonce=bytes.fromhex(h['nonce']);wrapped=bytes.fromhex(h['wrapped'])
    require(len(nonce)==12 and len(wrapped)==384,'envelope parameter size')
    data=AESGCM(key.decrypt(wrapped,oaep())).decrypt(nonce,raw[end:],raw[:end])
    require(len(data)==h['bytes'] and sha(data)==r['installer_sha256'],'installer integrity')
    return data
def generate(private,public):
    require(not os.path.lexists(private) and not os.path.lexists(public),'new key paths required')
    password=getpass.getpass('New private-key passphrase: ')
    require(len(password)>=16 and password==getpass.getpass('Repeat passphrase: '),'passphrase mismatch or too short')
    key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    write_new(private,key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.BestAvailableEncryption(password.encode('utf-8'))))
    raw=public_bytes(key.public_key());write_new(public,raw)
    print('Public key SHA-256:',sha(raw))
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='op',required=True)
    g=sub.add_parser('generate');g.add_argument('private');g.add_argument('public')
    s=sub.add_parser('seal');s.add_argument('installer');s.add_argument('receipt');s.add_argument('public');s.add_argument('fingerprint');s.add_argument('output')
    o=sub.add_parser('open');o.add_argument('sealed');o.add_argument('receipt');o.add_argument('private');o.add_argument('ciphertext_sha256');o.add_argument('output')
    a=p.parse_args()
    if a.op=='generate':generate(a.private,a.public)
    elif a.op=='seal':
        raw=read(a.public,8192);key=serialization.load_pem_public_key(raw)
        require(HEX.fullmatch(a.fingerprint) and sha(raw)==a.fingerprint and raw==public_bytes(key),'recipient fingerprint mismatch')
        sealed=seal_bytes(read(a.installer,LIMIT),read(a.receipt,65536),key)
        write_new(a.output,sealed);print('A10_OWNER_SEALED_OK ciphertext_sha256='+sha(sealed))
    else:
        key=serialization.load_pem_private_key(read(a.private,16384),password=getpass.getpass('Private-key passphrase: ').encode('utf-8'))
        data=open_bytes(read(a.sealed,LIMIT+16384),read(a.receipt,65536),key,a.ciphertext_sha256)
        write_new(a.output,data);print('A10_OWNER_OPEN_OK installer_sha256='+sha(data))
if __name__=='__main__':main()
