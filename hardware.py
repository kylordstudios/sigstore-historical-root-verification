import hashlib, subprocess
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import serialization as ser

def check(ok):
    if not ok: raise ValueError("evidence mismatch")
def digest(b): return hashlib.sha256(b).hexdigest()
def fp(key): return digest(key.public_bytes(ser.Encoding.DER,ser.PublicFormat.SubjectPublicKeyInfo))
def cert(p): return x509.load_pem_x509_certificate(p.read_bytes())
ca=Path('ca.pem')
check(digest(cert(ca).public_bytes(ser.Encoding.DER))=='63ece914e54dd87915f34033c85af4c0696ba1512f8add66ced738331207b546')
d=Path('attestations')
rows=Path('upstream.tsv').read_text().splitlines()
check(len(rows)==18)
for row in rows:
    commit,path,h=row.split()
    b=(d/Path(path).name).read_bytes()
    check(hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==h)
ids={}
for line in Path('identities.log').read_text().splitlines():
    v,k,f,*_=line.split()
    if v.isdigit(): ids.setdefault(int(v),{})[f]=k
seen={}
for p in sorted(d.glob('*_key_cert.pem')):
    s=p.name.split('_')[0]
    device=d/(s+'_device_cert.pem')
    args=['openssl','verify','-no-CApath','-no-CAstore','-CAfile',str(ca),'-check_ss_sig','-untrusted']
    subprocess.run(args+[str(device),str(p)],check=True,capture_output=True)
    other=next(q for q in sorted(d.glob('*_device_cert.pem')) if q!=device)
    bad=subprocess.run(args+[str(other),str(p)],capture_output=True)
    check(bad.returncode!=0 and b'certificate signature failure' in bad.stderr)
    key=cert(p)
    raw=key.extensions.get_extension_for_oid(x509.ObjectIdentifier('1.3.6.1.4.1.41482.3.7')).value.value
    check(raw[0]==2 and raw[1]==len(raw)-2 and int.from_bytes(raw[2:],'big')==int(s))
    f=fp(key.public_key())
    check(f==fp(ser.load_pem_public_key((d/(s+'_pubkey.pem')).read_bytes())))
    seen[s]=f
    print(s,'chain PASS | different intermediate key rejected | SPKI',f)
    for v in (1,3,4,5): print(' v',v,ids[v].get(f,'NO MATCH'))
check(len(seen)==6 and set(seen.values())==set(ids[1])|set(ids[4]))
check(set(ids[3])-set(ids[4])=={seen['14454335']})
check(set(ids[4])-set(ids[3])=={seen['18158855']})
