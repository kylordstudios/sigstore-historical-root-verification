from pathlib import Path
import subprocess,hashlib
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
def digest(b):return hashlib.sha256(b).hexdigest()
def require(x):
    if not x: raise ValueError('unexpected result')
def read(p):return x509.load_pem_x509_certificate(p.read_bytes())
ca=Path('ca.pem')
require(digest(read(ca).public_bytes(Encoding.DER))=='63ece914e54dd87915f34033c85af4c0696ba1512f8add66ced738331207b546')
d=Path('attestations')
dev={p.name.split('_')[0]:p for p in sorted(d.glob('*_device_cert.pem'))}
require(len(dev)==6)
keys=set()
print('leaf_serial,intermediate_folder,identical_certificate,same_issuer_public_key,verified')
def spki(p):return read(p).public_key().public_bytes(Encoding.DER,PublicFormat.SubjectPublicKeyInfo)
for s,p in dev.items():
    leaf=d/(s+'_key_cert.pem')
    keys.add(spki(leaf))
    raw=read(leaf).extensions.get_extension_for_oid(x509.ObjectIdentifier('1.3.6.1.4.1.41482.3.7')).value.value
    require(raw[:2]==bytes([2,len(raw)-2]) and int.from_bytes(raw[2:],'big')==int(s))
    for t,q in dev.items():
        run=subprocess.run(['openssl','verify','-no-CApath','-no-CAstore','-CAfile',str(ca),'-check_ss_sig','-untrusted',str(q),str(leaf)],capture_output=True)
        ok=run.returncode==0
        require(ok or b'certificate signature failure' in run.stderr)
        print(s,t,int(p.read_bytes()==q.read_bytes()),int(spki(p)==spki(q)),int(ok),sep=',')
        require(ok==(spki(p)==spki(q)))
require(len(keys)==6)
