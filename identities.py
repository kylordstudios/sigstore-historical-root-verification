import verify as v
prior = set()
for i,r in enumerate(v.inputs(),1):
    s = r['signed']
    current = set()
    for kid in s['roles']['root']['keyids']:
        k = s['keys'][kid]
        v.require(v.hashlib.sha256(v.canonical(k).encode()).hexdigest()==kid, 'key ID')
        der = v.public(k).public_bytes(v.serialization.Encoding.DER,
                                       v.serialization.PublicFormat.SubjectPublicKeyInfo)
        fp = v.hashlib.sha256(der).hexdigest()
        print(i,kid,fp,k['keytype'],'PEM' if k['keyval']['public'].startswith('-') else 'hex')
        current.add(fp)
    v.require(len(current)==5, 'distinct public keys')
    print('retained',i,len(prior & current))
    prior=current
