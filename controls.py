from copy import deepcopy
import verify as v
import json

roots = list(v.inputs())
def reject(label, reason, run):
    try:
        run()
    except ValueError as error:
        v.require(str(error) == reason, str(error))
        print('REJECT', label, '|', reason)
        return
    raise RuntimeError(label)

for i, original in enumerate(roots):
    prev = roots[i-1]['signed'] if i else None
    altered = deepcopy(original)
    altered['signed']['expires'] = '2099-01-01T00:00:00Z'
    reject(f'v{i+1} altered expiry', 'previous quorum' if i else 'self quorum',
           lambda: v.step(prev, altered))
    if i >= 2:
        reject(f'v{i+1} skipped predecessor', 'sequence',
               lambda: v.step(roots[i-2]['signed'], original))

for n in (5, 9):
    p = roots[n-2]['signed']
    r = deepcopy(roots[n-1])
    old, new = [[s for s in r['signatures'] if s['keyid'] in
                 policy['roles']['root']['keyids']] for policy in (p,r['signed'])]
    for a,b,side in [(2,3,'previous'),(3,2,'self')]:
        r['signatures'] = old[:a]+new[:b]+[old[0],new[0]]*3
        reject(f'v{n} {a} old {b} new plus duplicates',side+' quorum',lambda:v.step(p,r))
    r['signatures'] = old[:3]+new[:3]
    v.require(v.step(p,r)==(3,3),'boundary')
    print('ACCEPT',n,'exactly 3+3')
r = deepcopy(roots[0])
r['signatures'] = r['signatures'][:1]*5
reject('repeated ID', 'self quorum', lambda:v.step(None,r))
r = deepcopy(roots[2])
r['signatures'][0]['sig'] = '00'
reject('damaged signature at threshold','previous quorum',lambda:v.step(roots[1]['signed'],r))
k = deepcopy(next(iter(roots[0]['signed']['keys'].values())))
k['keyval']['public'] = '04'
reject('short point','point encoding',lambda:v.public(k))
reject('duplicate JSON', 'duplicate field',lambda:json.loads('{"version":1,"version":2}',object_pairs_hook=v.unique))
for i in (0,4,8):
    s=roots[i]['signed']
    for kid in s['roles']['root']['keyids']:
        k=s['keys'][kid]
        print('KEY',i+1,kid,v.hashlib.sha256(v.canonical(k).encode()).hexdigest()==kid,
              v.hashlib.sha256(v.public(k).public_bytes(v.serialization.Encoding.DER,
              v.serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest())
