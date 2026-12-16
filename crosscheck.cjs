// Second implementation. Only for these known ASCII, integer-only inputs.
const fs = require('node:fs'), crypto = require('node:crypto');
const assert = require('node:assert/strict');
let last;
for (let v = 1; v <= 10; v++) {
  const {signed:s, signatures} = JSON.parse(fs.readFileSync('roots/'+v+'.root.json'));
  assert.equal(s.version,v);
  assert.equal(s._type,'root');
  const sorted = (_, x) => x && x.constructor === Object ?
    Object.fromEntries(Object.keys(x).sort().map(k=>[k,x[k]])) : x;
  const msg = Buffer.from(JSON.stringify(s, sorted).replace(/\\n/g,'\n'));
  function count(p) {
    const role = p.roles.root;
    const ok = new Set();
    for (const {keyid:id, sig} of signatures) {
      if (!role.keyids.includes(id)) continue;
      const k = p.keys[id];
      assert.equal(k.scheme,'ecdsa-sha2-nistp256');
      const raw = k.keyval.public;
      const pt = Buffer.from(raw,'hex');
      const key = raw.startsWith('-----') ? crypto.createPublicKey(raw) :
        crypto.createPublicKey({format:'jwk',key:{kty:'EC',crv:'P-256',
          x:pt.subarray(1,33).toString('base64url'), y:pt.subarray(33).toString('base64url')}});
      if (crypto.verify('sha256',msg,key,Buffer.from(sig,'hex'))) ok.add(id);
    }
    assert.equal(role.threshold,3);
    assert.ok(ok.size >= 3);
    return ok.size;
  }
  console.log(v,last ? count(last) : 0,count(s),crypto.createHash('sha256').update(msg).digest('hex'));
  last=s;
}
