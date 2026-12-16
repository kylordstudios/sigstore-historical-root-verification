"""Offline signature continuity check for the pinned Sigstore v1–10 corpus only."""
import hashlib
import json
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate field")
    return obj


def canonical(x):
    # OLPC style canonical JSON, including literal newlines inside PEM values.
    if isinstance(x, str):
        return '"' + x.replace('\\', '\\\\').replace('"', '\\"') + '"'
    if isinstance(x, list):
        return '[' + ','.join(map(canonical, x)) + ']'
    if isinstance(x, dict):
        return '{' + ','.join(canonical(k)+':'+canonical(x[k]) for k in sorted(x)) + '}'
    require(type(x) in (bool, int, type(None)), "unsupported primitive")
    return json.dumps(x)


def public(k):
    require(k['scheme'] == 'ecdsa-sha2-nistp256' and
            k['keytype'] in ('ecdsa-sha2-nistp256', 'ecdsa'), 'scheme')
    p = k['keyval']['public']
    if p.startswith('-----BEGIN PUBLIC KEY-----'):
        key = serialization.load_pem_public_key(p.encode())
    else:
        require(len(p) == 130 and p.startswith('04'), 'point encoding')
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(p))
    require(isinstance(key, ec.EllipticCurvePublicKey) and
            isinstance(key.curve, ec.SECP256R1), 'curve')
    return key


def quorum(root, policy, side):
    role = policy['roles']['root']
    ids, threshold = role['keyids'], role['threshold']
    require(type(threshold) is int and 0 < threshold <= len(set(ids)), 'threshold')
    message = canonical(root['signed']).encode()
    valid = set()
    for sig in root['signatures']:
        kid = sig['keyid']
        if kid in ids:
            key = public(policy['keys'][kid])
            try:
                key.verify(bytes.fromhex(sig['sig']), message, ec.ECDSA(hashes.SHA256()))
                valid.add(kid)
            except InvalidSignature:
                continue
    require(len(valid) >= threshold, side+' quorum')
    return len(valid)


def step(previous, root):
    s = root['signed']
    expected = previous['version'] + 1 if previous else 1
    require(s['_type'] == 'root' and type(s['version']) is int and
            s['version'] == expected, 'sequence')
    old = quorum(root, previous, 'previous') if previous else 0
    return old, quorum(root, s, 'self')


def inputs():
    rows = Path('sources.tsv').read_text().splitlines()
    require(len(rows) == 10, 'source count')
    for n, line in enumerate(rows, 1):
        name, blob, digest = line.split()
        require(name == f'roots/{n}.root.json', 'path')
        data = Path(name).read_bytes()
        require(hashlib.sha256(data).hexdigest() == digest, 'file digest')
        require(hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest() == blob, 'blob')
        yield json.loads(data, object_pairs_hook=unique)


if __name__ == '__main__':
    last = None
    for root in inputs():
        old, new = step(last, root)
        last = root['signed']
        require(last['roles']['root']['threshold'] == 3, 'unexpected threshold')
        print(last['version'], old, new, hashlib.sha256(canonical(last).encode()).hexdigest())
