# Sigstore TUF roots 1–10

Independent, AI-assisted research by Nicholas M. Kornoelje for [Sigstore issue 1802](https://github.com/sigstore/root-signing/issues/1802). This is a historical test fixture. It cannot establish the identity of the original key holders, authorize the initial 3-of-5 policy or replace a production TUF client.

## Reproduce offline

Use Linux with Python 3.12, cryptography 50.0.0, Node.js 24, OpenSSL 3 and GNU coreutils. Install dependencies in an isolated environment using `python -m pip install -r requirements.txt` if needed. From the repository root run:

```sh
sh check.sh
```

The command checks file hashes and compares fresh computations with the included records. The manifest detects corruption. Authenticate the starting root separately before relying on continuity. Compare ca.pem with [Yubico's published CA](https://developers.yubico.com/PKI/yubico-piv-ca-1.pem) through a trusted channel.

## Results and interpretation

- Python and Node agree on canonical payload hashes and signature counts. Each of nine successive roots met the prior and incoming thresholds separately per [TUF §5.3](https://theupdateframework.github.io/specification/latest/#update-root). The columns in python.log give version, prior count (zero for v1), self count and SHA-256 of the signed payload. controls.log includes 26 expected rejections and two boundary successes.
- One key changed at v4. The v5 switch to PEM and v9 change of key type preserved the underlying keys. identities.log compares DER SPKI hashes. Authorization uses each version's own key IDs.
- Six attestation chains verified. Four 2021 intermediate files are identical. Of 36 pairings in matrix.csv, six original and twelve cross-folder pairings with identical intermediate certificates succeeded. All 18 pairings with distinct issuer keys failed. The serial extensions on the six leaf certificates differ. This supports hardware generation. It leaves human custody unresolved.
- The two verification scripts share input files, authoring environment and cryptographic dependencies. AI assisted with code, execution, analysis and preparation. These checks do not assess current repository freshness, revocation or deployment safety.

## Source records

[Sigstore root-signing](https://github.com/sigstore/root-signing/tree/34073f5c904bd7f5cbe9857171ef4fabd863c689/metadata/root_history) supplied the unmodified root files. sources.tsv lists local path, Git blob ID and file SHA-256. upstream.tsv gives the commit, original ceremony path and blob ID for each attestation file in the same repository. See LICENSE.sigstore for upstream licensing. The CA is from Yubico. This project has no official Sigstore endorsement.
