#!/usr/bin/env python3
# sigstore-python, offline against a pinned trusted root.
# usage: py_verify.py TRUSTED_ROOT BUNDLE ARTIFACT|- SAN ISSUER [OWNER_ID]
import sys, json, hashlib
from sigstore.models import Bundle, TrustedRoot
from sigstore.verify import Verifier, policy
tr, bundle_path, artifact, san, issuer = sys.argv[1:6]
owner_id = sys.argv[6] if len(sys.argv) > 6 else None
v = Verifier(trusted_root=TrustedRoot.from_file(tr))
b = Bundle.from_json(open(bundle_path, "rb").read())
pol = policy.Identity(identity=san, issuer=issuer)
if owner_id:
    pol = policy.AllOf([pol, policy.OIDCSourceRepositoryOwnerIdentifier(owner_id)])
try:
    _, payload = v.verify_dsse(b, pol)
    subj = json.loads(payload)["subject"][0]["digest"]["sha256"]
    if artifact != "-":
        got = hashlib.sha256(open(artifact, "rb").read()).hexdigest()
        if got != subj:
            print(f"REJECT subject digest mismatch: statement {subj} artifact {got}"); sys.exit(1)
    print(f"ACCEPT subject.sha256={subj}"); sys.exit(0)
except Exception as e:
    print(f"REJECT {type(e).__name__}: {e}"); sys.exit(1)
