#!/usr/bin/env python3
# Execute owner-change admission rules as verifiers on real Sigstore bundles (offline).
# usage: admission.py TRUSTED_ROOT PREDECESSOR_BUNDLE CANDIDATE_BUNDLE SAN ISSUER CURRENT_HOLDER_ID
# The candidate is first verified cryptographically under the stock name policy (SAN + issuer).
# Each rule then decides whether a candidate whose owner id differs from the pinned one is admitted.
import sys, json
from sigstore.models import Bundle, TrustedRoot
from sigstore.verify import Verifier, policy
from cryptography import x509

OWNER = "1.3.6.1.4.1.57264.1.17"
def owner_id(cert):
    for e in cert.extensions:
        if e.oid.dotted_string == OWNER:
            v = e.value.value
            return (v[2:] if v[1] < 0x80 else v[2 + (v[1] & 0x7f):]).decode()
def load(path):
    b = Bundle.from_json(open(path, "rb").read())
    t = int(json.loads(open(path).readline())["verificationMaterial"]["tlogEntries"][0]["integratedTime"])
    return b, t

tr, pred_path, cand_path, san, issuer, holder = sys.argv[1:7]
v = Verifier(trusted_root=TrustedRoot.from_file(tr))
name_pol = policy.Identity(identity=san, issuer=issuer)
pred, t_pred = load(pred_path)
cand, t_cand = load(cand_path)
v.verify_dsse(pred, name_pol)               # raises on failure
v.verify_dsse(cand, name_pol)
pin = owner_id(pred.signing_certificate)
got = owner_id(cand.signing_certificate)
gap_d = (t_cand - t_pred) / 86400.0
same = got == pin
print(f"pinned_owner_id={pin} candidate_owner_id={got} predecessor_time={t_pred} candidate_time={t_cand} gap_days={gap_d:.5f} current_holder_id={holder}")
def out(rule, ok): print(f"{rule:44s} {'ACCEPT' if ok else 'REJECT'}")
out("P0 reject any owner-id change", same)
# One signature per principal in these pairs: windows [t,t]; overlap iff the successor signed before the predecessor's last signature.
out("P1 exempt overlapping signing windows", same or t_cand <= t_pred)
for d in (0.02, 0.1, 1, 7, 30, 90, 180):
    out(f"P2 exempt if freeing gap < {d} d", same or (0 <= gap_d < d))
out("P3 exempt if candidate holds the name now", same or holder == got)
