#!/usr/bin/env python3
"""nak_idpin.py — owner-id continuity reference verifier (the paper's defense, end to end).

The stock keyless verifier pins the *mutable* SAN name. This tool pins the *immutable*
owner-id extension (Fulcio OID 1.3.6.1.4.1.57264.1.17) plus the issuer, and admits a
*changed* owner-id only via a predecessor-id-signed hand-off statement. Consequences:
  - a legitimately RENAMED owner (same id, new SAN name) is ACCEPTED (no false reject);
  - a RE-REGISTERED successor (new id, byte-identical SAN) is REJECTED (identity rebinding);
  - a legitimate ownership HANDOVER (new id) is admitted only by a hand-off the predecessor signed.

It extends the sigstore-python policy that already works (AllOf(OIDCIssuer,
OIDCSourceRepositoryOwnerIdentifier)); the owner-id/hand-off decision is split out so the
tool can report *why* and can express the hand-off exemption the stock policy cannot.

Usage:
  nak_idpin.py bundle TRUSTED_ROOT BUNDLE.jsonl ISSUER OWNER_ID [--handoff STMT SIG CERT CHAIN]
  nak_idpin.py cert   CERT.pem            ISSUER OWNER_ID [--handoff STMT SIG CERT CHAIN]
Exit 0 = ACCEPT, 1 = REJECT, 2 = usage/verification error (crypto failure).
"""
import sys, json
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

OWNER = "1.3.6.1.4.1.57264.1.17"   # SourceRepositoryOwnerIdentifier (immutable)
ISSUEROID = "1.3.6.1.4.1.57264.1.8"  # Issuer (v2)

def ext(cert, oid):
    """Decode a Fulcio DER UTF8String extension value (0x0c len bytes...) to str."""
    for e in cert.extensions:
        if e.oid.dotted_string == oid:
            v = e.value.value
            return (v[2:] if v[1] < 0x80 else v[2 + (v[1] & 0x7f):]).decode()
    return None

def verify_signed(chain, issuer, data, sig, cert):
    """A hand-off cert must chain to the same CA, carry the issuer ext, and have signed the data."""
    parent = {c.subject: c for c in chain}.get(cert.issuer)
    if parent is None:
        raise ValueError("hand-off leaf not issued by the pinned CA")
    cert.verify_directly_issued_by(parent)
    if ext(cert, ISSUEROID) != issuer:
        raise ValueError("hand-off issuer extension mismatch")
    cert.public_key().verify(sig, data, ec.ECDSA(hashes.SHA256()))

def handoff_ok(pinned, observed, issuer, ho):
    """ho = (STMT, SIG, CERT, CHAIN). Admit observed owner only if a cert whose owner-id == pinned
    signed a statement naming exactly pinned -> observed at this issuer."""
    stmt_b = open(ho[0], "rb").read(); sig = open(ho[1], "rb").read()
    hcert = x509.load_pem_x509_certificate(open(ho[2], "rb").read())
    chain = x509.load_pem_x509_certificates(open(ho[3], "rb").read())
    verify_signed(chain, issuer, stmt_b, sig, hcert)        # raises on bad signature / chain
    hid = ext(hcert, OWNER)
    if hid != pinned:
        return False, f"hand-off signed by owner id {hid}, not the pinned predecessor {pinned}"
    st = json.loads(stmt_b)
    if (st.get("from_owner_id") != pinned or st.get("to_owner_id") != observed
            or st.get("issuer") != issuer):
        return False, f"hand-off statement does not name {pinned} -> {observed} at {issuer}"
    return True, f"owner id {observed} admitted by a hand-off signed by predecessor {pinned}"

def decide(cert, issuer, pinned, ho):
    if ext(cert, ISSUEROID) != issuer and ext(cert, "1.3.6.1.4.1.57264.1.1") != issuer:
        return "REJECT", f"issuer mismatch (expected {issuer})"
    observed = ext(cert, OWNER)
    if observed == pinned:
        return "ACCEPT", f"owner id {observed} == pinned {pinned} (same principal; a rename keeps the id)"
    if ho is None:
        return "REJECT", f"owner id {observed} != pinned {pinned}, no hand-off (identity rebinding)"
    try:
        ok, why = handoff_ok(pinned, observed, issuer, ho)
    except Exception as e:
        return "REJECT", f"hand-off invalid: {type(e).__name__}: {e}"
    return ("ACCEPT" if ok else "REJECT"), why

def main(argv):
    if not argv:
        sys.exit(__doc__)
    mode = argv[0]; a = argv[1:]
    ho = None
    if "--handoff" in a:
        i = a.index("--handoff"); ho = tuple(a[i + 1:i + 5]); a = a[:i]
    if mode == "bundle":
        from sigstore.models import Bundle, TrustedRoot
        from sigstore.verify import Verifier, policy
        tr, bpath, issuer, pinned = a[:4]
        v = Verifier(trusted_root=TrustedRoot.from_file(tr))
        b = Bundle.from_json(open(bpath, "rb").read())
        # Full offline Sigstore verification (chain, SCT, Rekor inclusion proof + checkpoint,
        # cert-validity window at signing time, DSSE), enforcing only the immutable issuer here;
        # the owner-id continuity decision follows. Equivalent, when no hand-off is in play, to
        # AllOf(OIDCIssuer, OIDCSourceRepositoryOwnerIdentifier).
        try:
            v.verify_dsse(b, policy.OIDCIssuer(issuer))
        except Exception as e:
            print(f"CRYPTO FAIL: {type(e).__name__}: {e}"); sys.exit(2)
        print("crypto checklist: PASS (fulcio-chain, sct, rekor-inclusion+checkpoint, "
              "cert-validity-window, dsse)")
        cert = b.signing_certificate
    elif mode == "cert":
        cpath, issuer, pinned = a[:3]
        cert = x509.load_pem_x509_certificate(open(cpath, "rb").read())
        print("crypto checklist: (cert mode — policy only; signature/log checked by the signer tool)")
    else:
        sys.exit(__doc__)
    print(f"observed .1.17 = {ext(cert, OWNER)}   pinned = {pinned}")
    verdict, why = decide(cert, issuer, pinned, ho)
    print(f"VERDICT: {verdict} ({why})")
    sys.exit(0 if verdict == "ACCEPT" else 1)

if __name__ == "__main__":
    main(sys.argv[1:])
