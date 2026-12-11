#!/usr/bin/env python3
# Lab verifier for owner handover. Checks: leaf chains to the lab CA, issuer extension (.1.8),
# ECDSA signature over the artifact by the leaf key; then one of two policies:
#   name : stock policy, certificate SAN must equal the pinned SAN
#   ph   : pinned owner id (.1.17); a different owner id is admitted only with a hand-off statement
#          signed by a certificate (same CA, same issuer) whose owner id equals the pinned id and whose
#          statement names exactly the candidate's owner id.
# usage: handover_verify.py CHAIN ISSUER ARTIFACT SIG CERT name SAN
#        handover_verify.py CHAIN ISSUER ARTIFACT SIG CERT ph OWNER_ID [HANDOFF_JSON HANDOFF_SIG HANDOFF_CERT]
#        add --bench N as the last argument to time N repetitions (prints median microseconds)
import sys, json, time, statistics
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

def ext(c, oid):
    for e in c.extensions:
        if e.oid.dotted_string == oid:
            v = e.value.value
            return (v[2:] if v[1] < 0x80 else v[2 + (v[1] & 0x7f):]).decode()
def load_chain(p):
    data = open(p, "rb").read()
    return x509.load_pem_x509_certificates(data)
def verify_signed(chain, issuer, data, sig, cert):
    issuers = {c.subject: c for c in chain}
    parent = issuers.get(cert.issuer)
    if parent is None: raise ValueError("leaf not issued by lab CA")
    cert.verify_directly_issued_by(parent)
    if ext(cert, "1.3.6.1.4.1.57264.1.8") != issuer: raise ValueError("issuer extension mismatch")
    cert.public_key().verify(sig, data, ec.ECDSA(hashes.SHA256()))
def decide(a):
    chain = load_chain(a[0]); issuer = a[1]
    art = open(a[2], "rb").read(); sig = open(a[3], "rb").read()
    cert = x509.load_pem_x509_certificate(open(a[4], "rb").read())
    verify_signed(chain, issuer, art, sig, cert)
    mode = a[5]
    if mode == "name":
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)[0]
        return ("ACCEPT", "SAN matches") if san == a[6] else ("REJECT", f"SAN {san} != pinned")
    pinned = a[6]; got = ext(cert, "1.3.6.1.4.1.57264.1.17")
    if got == pinned: return ("ACCEPT", f"owner id {got} == pinned")
    if len(a) < 10: return ("REJECT", f"owner id {got} != pinned {pinned}, no hand-off")
    stmt_bytes = open(a[7], "rb").read(); hsig = open(a[8], "rb").read()
    hcert = x509.load_pem_x509_certificate(open(a[9], "rb").read())
    verify_signed(chain, issuer, stmt_bytes, hsig, hcert)
    st = json.loads(stmt_bytes); hid = ext(hcert, "1.3.6.1.4.1.57264.1.17")
    if hid != pinned: return ("REJECT", f"hand-off signed by owner id {hid}, not pinned {pinned}")
    if st.get("from_owner_id") != pinned or st.get("to_owner_id") != got or st.get("issuer") != issuer:
        return ("REJECT", f"hand-off statement does not name {pinned} -> {got} at {issuer}")
    return ("ACCEPT", f"owner id {got} admitted by hand-off from {pinned}")
args = sys.argv[1:]
bench = None
if "--bench" in args:
    i = args.index("--bench"); bench = int(args[i + 1]); args = args[:i]
try:
    verdict, why = decide(args)
except Exception as e:
    verdict, why = "REJECT", f"{type(e).__name__}: {e}"
print(verdict, why)
if bench:
    ts = []
    for _ in range(bench):
        t0 = time.perf_counter_ns()
        try: decide(args)
        except Exception: pass
        ts.append((time.perf_counter_ns() - t0) / 1000)
    print(f"bench n={bench} median_us={statistics.median(ts):.1f} p90_us={sorted(ts)[int(0.9 * bench) - 1]:.1f}")
sys.exit(0 if verdict == "ACCEPT" else 1)
