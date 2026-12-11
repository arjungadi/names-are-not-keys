#!/usr/bin/env python3
"""C7: the id-pinned consumer (H2). Rejects a different owner id under the same SAN.

This is the defense as the paper proposes it, expressed with the only API that can
carry it: sigstore-python's extension policies. No CLI exposes this.

  C7-idpin.py <cert.pem|bundle.json> <expected-owner-id> <expected-san> <issuer>
Exit 0 = accept, 1 = reject. Prints the observed owner id either way.
"""
import sys, importlib.util, types
from cryptography import x509

def load_policy():
    try:
        from sigstore.verify import policy
        return policy
    except Exception:
        # Local fallback only if pyOpenSSL is broken in this environment; the policy
        # module itself never touches OpenSSL. Record in RUNLOG if this path is used.
        for m in ("OpenSSL", "OpenSSL.crypto", "OpenSSL.SSL"):
            sys.modules[m] = types.ModuleType(m)
        for n in ("X509","X509Store","X509StoreContext","X509StoreContextError",
                  "X509StoreFlags","load_certificate","FILETYPE_PEM","Error"):
            setattr(sys.modules["OpenSSL.crypto"], n, type(n, (object,), {}))
        import sigstore, os
        p = os.path.join(os.path.dirname(sigstore.__file__), "verify", "policy.py")
        spec = importlib.util.spec_from_file_location("sgpolicy", p)
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        sys.stderr.write("NOTE: loaded policy module in isolation (broken pyOpenSSL). Record this.\n")
        return mod

P = load_policy()
path, owner_id, san, issuer = sys.argv[1:5]

# Accept a PEM certificate or a Sigstore bundle (.json/.jsonl/.sigstore.json),
# using the same loader as decode_identity.py so the two tools always agree.
def _load(p):
    import json as _j, base64 as _b
    raw = open(p, "rb").read()
    if b"-----BEGIN CERTIFICATE-----" in raw:
        return x509.load_pem_x509_certificate(raw)
    first = next((l for l in raw.splitlines() if l.strip()), b"{}")
    b = _j.loads(first)                      # .jsonl: one bundle per line
    vm = b.get("verificationMaterial", b)
    der = (vm.get("certificate", {}) or {}).get("rawBytes")
    if der is None:
        chain = (vm.get("x509CertificateChain", {}) or {}).get("certificates") or []
        der = chain[0].get("rawBytes") if chain else None
    if der is None:
        raise SystemExit("%s: no leaf certificate found" % p)
    return x509.load_der_x509_certificate(_b.b64decode(der))

cert = _load(path)

pol = P.AllOf([
    P.Identity(identity=san, issuer=issuer),
    P.OIDCSourceRepositoryOwnerIdentifier(owner_id),
])
try:
    raw = cert.extensions.get_extension_for_oid(
        x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.17")).value.value
    observed = raw[2:].decode() if raw[:1] == b"\x0c" else raw.decode()
except Exception:
    observed = None
print(f"observed .1.17 = {observed}   pinned = {owner_id}")
try:
    pol.verify(cert)
    print("C7 VERDICT: ACCEPT"); sys.exit(0)
except Exception as e:
    print(f"C7 VERDICT: REJECT ({type(e).__name__}: {e})"); sys.exit(1)
