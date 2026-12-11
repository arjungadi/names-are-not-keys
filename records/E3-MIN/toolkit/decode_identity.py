#!/usr/bin/env python3
"""Decode the identity-bearing fields of a Fulcio certificate, and diff two of them.

Fulcio writes .1.1-.1.6 as raw strings and .1.8+ as DER-encoded UTF8String
(Fulcio certificate specification). This handles both so the values are comparable.

  decode_identity.py cert...                 -> one table row per certificate
  decode_identity.py --diff before after     -> field-by-field changed/unchanged
  decode_identity.py --json cert...          -> machine-readable

Accepts PEM certificates and Sigstore bundles (.json / .sigstore / .sigstore.json).
Reads only; writes nothing.
"""
import sys, json, base64, argparse
from cryptography import x509

FIELDS = [
    ("SAN",      None,                            "identity the verifier pins"),
    (".1.8",     "1.3.6.1.4.1.57264.1.8",         "issuer"),
    (".1.9",     "1.3.6.1.4.1.57264.1.9",         "build signer URI (MUST)"),
    (".1.12",    "1.3.6.1.4.1.57264.1.12",        "source repo URI (mutable)"),
    (".1.15",    "1.3.6.1.4.1.57264.1.15",        "source repo ID (immutable)"),
    (".1.16",    "1.3.6.1.4.1.57264.1.16",        "source repo owner URI (mutable)"),
    (".1.17",    "1.3.6.1.4.1.57264.1.17",        "source repo owner ID (immutable)"),
    (".1.24",    "1.3.6.1.4.1.57264.1.24",        "token subject (raw sub)"),
]
LEGACY = {"1.3.6.1.4.1.57264.1.%d" % n for n in range(1, 7)}


def _decode(oid_str, raw):
    """.1.1-.1.6 are raw; .1.8+ are DER UTF8String (tag 0x0c)."""
    if oid_str not in LEGACY and len(raw) >= 2 and raw[0] == 0x0C:
        ln = raw[1]
        if ln < 0x80:
            return raw[2:2 + ln].decode("utf-8", "replace")
    return raw.decode("utf-8", "replace")


def load_cert(path):
    data = open(path, "rb").read()
    if b"-----BEGIN CERTIFICATE-----" in data:
        return x509.load_pem_x509_certificate(data)
    # Sigstore bundle: leaf cert is base64 DER under one of several shapes.
    b = json.loads(data)
    vm = b.get("verificationMaterial", b)
    der = None
    if "certificate" in vm:
        der = vm["certificate"].get("rawBytes")
    elif "x509CertificateChain" in vm:
        der = vm["x509CertificateChain"]["certificates"][0].get("rawBytes")
    if der is None:
        raise SystemExit("%s: no leaf certificate found in bundle" % path)
    return x509.load_der_x509_certificate(base64.b64decode(der))


def extract(path):
    c = load_cert(path)
    out = {"file": path}
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
        mails = san.get_values_for_type(x509.RFC822Name)
        out["SAN"] = uris[0] if uris else (mails[0] if mails else None)
        out["SAN_count"] = len(uris) + len(mails)
    except x509.ExtensionNotFound:
        out["SAN"] = None
        out["SAN_count"] = 0
    for label, oid, _ in FIELDS:
        if oid is None:
            continue
        try:
            raw = c.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid)).value.value
            out[label] = _decode(oid, raw)
        except x509.ExtensionNotFound:
            out[label] = None
    out["notBefore"] = c.not_valid_before_utc.isoformat()
    out["notAfter"] = c.not_valid_after_utc.isoformat()
    out["serial"] = hex(c.serial_number)
    # .1.24 immutable-subject regime is decidable offline: '@' cannot occur in
    # GitHub usernames or repository names (GitHub Docs, OpenID Connect reference).
    s = out.get(".1.24")
    out["sub_regime"] = ("immutable" if s and "@" in s else "name-only" if s else "absent")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("certs", nargs="+")
    ap.add_argument("--diff", action="store_true")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    rows = [extract(p) for p in a.certs]
    if a.json:
        print(json.dumps(rows, indent=2)); return
    if a.diff:
        if len(rows) != 2:
            raise SystemExit("--diff needs exactly two certificates (before, after)")
        b, af = rows
        print("field      before -> after                                         verdict")
        print("-" * 96)
        for label, _, desc in FIELDS:
            x, y = b.get(label), af.get(label)
            verdict = "UNCHANGED" if x == y else "CHANGED"
            print(f"{label:<10} {str(x)[:28]:<30}-> {str(y)[:28]:<26}{verdict:<10} ({desc})")
        print(f"\n.1.24 regime: {b['sub_regime']} -> {af['sub_regime']}")
        print(f"SAN entry count: {b['SAN_count']} -> {af['SAN_count']} (Fulcio spec requires exactly 1)")
        return
    for r in rows:
        print("=" * 78)
        print(r["file"])
        for label, _, desc in FIELDS:
            print(f"  {label:<8} {str(r.get(label)):<52} {desc}")
        print(f"  {'regime':<8} {r['sub_regime']:<52} .1.24 immutable-subject regime")
        print(f"  {'SANs':<8} {r['SAN_count']:<52} count (spec requires exactly 1)")


if __name__ == "__main__":
    main()
