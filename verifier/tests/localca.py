"""A local, in-memory test CA that issues certificates with Fulcio's extensions. Keys exist only in memory for the
duration of a test run; nothing is written to disk and no network is used."""
import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from nakverify.der import encode_utf8string

P = "1.3.6.1.4.1.57264.1."
ISS = "https://token.actions.githubusercontent.com"
T0 = dt.datetime(2026, 11, 16, 18, 42, 27, tzinfo=dt.timezone.utc)
SAN_P = "https://github.com/lab-org/pkg/.github/workflows/release.yml@refs/heads/main"


def _oid(s):
    return x509.ObjectIdentifier(s)


class LocalCA:
    def __init__(self, name="nakverify-test-ca"):
        self.key = ec.generate_private_key(ec.SECP256R1())
        subj = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, name)])
        self.cert = (x509.CertificateBuilder().subject_name(subj).issuer_name(subj)
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(T0 - dt.timedelta(days=1)).not_valid_after(T0 + dt.timedelta(days=365))
                     .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                     .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                     .sign(self.key, hashes.SHA256()))
        self.leaf_key = ec.generate_private_key(ec.SECP256R1())

    def issue(self, *, owner_id="1001", repo_id="2001", issuer=ISS, issuer_v1=None, san=SAN_P, sans=None,
              not_before=T0, minutes=10, raw=None, omit=(), eku=True, key=None, extra=()):
        """Issue a leaf. `owner_id`/`repo_id`/`issuer` are encoded canonically unless `raw` overrides
        {oid_suffix: bytes}. `omit` drops extensions by suffix ('1','8','15','16','17'). `sans` overrides the SAN
        general names. `issuer_v1` defaults to `issuer` (raw bytes, as Fulcio's legacy .1.1)."""
        key = key or self.leaf_key
        b = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(self.cert.subject)
             .public_key(key.public_key()).serial_number(x509.random_serial_number())
             .not_valid_before(not_before).not_valid_after(not_before + dt.timedelta(minutes=minutes))
             .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True))
        if eku:
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
        gns = sans if sans is not None else [x509.UniformResourceIdentifier(san)]
        b = b.add_extension(x509.SubjectAlternativeName(gns), critical=True)
        owner_seg = san.split("/")[3] if san.startswith("https://github.com/") and san.count("/") > 3 else "x"
        vals = {
            "1": (issuer_v1 if issuer_v1 is not None else issuer).encode(),
            "8": encode_utf8string(issuer),
            "15": encode_utf8string(repo_id) if repo_id is not None else None,
            "16": encode_utf8string(f"https://github.com/{owner_seg}"),
            "17": encode_utf8string(owner_id) if owner_id is not None else None,
        }
        vals.update(raw or {})
        for suf, v in vals.items():
            if suf in omit or v is None:
                continue
            b = b.add_extension(x509.UnrecognizedExtension(_oid(P + suf), v), critical=False)
        for oid, v in extra:
            b = b.add_extension(x509.UnrecognizedExtension(_oid(oid), v), critical=False)
        return b.sign(self.key, hashes.SHA256())

    def sign(self, data: bytes, key=None) -> bytes:
        return (key or self.leaf_key).sign(data, ec.ECDSA(hashes.SHA256()))

    # ---- certificates that a builder refuses to make: patch the TBS and re-sign
    def resign(self, tbs: bytes) -> x509.Certificate:
        sig = self.key.sign(tbs, ec.ECDSA(hashes.SHA256()))
        alg = bytes.fromhex("300a06082a8648ce3d040302")          # ecdsa-with-SHA256
        bit = b"\x03" + _len(len(sig) + 1) + b"\x00" + sig
        body = tbs + alg + bit
        return x509.load_der_x509_certificate(b"\x30" + _len(len(body)) + body)

    def with_duplicate_owner_id(self, first="1001", second="1002"):
        """A certificate that contains .1.17 twice (RFC 5280 forbids it). Built by issuing .1.17 and a placeholder
        .1.99 (same OID length), then renaming the placeholder's OID to .1.17 in the TBS and re-signing."""
        c = self.issue(owner_id=first, extra=[(P + "99", encode_utf8string(second))])
        old = b"\x06" + bytes([len(_oid_der(P + "99"))]) + _oid_der(P + "99")
        new = b"\x06" + bytes([len(_oid_der(P + "17"))]) + _oid_der(P + "17")
        tbs = c.tbs_certificate_bytes
        assert tbs.count(old) == 1 and len(old) == len(new)
        return self.resign(tbs.replace(old, new))

    def pem(self):
        return self.cert.public_bytes(serialization.Encoding.PEM)


def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _oid_der(dotted):
    arcs = [int(x) for x in dotted.split(".")]
    out = bytes([40 * arcs[0] + arcs[1]])
    for a in arcs[2:]:
        enc = [a & 0x7F]
        a >>= 7
        while a:
            enc.append(0x80 | (a & 0x7F))
            a >>= 7
        out += bytes(reversed(enc))
    return out
