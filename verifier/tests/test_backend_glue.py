"""The Sigstore-backend glue (SPEC R10) with sigstore-python's Bundle and Verifier replaced by stubs, so the checks
that wrap the cryptographic verification run without the real production bundles. The file also covers trust-anchor edge cases and the remaining policy-load branches."""
import datetime as dt
import hashlib
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import nakverify.backends as B
from localca import ISS, T0, LocalCA
from nakverify.der import encode_utf8string
from nakverify.handoff import Handoff
from nakverify.policy import Policy, PolicyError, decide_certificate, owner_id_of

POL = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=".github/workflows/release.yml",
             ref="refs/heads/main")
DOC = b'{"verificationMaterial": {}, "dsseEnvelope": {}}'


class FakeBundle:
    def __init__(self, cert):
        self.signing_certificate = cert


class StubVerifier:
    """Calls the policy on the certificate like sigstore-python does, then returns a chosen payload."""

    def __init__(self, ptype="application/vnd.in-toto+json", payload=None, crash=None, skip_policy=False):
        self.ptype, self.payload, self.crash, self.skip = ptype, payload, crash, skip_policy

    def verify_dsse(self, bundle, policy):
        if self.crash == "before":
            raise RuntimeError("chain invalid")
        if not self.skip:
            policy.verify(bundle.signing_certificate)
        if self.crash == "after":
            raise RuntimeError("inclusion proof invalid")
        return self.ptype, self.payload


@pytest.fixture()
def patched(monkeypatch, ca):
    cert = {"c": ca.issue()}
    import sigstore.models
    monkeypatch.setattr(sigstore.models.Bundle, "from_json", classmethod(lambda cls, b: FakeBundle(cert["c"])))
    return cert


def stmt(digest):
    return json.dumps({"_type": "https://in-toto.io/Statement/v1", "subject": [{"digest": {"sha256": digest}}]}).encode()


def run(v, art=None, raw=DOC):
    return B.verify_bundles(raw, POL, None, art, verifier=v)[0]


def test_glue_accept_and_binding(patched):
    art = b"bytes"
    good = stmt(hashlib.sha256(art).hexdigest())
    assert run(StubVerifier(payload=good), art).accepted
    assert run(StubVerifier(payload=stmt("00" * 32)), art).code == "ARTIFACT_NOT_COVERED"
    assert run(StubVerifier(payload=good), None).accepted                      # binding explicitly disabled
    assert run(StubVerifier(payload=b"not json"), art).code == "PAYLOAD_MALFORMED"
    assert run(StubVerifier(ptype="text/plain", payload=good), art).code == "PAYLOAD_TYPE"


def test_glue_crypto_failures(patched):
    assert run(StubVerifier(crash="before")).code == "CRYPTO_FAIL"
    assert run(StubVerifier(crash="after")).code == "CRYPTO_FAIL"              # policy passed, log check failed
    assert run(StubVerifier(skip_policy=True, payload=stmt("00" * 32))).code == "POLICY_NOT_EVALUATED"


def test_glue_policy_rejection_reported(patched, ca):
    patched["c"] = ca.issue(owner_id="1002")
    assert run(StubVerifier(payload=stmt("00" * 32))).code == "OWNER_CHANGED"


@pytest.mark.parametrize("raw,code", [(b"{not json\n", "INPUT_MALFORMED"), (b'{"a": 1}', "INPUT_MALFORMED"),
                                      (b"  \n", "EMPTY"), (b"[]", "EMPTY")])
def test_glue_input(patched, raw, code):
    assert run(StubVerifier(), raw=raw).code == code


def test_load_bundle_docs_forms():
    one = {"verificationMaterial": {}}
    assert len(B.load_bundle_docs(json.dumps(one).encode())) == 1
    assert len(B.load_bundle_docs(json.dumps([one, one]).encode())) == 2
    assert len(B.load_bundle_docs((json.dumps(one) + "\n\n" + json.dumps(one)).encode())) == 2
    assert len(B.load_bundle_docs(json.dumps({"attestations": [{"bundle": one}, one]}).encode())) == 2
    with pytest.raises(ValueError):
        B.load_bundle_docs(b'[{"bundle": 5}]')


# ---- trust anchors
def _leaf_from(issuer_name, key, owner="1001", eku=(ExtendedKeyUsageOID.CODE_SIGNING,), pub=None):
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    b = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(issuer_name)
         .public_key(pub or leaf_key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(T0).not_valid_after(T0 + dt.timedelta(minutes=10)))
    if eku:
        b = b.add_extension(x509.ExtendedKeyUsage(list(eku)), critical=False)
    b = b.add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(
        "https://github.com/lab-org/pkg/.github/workflows/release.yml@refs/heads/main")]), critical=True)
    for suf, v in (("8", ISS), ("17", owner)):
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.57264.1." + suf),
                                                       encode_utf8string(v)), critical=False)
    return b.sign(key, hashes.SHA256()), leaf_key


def test_anchor_with_same_subject_but_other_key(ca):
    """A rogue CA that copies the trusted CA's subject name must not be accepted (signature check, not names)."""
    rogue_key = ec.generate_private_key(ec.SECP256R1())
    leaf, k = _leaf_from(ca.cert.subject, rogue_key)
    art = b"a"
    d, _ = B.verify_lab([(leaf, art, k.sign(art, ec.ECDSA(hashes.SHA256())))], POL, [ca.cert])
    assert d.code == "CRYPTO_FAIL"


def test_anchor_without_ca_flag(ca):
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "not-a-ca")])
    notca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
             .serial_number(1).not_valid_before(T0).not_valid_after(T0 + dt.timedelta(days=1))
             .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True).sign(k, hashes.SHA256()))
    leaf, lk = _leaf_from(name, k)
    d, _ = B.verify_lab([(leaf, b"a", lk.sign(b"a", ec.ECDSA(hashes.SHA256())))], POL, [notca])
    assert d.code == "CRYPTO_FAIL"


def test_leaf_wrong_eku_and_key_type(ca):
    leaf, lk = _leaf_from(ca.cert.subject, ca.key, eku=(ExtendedKeyUsageOID.SERVER_AUTH,))
    d, _ = B.verify_lab([(leaf, b"a", lk.sign(b"a", ec.ECDSA(hashes.SHA256())))], POL, [ca.cert])
    assert d.code == "CRYPTO_FAIL"
    ed = ed25519.Ed25519PrivateKey.generate()
    leaf2, _ = _leaf_from(ca.cert.subject, ca.key, pub=ed.public_key())
    d, _ = B.verify_lab([(leaf2, b"a", ed.sign(b"a"))], POL, [ca.cert])
    assert d.code == "CRYPTO_FAIL"


# ---- remaining policy branches
def test_policy_load_branches(ca):
    with pytest.raises(PolicyError):
        Policy.from_dict(["not", "an", "object"])
    with pytest.raises(PolicyError):
        Policy(issuer=ISS, owner_ids=frozenset({"1"}), workflow_path=".github/workflows/r.yml", ref="refs/heads/m",
               repository_ids={"2"})
    with pytest.raises(PolicyError):
        Policy.from_json(b"\xff")
    pol = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=".github/workflows/release.yml",
                 ref="refs/heads/main", repository_ids=frozenset({"2001"}))
    assert decide_certificate(ca.issue(repo_id="02001"), pol).code == "REPO_ID_MALFORMED"
    assert decide_certificate(ca.issue(raw={"1": b"\xff\xfe"}), POL).code == "EXT_MALFORMED"
    assert decide_certificate(ca.issue(raw={"17": b"\x0c\x05"}), POL).code == "EXT_MALFORMED"
    with pytest.raises(ValueError):
        owner_id_of(ca.issue(raw={"17": b"\x13\x041001"}))
    assert owner_id_of(ca.issue(owner_id=None)) is None


def test_no_san_extension():
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([])
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "x")]))
         .public_key(k.public_key()).serial_number(2).not_valid_before(T0).not_valid_after(T0 + dt.timedelta(minutes=1))
         .add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.3.6.1.4.1.57264.1.8"), encode_utf8string(ISS)), critical=False)
         .sign(k, hashes.SHA256()))
    assert decide_certificate(c, POL).code == "SAN_MALFORMED"


def test_handoff_signer_with_ed25519_key(ca):
    """H1 requires an ECDSA signer key."""
    ed = ed25519.Ed25519PrivateKey.generate()
    signer, _ = _leaf_from(ca.cert.subject, ca.key, pub=ed.public_key())
    s = ca.issue(owner_id="1002", not_before=T0 + dt.timedelta(seconds=1))
    body = json.dumps({"type": "owner-handover/v1", "issuer": ISS, "name": "n", "from_owner_id": "1001",
                       "to_owner_id": "1002", "not_before": "2026-11-16T18:42:28Z"}).encode()
    d = decide_certificate(s, POL, Handoff(body, ed.sign(body), signer, (ca.cert,)))
    assert d.code == "HANDOFF_SIGNATURE_INVALID"


def test_anchor_without_basic_constraints(ca):
    k = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "no-bc")])
    nobc = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(3).not_valid_before(T0).not_valid_after(T0 + dt.timedelta(days=1)).sign(k, hashes.SHA256()))
    leaf, lk = _leaf_from(name, k)
    d, _ = B.verify_lab([(leaf, b"a", lk.sign(b"a", ec.ECDSA(hashes.SHA256())))], POL, [nobc])
    assert d.code == "CRYPTO_FAIL"


def test_handoff_signer_not_p256(ca):
    """H1: the signer key must be ECDSA P-256."""
    k384 = ec.generate_private_key(ec.SECP384R1())
    signer, _ = _leaf_from(ca.cert.subject, ca.key, pub=k384.public_key())
    s = ca.issue(owner_id="1002", not_before=T0 + dt.timedelta(seconds=1))
    body = json.dumps({"type": "owner-handover/v1", "issuer": ISS, "name": "n", "from_owner_id": "1001",
                       "to_owner_id": "1002", "not_before": "2026-11-16T18:42:28Z"}).encode()
    sig = k384.sign(body, ec.ECDSA(hashes.SHA256()))
    assert decide_certificate(s, POL, Handoff(body, sig, signer, (ca.cert,))).code == "HANDOFF_SIGNATURE_INVALID"


def test_backend_accept_summary_is_order_independent(ca):
    """SPEC Section 8: an accepted set whose certificates were accepted for different reasons reports MIXED_ACCEPT,
    whatever the order (P pinned, S admitted by a hand-off)."""
    kp, ks = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    p = ca.issue(owner_id="1001", key=kp, not_before=T0)
    s = ca.issue(owner_id="1002", repo_id="2002", key=ks, not_before=T0 + dt.timedelta(seconds=1))
    body = json.dumps({"type": "owner-handover/v1", "issuer": ISS, "name": "n", "from_owner_id": "1001",
                       "to_owner_id": "1002", "not_before": "2026-11-16T18:42:28Z"},
                      separators=(",", ":")).encode()
    h = Handoff(body, ca.sign(body, key=kp), p, (ca.cert,))
    out = set()
    for order in ([(p, kp), (s, ks)], [(s, ks), (p, kp)]):
        d, per = B.verify_lab([(c, b"x", ca.sign(b"x", key=k)) for c, k in order], POL, [ca.cert], h)
        assert d.accepted and {x.code for x in per} == {"SAME_OWNER", "HANDOFF"}
        out.add((d.code, d.owner_id))
    assert out == {("MIXED_ACCEPT", None)}


def test_backend_reason_code_is_order_independent(ca):
    good, a, b = ca.issue(), ca.issue(owner_id="1002"), ca.issue(owner_id=None)
    codes = set()
    for items in ([good, a, b], [b, a, good], [a, b, good]):
        d, _ = B.verify_lab([(c, b"x", ca.sign(b"x")) for c in items], POL, [ca.cert])
        codes.add(d.code)
    assert len(codes) == 1
