"""Differential tests against the library verifiers that can express an owner-id pin:
sigstore-python (policy objects, installed) and sigstore-go (a small driver binary, if NAKVERIFY_GO_VERIFY points at
one; its source is records/R2/harness/go_verify/main.go). sigstore-js is not installed on the test host and is not
exercised here (R2 recorded its behaviour)."""
import json
import os
import random
import subprocess

import pytest
from cryptography import x509
from sigstore.verify import policy as sp

import real
from localca import ISS
from nakverify.der import encode_utf8string
from nakverify.policy import Policy, decide_certificate, owner_id_of, parse_san
from real import needs_originals, read

POL = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=".github/workflows/release.yml",
             ref="refs/heads/main")
GO = os.environ.get("NAKVERIFY_GO_VERIFY")
REPORT = os.environ.get("NAKVERIFY_REPORT_DIR")


def sp_owner_accepts(cert, pinned="1001"):
    try:
        sp.OIDCSourceRepositoryOwnerIdentifier(pinned).verify(cert)
        return True
    except Exception:
        return False


ENCODINGS = {
    "canonical": encode_utf8string("1001"),
    "other-id": encode_utf8string("1002"),
    "trailing-byte": encode_utf8string("1001") + b"\x00",
    "trailing-tlv": encode_utf8string("1001") + encode_utf8string("1002"),
    "non-minimal-length": b"\x0c\x81\x041001",
    "wrong-tag-printable": b"\x13\x041001",
    "wrong-tag-octet": b"\x04\x041001",
    "raw-legacy": b"1001",
    "leading-zero-id": encode_utf8string("01001"),
    "whitespace-id": encode_utf8string(" 1001"),
    "arabic-indic-digits": encode_utf8string("١٠٠١"),
}


def test_owner_id_decoding_vs_sigstore_python(ca):
    """Property: our verifier is at least as strict as sigstore-python's owner-id policy (ours accepts => theirs
    accepts), and they agree on canonical encodings."""
    rows = []
    for name, raw in ENCODINGS.items():
        c = ca.issue(raw={"17": raw})
        ours = decide_certificate(c, POL).accepted
        theirs = sp_owner_accepts(c)
        rows.append({"encoding": name, "nakverify": ours, "sigstore_python": theirs})
        assert not (ours and not theirs), name
    assert {r["encoding"]: (r["nakverify"], r["sigstore_python"]) for r in rows}["canonical"] == (True, True)
    r = random.Random(20240509)
    for _ in range(400):
        raw = bytearray(encode_utf8string("1001"))
        for _ in range(r.randrange(1, 3)):
            op = r.randrange(3)
            if op == 0:
                raw[r.randrange(len(raw))] = r.randrange(256)
            elif op == 1:
                raw.append(r.randrange(256))
            else:
                raw = raw[:max(1, r.randrange(len(raw) + 1))]
        c = ca.issue(raw={"17": bytes(raw)})
        assert not (decide_certificate(c, POL).accepted and not sp_owner_accepts(c))


def test_multi_san_rejected(ca):
    """SPEC R3 requires exactly one URI general name."""
    san = "https://github.com/lab-org/pkg/.github/workflows/release.yml@refs/heads/main"
    c = ca.issue(sans=[x509.UniformResourceIdentifier(san), x509.UniformResourceIdentifier(san + "x")])
    assert decide_certificate(c, POL).code == "SAN_MALFORMED"


# ---------------------------------------------------------------- real bundles
CASES = [c for c in real.MANIFEST["cases"] if "S" in c]


def _sp_full(role, san, pinned):
    from sigstore.models import Bundle, TrustedRoot
    from sigstore.verify import Verifier
    v = Verifier(trusted_root=TrustedRoot.from_file(real.path(role["trusted_root"])))
    pol = sp.AllOf([sp.Identity(identity=san, issuer=ISS), sp.OIDCSourceRepositoryOwnerIdentifier(pinned)])
    try:
        v.verify_dsse(Bundle.from_json(read(role["bundle"]).splitlines()[0]), pol)
        return True
    except Exception:
        return False


def _go(role, san, pinned):
    r = subprocess.run([GO, real.path(role["trusted_root"]), real.path(role["bundle"]),
                        real.subject_sha256(read(role["bundle"])), san, ISS, pinned],
                       capture_output=True, text=True, timeout=120)
    return r.returncode == 0


def _ours(role, pinned_cert_owner, pc):
    from nakverify.backends import verify_bundles
    _o, _r, path, ref = parse_san(pc)
    pol = Policy(issuer=ISS, owner_ids=frozenset({pinned_cert_owner}), workflow_path=path, ref=ref)
    return verify_bundles(read(role["bundle"]), pol, real.path(role["trusted_root"]), None)[0].accepted


def _matrix(case, other):
    P, S = case["P"], case["S"]
    pc, sc = real.leaf(read(P["bundle"])), real.leaf(read(S["bundle"]))
    san = pc.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(
        x509.UniformResourceIdentifier)[0]
    out = {}
    for bname, role in (("P", P), ("S", S)):
        for pname, pid in (("pin-P", owner_id_of(pc)), ("pin-S", owner_id_of(sc))):
            out[f"{bname}/{pname}"] = (_ours(role, pid, pc), other(role, san, pid))
    return out


@needs_originals
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_real_vs_sigstore_python(case):
    m = _matrix(case, _sp_full)
    assert all(a == b for a, b in m.values()), m
    assert m["P/pin-P"] == (True, True) and m["S/pin-P"] == (False, False)
    _record(f"real-sigstore-python-{case['id']}", m)


@needs_originals
@pytest.mark.skipif(not GO, reason="NAKVERIFY_GO_VERIFY not set")
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_real_vs_sigstore_go(case):
    m = _matrix(case, _go)
    assert all(a == b for a, b in m.values()), m
    assert m["P/pin-P"] == (True, True) and m["S/pin-P"] == (False, False)
    _record(f"real-sigstore-go-{case['id']}", m)


def _record(name, m):
    if REPORT:
        json.dump({k: {"nakverify": a, "other": b} for k, (a, b) in m.items()},
                  open(os.path.join(REPORT, f"differential-{name}.json"), "w"), indent=1)
