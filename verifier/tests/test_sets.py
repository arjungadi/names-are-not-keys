"""SPEC R9 and the laboratory backend (R10): every certificate, order independence, constraint combination."""
import itertools

from localca import ISS, LocalCA
from nakverify.backends import verify_lab
from nakverify.policy import Policy, decide_all

POL = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=".github/workflows/release.yml",
             ref="refs/heads/main")


def test_empty_set_rejected():
    d, per = decide_all([], POL)
    assert d.code == "EMPTY" and not d.accepted and per == []


def test_all_good(ca):
    d, _ = decide_all([ca.issue(), ca.issue()], POL)
    assert d.accepted


def test_one_bad_rejects_any_order(ca):
    good, bad = ca.issue(), ca.issue(owner_id="1002")
    for perm in itertools.permutations([good, good, bad]):
        d, per = decide_all(list(perm), POL)
        assert not d.accepted and d.code == "OWNER_CHANGED"
        assert sum(x.accepted for x in per) == 2


def test_constraints_come_from_one_certificate(ca):
    """Bypass 4: cert A has the pinned owner but another workflow; cert B has the workflow but another owner.
    A checker that looks for 'some cert with the owner' and 'some cert with the workflow' accepts the pair."""
    a = ca.issue(san="https://github.com/lab-org/pkg/.github/workflows/other.yml@refs/heads/main")
    b = ca.issue(owner_id="1002")
    for pair in ([a, b], [b, a]):
        d, per = decide_all(pair, POL)
        assert not d.accepted
        assert {x.code for x in per} == {"WORKFLOW_MISMATCH", "OWNER_CHANGED"}


def test_naive_union_would_accept(ca):
    """Documents the bypass: a union-of-fields check over the set accepts what per-certificate evaluation rejects."""
    from nakverify.policy import owner_id_of, parse_san
    a = ca.issue(san="https://github.com/lab-org/pkg/.github/workflows/other.yml@refs/heads/main")
    b = ca.issue(owner_id="1002")
    certs = [a, b]
    union_ok = any(owner_id_of(c) == "1001" for c in certs) and \
        any(parse_san(c)[2] == ".github/workflows/release.yml" for c in certs)
    assert union_ok
    assert not decide_all(certs, POL)[0].accepted


def test_lab_backend_crypto(ca, other_ca):
    c = ca.issue()
    art = b"artifact"
    d, _ = verify_lab([(c, art, ca.sign(art))], POL, [ca.cert])
    assert d.accepted
    d, _ = verify_lab([(c, art + b"x", ca.sign(art))], POL, [ca.cert])
    assert d.code == "CRYPTO_FAIL"
    d, _ = verify_lab([(c, art, ca.sign(art))], POL, [other_ca.cert])          # not issued by the anchor
    assert d.code == "CRYPTO_FAIL"
    leaf_as_anchor = ca.issue()
    d, _ = verify_lab([(c, art, ca.sign(art))], POL, [leaf_as_anchor])         # anchor is not a CA
    assert d.code == "CRYPTO_FAIL"
    d, _ = verify_lab([(ca.issue(eku=False), art, ca.sign(art))], POL, [ca.cert])
    assert d.code == "CRYPTO_FAIL"
    d, _ = verify_lab([], POL, [ca.cert])
    assert d.code == "EMPTY"


def test_lab_backend_crypto_precedes_policy(ca):
    """A forged signature on a certificate that would otherwise pass is a crypto failure, not an accept."""
    other = LocalCA("o")
    c = ca.issue()
    d, _ = verify_lab([(c, b"a", other.sign(b"a"))], POL, [ca.cert])
    assert d.code == "CRYPTO_FAIL"
