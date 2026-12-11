"""SPEC §4 (R1-R8) on certificates from the local test CA: bypasses 1 and 3 of paper Section 8.1 and the repository
part of bypass 4 (bypass 2 and the combination part of bypass 4 are in test_sets.py)."""
import pytest
from cryptography import x509

from localca import ISS, P, SAN_P
from nakverify.der import encode_utf8string as enc
from nakverify.policy import Policy, decide_certificate

POL = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=".github/workflows/release.yml",
             ref="refs/heads/main")
POL_REPO = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=".github/workflows/release.yml",
                  ref="refs/heads/main", repository_ids=frozenset({"2001"}))


def code(cert, pol=POL):
    return decide_certificate(cert, pol).code


def test_baseline_accept(ca):
    d = decide_certificate(ca.issue(), POL)
    assert d.accepted and d.code == "SAME_OWNER" and d.owner_id == "1001"


# ---- the forgery and the rename
def test_successor_with_identical_names_rejected(ca):
    """S: every name-valued field equals P's (SAN, .1.16, .1.1/.1.8); only .1.17/.1.15 differ."""
    s = ca.issue(owner_id="1002", repo_id="2002")
    assert code(s) == "OWNER_CHANGED"


@pytest.mark.parametrize("san", [
    "https://github.com/lab-org-renamed/pkg/.github/workflows/release.yml@refs/heads/main",   # owner rename
    "https://github.com/lab-org/pkg-renamed/.github/workflows/release.yml@refs/heads/main",   # repo rename
    "https://github.com/LAB-ORG/Pkg/.github/workflows/release.yml@refs/heads/main",           # name case
])
def test_rename_accepted(ca, san):
    assert code(ca.issue(san=san)) == "SAME_OWNER"


# ---- bypass 1: a name-valued extension instead of .1.17
def test_owner_uri_extension_is_not_a_substitute(ca):
    """.1.16 (owner URI) contains the pinned owner's name but .1.17 is absent: fail closed."""
    c = ca.issue(owner_id=None)
    assert c.extensions.get_extension_for_oid(x509.ObjectIdentifier(P + "16"))
    assert code(c) == "OWNER_ID_MISSING"


def test_pinned_value_in_another_extension_is_ignored(ca):
    """The pinned number appears in .1.15 and .1.16, but .1.17 is the successor's."""
    c = ca.issue(owner_id="1002", repo_id="1001", raw={"16": enc("https://github.com/1001")})
    assert code(c) == "OWNER_CHANGED"


# ---- bypass 3: missing extension fails closed
@pytest.mark.parametrize("omit,expect", [(("17",), "OWNER_ID_MISSING"), (("8",), "ISSUER_MISSING")])
def test_missing_fails_closed(ca, omit, expect):
    assert code(ca.issue(omit=omit)) == expect


def test_missing_repo_id_with_repo_pin(ca):
    assert code(ca.issue(omit=("15",)), POL_REPO) == "REPO_ID_MISSING"


# ---- bypass 4, repository part: another repository of the same owner (.1.15 pin)
def test_other_repo_same_owner(ca):
    other = ca.issue(repo_id="2009", san="https://github.com/lab-org/other/.github/workflows/release.yml@refs/heads/main")
    assert code(other, POL) == "SAME_OWNER"          # documented residual of an owner-wide pin (same principal)
    assert code(other, POL_REPO) == "REPO_ID_MISMATCH"   # pinning .1.15 closes it
    assert code(ca.issue(), POL_REPO) == "SAME_OWNER"


def test_renamed_repo_keeps_repo_id(ca):
    c = ca.issue(san="https://github.com/lab-org/pkg-renamed/.github/workflows/release.yml@refs/heads/main")
    assert code(c, POL_REPO) == "SAME_OWNER"


# ---- workflow and ref constraints (bypass 4 is in test_sets.py)
@pytest.mark.parametrize("san,expect", [
    ("https://github.com/lab-org/pkg/.github/workflows/other.yml@refs/heads/main", "WORKFLOW_MISMATCH"),
    ("https://github.com/lab-org/pkg/.github/workflows/Release.yml@refs/heads/main", "WORKFLOW_MISMATCH"),
    ("https://github.com/lab-org/pkg/.github/workflows/release.yml@refs/heads/dev", "REF_MISMATCH"),
    ("https://github.com/lab-org/pkg/.github/workflows/release.yml@refs/heads/Main", "REF_MISMATCH"),
    ("https://github.com/lab-org/pkg/.github/workflows/release.yml@refs/tags/main", "REF_MISMATCH"),
    ("https://github.com/lab-org/pkg/.github/workflows/sub/release.yml@refs/heads/main", "SAN_MALFORMED"),
    ("https://github.com/lab-org/.github/workflows/release.yml@refs/heads/main", "SAN_MALFORMED"),
    ("https://gitlab.com/lab-org/pkg/.github/workflows/release.yml@refs/heads/main", "SAN_MALFORMED"),
    ("http://github.com/lab-org/pkg/.github/workflows/release.yml@refs/heads/main", "SAN_MALFORMED"),
    ("https://github.com/lab-org/pkg/.github/workflows/release.yml", "SAN_MALFORMED"),
    ("https://github.com/lab-org/pkg/.github/workflows/release.yml@main", "SAN_MALFORMED"),
])
def test_workflow_constraints(ca, san, expect):
    assert code(ca.issue(san=san)) == expect


def test_at_sign_in_ref_and_file(ca):
    pol = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=".github/workflows/r@x.yml",
                 ref="refs/heads/a@b")
    assert code(ca.issue(san="https://github.com/o/r/.github/workflows/r@x.yml@refs/heads/a@b"), pol) == "SAME_OWNER"


def test_multiple_or_non_uri_sans(ca):
    two = [x509.UniformResourceIdentifier(SAN_P), x509.UniformResourceIdentifier(SAN_P.replace("lab-org", "evil"))]
    assert code(ca.issue(sans=two)) == "SAN_MALFORMED"
    assert code(ca.issue(sans=[x509.RFC822Name("a@example.com")])) == "SAN_MALFORMED"


# ---- issuer scoping and case
@pytest.mark.parametrize("issuer", ["https://gitlab.com", "https://TOKEN.actions.githubusercontent.com",
                                    "https://token.actions.githubusercontent.com/", ISS + " "])
def test_issuer_scoping(ca, issuer):
    assert code(ca.issue(issuer=issuer)) == "ISSUER_MISMATCH"


def test_issuer_v1_disagrees(ca):
    assert code(ca.issue(issuer_v1="https://gitlab.com")) == "ISSUER_MISMATCH"


def test_issuer_v1_absent_ok(ca):
    assert code(ca.issue(omit=("1",))) == "SAME_OWNER"


def test_same_number_other_issuer_is_other_principal(ca):
    pol_gl = Policy(issuer="https://gitlab.com", owner_ids=frozenset({"1001"}),
                    workflow_path=".github/workflows/release.yml", ref="refs/heads/main")
    assert code(ca.issue(), pol_gl) == "ISSUER_MISMATCH"


# ---- DER and canonical-form edge cases inside certificates
@pytest.mark.parametrize("raw17,expect", [
    (b"\x13\x041001", "EXT_MALFORMED"),               # PrintableString
    (b"\x04\x041001", "EXT_MALFORMED"),               # OCTET STRING
    (b"1001", "EXT_MALFORMED"),                       # raw, as the legacy .1.1-.1.6 encoding
    (b"\x0c\x041001\x00", "EXT_MALFORMED"),           # trailing byte
    (b"\x0c\x81\x041001", "EXT_MALFORMED"),           # non-minimal length
    (b"\x0c\x051001", "EXT_MALFORMED"),               # truncated
    (b"\x0c\x0501001", "OWNER_ID_MALFORMED"),         # leading zero
    (b"\x0c\x05 1001", "OWNER_ID_MALFORMED"),
    (b"\x0c\x051001\n", "OWNER_ID_MALFORMED"),
    (enc("١٠٠١"), "OWNER_ID_MALFORMED"),
    (enc(""), "OWNER_ID_MALFORMED"),                  # empty value never matches
])
def test_owner_id_encoding(ca, raw17, expect):
    assert code(ca.issue(raw={"17": raw17})) == expect


def test_issuer_ext_wrong_tag(ca):
    assert code(ca.issue(raw={"8": b"\x16" + bytes([len(ISS)]) + ISS.encode()})) == "EXT_MALFORMED"


def test_duplicate_owner_extension(ca):
    c = ca.with_duplicate_owner_id("1001", "1002")
    assert code(c) == "CERT_MALFORMED"
    c2 = ca.with_duplicate_owner_id("1002", "1001")
    assert code(c2) == "CERT_MALFORMED"


def test_owner_id_list_is_exact(ca):
    pol = Policy(issuer=ISS, owner_ids=frozenset({"1001", "1003"}), workflow_path=".github/workflows/release.yml",
                 ref="refs/heads/main")
    assert code(ca.issue(owner_id="1003"), pol) == "SAME_OWNER"
    assert code(ca.issue(owner_id="100"), pol) == "OWNER_CHANGED"     # no prefix matching
    assert code(ca.issue(owner_id="10011"), pol) == "OWNER_CHANGED"


@pytest.mark.parametrize("kw", [dict(issuer="https://gitlab.com", issuer_v1=ISS),
                                dict(issuer="https://gitlab.com", omit=("1",))])
def test_issuer_v2_alone_decides(ca, kw):
    """.1.8 is the authoritative issuer: a matching legacy .1.1 does not rescue a wrong .1.8."""
    assert code(ca.issue(**kw)) == "ISSUER_MISMATCH"
