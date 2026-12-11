"""SPEC Section 5 (H1-H5) and Section 7 (manual approval), on the local test CA."""
import datetime as dt
import json

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from localca import ISS, T0, LocalCA
from nakverify.handoff import Handoff
from nakverify.policy import Policy, decide_certificate

WF, REF = ".github/workflows/release.yml", "refs/heads/main"
POL = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=WF, ref=REF)
NB = "2026-11-16T18:42:28Z"
NB_T = dt.datetime(2026, 11, 16, 18, 42, 28, tzinfo=dt.timezone.utc)


def stmt(**kw):
    d = {"type": "owner-handover/v1", "issuer": ISS, "name": "lab-org", "from_owner_id": "1001",
         "to_owner_id": "1002", "not_before": NB}
    d.update(kw)
    return json.dumps(d, separators=(",", ":")).encode()


@pytest.fixture(scope="module")
def keys():
    return {k: ec.generate_private_key(ec.SECP256R1()) for k in ("P", "S", "X")}


@pytest.fixture(scope="module")
def world(ca, keys):
    w = {
        "P": ca.issue(owner_id="1001", key=keys["P"], not_before=T0),
        "S": ca.issue(owner_id="1002", repo_id="2002", key=keys["S"], not_before=NB_T),
        "X": ca.issue(owner_id="1003", repo_id="2003", key=keys["X"], not_before=NB_T),
    }
    return w


def ho(ca, keys, world, body=None, signer="P", cert=None, anchors=None, sign_body=None):
    body = stmt() if body is None else body
    sig = ca.sign(sign_body if sign_body is not None else body, key=keys[signer])
    return Handoff(body, sig, cert if cert is not None else world[signer], tuple(anchors or [ca.cert]))


def dec(world, h, who="S", pol=POL):
    return decide_certificate(world[who], pol, h)


def test_valid_handoff_admits_named_successor(ca, keys, world):
    d = dec(world, ho(ca, keys, world))
    assert d.accepted and d.code == "HANDOFF"


def test_no_handoff_rejects(world):
    assert decide_certificate(world["S"], POL).code == "OWNER_CHANGED"


def test_pinned_owner_needs_no_handoff(ca, keys, world):
    assert dec(world, ho(ca, keys, world), who="P").code == "SAME_OWNER"


def test_signed_by_successor_itself(ca, keys, world):
    assert dec(world, ho(ca, keys, world, signer="S")).code == "HANDOFF_NOT_FROM_PINNED"


def test_wrong_target(ca, keys, world):
    assert dec(world, ho(ca, keys, world, body=stmt(to_owner_id="1003"))).code == "HANDOFF_WRONG_TARGET"
    # the same statement presented by an owner other than its to_owner_id
    assert dec(world, ho(ca, keys, world), who="X").code == "HANDOFF_WRONG_TARGET"


def test_wrong_issuer_in_statement(ca, keys, world):
    assert dec(world, ho(ca, keys, world, body=stmt(issuer="https://gitlab.com"))).code == "HANDOFF_WRONG_ISSUER"


def test_wrong_predecessor_field(ca, keys, world):
    """Signed under 1001 but claims to hand over from another id."""
    pol = Policy(issuer=ISS, owner_ids=frozenset({"1001", "1005"}), workflow_path=WF, ref=REF)
    h = ho(ca, keys, world, body=stmt(from_owner_id="1005"))
    assert dec(world, h, pol=pol).code == "HANDOFF_WRONG_PREDECESSOR"


def test_wrong_pinned_id(ca, keys, world):
    """A valid P->S hand-off presented to a consumer that pins someone else."""
    pol = Policy(issuer=ISS, owner_ids=frozenset({"4242"}), workflow_path=WF, ref=REF)
    assert dec(world, ho(ca, keys, world), pol=pol).code == "HANDOFF_NOT_FROM_PINNED"


def test_signer_cert_from_other_issuer(ca, keys, world):
    c = ca.issue(owner_id="1001", issuer="https://gitlab.com", key=keys["P"], not_before=T0)
    assert dec(world, ho(ca, keys, world, cert=c)).code == "HANDOFF_CERT_ISSUER_MISMATCH"


def test_signer_cert_other_workflow(ca, keys, world):
    """H2: the hand-off authority is no wider than the signing authority."""
    c = ca.issue(owner_id="1001", key=keys["P"], not_before=T0,
                 san="https://github.com/lab-org/scratch/.github/workflows/any.yml@refs/heads/main")
    assert dec(world, ho(ca, keys, world, cert=c)).code == "HANDOFF_CERT_WORKFLOW_MISMATCH"


def test_signer_cert_missing_owner_id(ca, keys, world):
    c = ca.issue(owner_id=None, key=keys["P"], not_before=T0)
    assert dec(world, ho(ca, keys, world, cert=c)).code == "HANDOFF_CERT_OWNER_ID_MISSING"


def test_signer_not_issued_by_anchor(ca, keys, world):
    rogue = LocalCA("rogue")
    c = rogue.issue(owner_id="1001", key=keys["P"], not_before=T0)
    assert dec(world, ho(ca, keys, world, cert=c)).code == "HANDOFF_SIGNATURE_INVALID"
    assert dec(world, ho(ca, keys, world, cert=c, anchors=[rogue.cert, ca.cert])).code == "HANDOFF"


def test_tampered_statement(ca, keys, world):
    """Signature over one statement, presented with another."""
    h = ho(ca, keys, world, body=stmt(to_owner_id="1003"), sign_body=stmt())
    assert dec(world, h, who="X").code == "HANDOFF_SIGNATURE_INVALID"


def test_signature_by_other_key(ca, keys, world):
    h = Handoff(stmt(), ca.sign(stmt(), key=keys["X"]), world["P"], (ca.cert,))
    assert dec(world, h).code == "HANDOFF_SIGNATURE_INVALID"


@pytest.mark.parametrize("body", [
    stmt(type="owner-handover/v2"), stmt(name=""), stmt(from_owner_id="01001"), stmt(to_owner_id=" 1002"),
    stmt(to_owner_id="1001"), stmt(not_before="2026-11-16 18:42:28"), stmt(not_before="2026-11-16T18:42:28+00:00"),
    stmt(not_before="2026-13-16T18:42:28Z"), stmt(extra="x"),
    json.dumps({"type": "owner-handover/v1", "issuer": ISS, "name": "lab-org", "from_owner_id": 1001,
                "to_owner_id": "1002", "not_before": NB}).encode(),
    (b'{"type":"owner-handover/v1","issuer":"' + ISS.encode() + b'","name":"lab-org","from_owner_id":"1001",'
     b'"to_owner_id":"1003","to_owner_id":"1002","not_before":"' + NB.encode() + b'"}'),     # duplicate key
    b"[1,2]", b"\xff\xfe", b"",
])
def test_malformed_statement(ca, keys, world, body):
    assert dec(world, ho(ca, keys, world, body=body)).code == "HANDOFF_STATEMENT_MALFORMED"


def test_missing_member(ca, keys, world):
    d = json.loads(stmt())
    del d["name"]
    assert dec(world, ho(ca, keys, world, body=json.dumps(d).encode())).code == "HANDOFF_STATEMENT_MALFORMED"


# ---- time (H5)
def test_backdated_statement(ca, keys, world):
    assert dec(world, ho(ca, keys, world, body=stmt(not_before="2026-11-16T18:00:00Z"))).code == "HANDOFF_BACKDATED"


def test_statement_after_signer_validity(ca, keys, world):
    assert dec(world, ho(ca, keys, world, body=stmt(not_before="2026-11-16T19:30:00Z"))).code == "HANDOFF_BACKDATED"


def test_successor_cert_before_handoff(ca, keys, world):
    early = ca.issue(owner_id="1002", key=keys["S"], not_before=T0)       # issued 1 s before not_before
    assert decide_certificate(early, POL, ho(ca, keys, world)).code == "HANDOFF_NOT_YET_EFFECTIVE"


def test_stale_handoff(ca, keys, world):
    pol = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=WF, ref=REF, handoff_max_age_seconds=3600)
    late = ca.issue(owner_id="1002", key=keys["S"], not_before=NB_T + dt.timedelta(days=2))
    ok = ca.issue(owner_id="1002", key=keys["S"], not_before=NB_T + dt.timedelta(minutes=59))
    assert decide_certificate(late, pol, ho(ca, keys, world)).code == "HANDOFF_STALE"
    assert decide_certificate(ok, pol, ho(ca, keys, world)).code == "HANDOFF"
    assert decide_certificate(late, POL, ho(ca, keys, world)).code == "HANDOFF"   # no bound configured


def test_replay_is_idempotent_only_for_the_named_pair(ca, keys, world):
    h = ho(ca, keys, world)
    later_s = ca.issue(owner_id="1002", key=keys["S"], not_before=NB_T + dt.timedelta(days=30))
    assert decide_certificate(later_s, POL, h).code == "HANDOFF"     # same pair: by design
    assert dec(world, h, who="X").code == "HANDOFF_WRONG_TARGET"     # other successor
    pol_gl = Policy(issuer="https://gitlab.com", owner_ids=frozenset({"1001"}), workflow_path=WF, ref=REF)
    assert dec(world, h, pol=pol_gl).code == "ISSUER_MISMATCH"        # other issuer: the cert itself fails first


# ---- Section 7: chains, deleted predecessor, manual approval
def test_chain_not_followed(ca, keys, world):
    """1001 -> 1002 exists, and 1002 signs 1002 -> 1003; a consumer pinning 1001 does not follow the chain."""
    h2 = ho(ca, keys, world, body=stmt(from_owner_id="1002", to_owner_id="1003"), signer="S")
    assert dec(world, h2, who="X").code == "HANDOFF_NOT_FROM_PINNED"
    approved = Policy(issuer=ISS, owner_ids=frozenset({"1001", "1002"}), workflow_path=WF, ref=REF)
    assert dec(world, h2, who="X", pol=approved).code == "HANDOFF"


def test_deleted_predecessor_requires_manual_approval(world):
    """No hand-off can be produced: the verifier never admits the new id on its own."""
    assert decide_certificate(world["S"], POL, None).code == "OWNER_CHANGED"
    approved = Policy(issuer=ISS, owner_ids=frozenset({"1001", "1002"}), workflow_path=WF, ref=REF)
    assert decide_certificate(world["S"], approved, None).code == "SAME_OWNER"
