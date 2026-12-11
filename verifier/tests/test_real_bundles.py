"""Real production bundles of the self-owned runs (R1 P/S, E3-MIN P/S, PoC): full Sigstore verification against
the trust root captured in the run, plus the pin. The pin is taken from the predecessor's own certificate, as a
consumer records it at first trust; no identifier is hard-coded here."""
import json

import pytest

import real
from real import needs_originals, read
from nakverify.backends import load_bundle_docs, verify_bundles
from nakverify.policy import OID_REPO_ID, Policy, owner_id_of, parse_san
from nakverify.der import decode_utf8string
from nakverify.sigstore_check import crypto_only

ISS = "https://token.actions.githubusercontent.com"
CASES = [c for c in real.MANIFEST["cases"] if "S" in c]
ALL = real.MANIFEST["cases"]


def policy_from(cert, repo=False):
    _o, _r, path, ref = parse_san(cert)
    rid = None
    if repo:
        from cryptography import x509
        rid = decode_utf8string(cert.extensions.get_extension_for_oid(x509.ObjectIdentifier(OID_REPO_ID)).value.value)
    return Policy(issuer=ISS, owner_ids=frozenset({owner_id_of(cert)}), workflow_path=path, ref=ref,
                  repository_ids=frozenset({rid}) if rid else frozenset())


def verify(role, pol, artifact_role=None, raw=None):
    art = role["artifact"] if artifact_role is None else artifact_role["artifact"]
    return verify_bundles(raw if raw is not None else read(role["bundle"]), pol, real.path(role["trusted_root"]),
                          read(art) if art else None)[0]


@needs_originals
def test_manifest_hashes():
    assert real.check_manifest_hashes() == []


@needs_originals
@pytest.mark.parametrize("case", ALL, ids=[c["id"] for c in ALL])
def test_predecessor_accepted_crypto_passes(case):
    P = case["P"]
    pol = policy_from(real.leaf(read(P["bundle"])))
    assert [r["crypto"] for r in crypto_only(load_bundle_docs(read(P["bundle"])), real.path(P["trusted_root"]))] == ["PASS"]
    d = verify(P, pol)
    assert d.accepted and d.code == "SAME_OWNER"


@needs_originals
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_successor_rejected_crypto_passes(case):
    P, S = case["P"], case["S"]
    pc, sc = real.leaf(read(P["bundle"])), real.leaf(read(S["bundle"]))
    from cryptography import x509
    san = lambda c: c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.public_bytes()
    assert san(pc) == san(sc)                          # byte-identical SAN extension (the forgery)
    assert owner_id_of(pc) != owner_id_of(sc)
    assert [r["crypto"] for r in crypto_only(load_bundle_docs(read(S["bundle"])), real.path(S["trusted_root"]))] == ["PASS"]
    d = verify(S, policy_from(pc))
    assert not d.accepted and d.code == "OWNER_CHANGED"
    d = verify(S, policy_from(pc, repo=True))
    assert d.code == "REPO_ID_MISMATCH"                # the re-created repository also has a new .1.15
    # the successor's own pin accepts its own bundle (the decision concerns which owner signed; the bundle's validity is unaffected)
    assert verify(S, policy_from(sc)).accepted


@needs_originals
@pytest.mark.parametrize("case", [c for c in CASES if c["S"]["artifact"] and c["P"]["artifact"]],
                         ids=lambda c: c["id"])
def test_artifact_binding(case):
    P, S = case["P"], case["S"]
    d = verify(P, policy_from(real.leaf(read(P["bundle"]))), artifact_role=S)
    assert d.code == "ARTIFACT_NOT_COVERED"


@needs_originals
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_multi_bundle_sets(case):
    P, S = case["P"], case["S"]
    pol = policy_from(real.leaf(read(P["bundle"])))
    p, s = read(P["bundle"]).strip(), read(S["bundle"]).strip()
    tr = real.path(P["trusted_root"])
    assert verify_bundles(p + b"\n" + p + b"\n", pol, tr, None)[0].accepted
    for raw in (p + b"\n" + s + b"\n", s + b"\n" + p + b"\n"):
        d, per = verify_bundles(raw, pol, tr, None)
        assert not d.accepted and [x.accepted for x in per].count(True) == 1
    assert verify_bundles(b"", pol, tr, None)[0].code == "EMPTY"
    wrapped = json.dumps({"attestations": [{"bundle": json.loads(p)}, {"bundle": json.loads(s)}]}).encode()
    assert not verify_bundles(wrapped, pol, tr, None)[0].accepted


@needs_originals
def test_raw_gh_download_fails_closed():
    """gh attestation download returns two attestations; one has no transparency-log entry. Every attestation
    must verify, so the raw file is rejected (the R1 harness selected the provenance line; see records/R1/CORRECTIONS.md)."""
    case = [c for c in ALL if "raw_download_P" in c][0]
    pol = policy_from(real.leaf(read(case["P"]["bundle"])))
    d, per = verify_bundles(read(case["raw_download_P"]), pol, real.path(case["P"]["trusted_root"]), None)
    assert not d.accepted and len(per) == 2
    assert sorted(x.code for x in per) == ["CRYPTO_FAIL", "SAME_OWNER"]


@needs_originals
@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_tampered_bundle_is_crypto_failure(case):
    P = case["P"]
    doc = json.loads(read(P["bundle"]).splitlines()[0])
    sig = doc["dsseEnvelope"]["signatures"][0]["sig"]
    doc["dsseEnvelope"]["signatures"][0]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    d = verify_bundles(json.dumps(doc).encode(), policy_from(real.leaf(read(P["bundle"]))),
                       real.path(P["trusted_root"]), None)[0]
    assert d.code == "CRYPTO_FAIL"
