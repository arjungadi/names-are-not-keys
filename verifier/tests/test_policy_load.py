"""SPEC R0: policy validation. An empty or malformed expected value never means "match anything"."""
import json
import pytest
from nakverify.policy import Policy, PolicyError, is_canonical_id

BASE = {"issuer": "https://token.actions.githubusercontent.com", "owner_ids": ["1001"],
        "workflow_path": ".github/workflows/release.yml", "ref": "refs/heads/main"}


def mk(**kw):
    d = dict(BASE)
    d.update(kw)
    return d


def test_valid():
    p = Policy.from_dict(BASE)
    assert p.owner_ids == frozenset({"1001"}) and p.repository_ids == frozenset()


@pytest.mark.parametrize("bad", [
    mk(issuer=""), mk(workflow_path=""), mk(ref=""), mk(owner_ids=[]), mk(owner_ids=[""]),
    mk(repository_ids=[""]), mk(issuer=None), mk(owner_ids="1001"), mk(owner_ids=[1001]),
    mk(repository_ids="2001"), mk(owner_ids=[["1001"]]), mk(owner_ids=[None]), mk(repository_ids=[{"a": 1}]),
    mk(handoff_max_age_seconds=0), mk(handoff_max_age_seconds=-5),
    mk(handoff_max_age_seconds=True), mk(handoff_max_age_seconds="60"), mk(extra="x"),
    mk(workflow_path="release.yml"), mk(workflow_path=".github/workflows/sub/release.yml"),
    mk(workflow_path=".github/workflows/"), mk(ref="main"), mk(ref="refs/"),
])
def test_rejected(bad):
    with pytest.raises(PolicyError):
        Policy.from_dict(bad)


@pytest.mark.parametrize("missing", ["issuer", "owner_ids", "workflow_path", "ref"])
def test_missing_member(missing):
    d = dict(BASE)
    del d[missing]
    with pytest.raises(PolicyError):
        Policy.from_dict(d)


@pytest.mark.parametrize("s,ok", [
    ("1", True), ("1001", True), ("123456789", True), ("9" * 20, True),
    ("0", False), ("01001", False), (" 1001", False), ("1001 ", False), ("1001\n", False), ("+1001", False),
    ("-1", False), ("1e3", False), ("1_001", False), ("١٠٠١", False),  # Arabic-Indic digits
    ("１００１", False), ("9" * 21, False), ("", False), (1001, False), (None, False),
])
def test_canonical_ids(s, ok):
    assert is_canonical_id(s) is ok


def test_json_duplicate_keys_rejected():
    txt = '{"issuer":"https://a","owner_ids":["1001"],"owner_ids":["666"],' \
          '"workflow_path":".github/workflows/r.yml","ref":"refs/heads/main"}'
    with pytest.raises(PolicyError, match="duplicate"):
        Policy.from_json(txt)


def test_json_roundtrip():
    assert Policy.from_json(json.dumps(BASE)).issuer == BASE["issuer"]
