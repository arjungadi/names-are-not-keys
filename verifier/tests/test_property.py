"""Property-based and fuzz tests (seeded; stdlib random, so the run is reproducible without extra packages).
Set NAKVERIFY_FUZZ_SCALE (default 1) to multiply the iteration counts."""
import json
import os
import random

import pytest

from localca import ISS
from nakverify.der import DerError, decode_utf8string, encode_utf8string
from nakverify.handoff import parse_statement
from nakverify.policy import _Reject, Policy, decide_all, decide_certificate, is_canonical_id

SCALE = int(os.environ.get("NAKVERIFY_FUZZ_SCALE", "1"))
SEED = 20240509
WF, REF = ".github/workflows/release.yml", "refs/heads/main"


def rand_str(r):
    alphabet = ["0", "1", "9", "a", "Z", " ", "\n", "\x00", "/", "@", "é", "١", "１", "\U0001F600", "\x7f"]
    return "".join(r.choice(alphabet) for _ in range(r.choice([0, 1, 2, 5, 20, 127, 128, 129, 300])))


# ---------------------------------------------------------------- DER
def test_der_roundtrip():
    r = random.Random(SEED)
    for _ in range(5000 * SCALE):
        s = rand_str(r)
        assert decode_utf8string(encode_utf8string(s)) == s


def mutate(r, b):
    b = bytearray(b)
    op = r.randrange(6)
    if op == 0 and b:
        b[r.randrange(len(b))] = r.randrange(256)
    elif op == 1:
        b.insert(r.randrange(len(b) + 1), r.randrange(256))
    elif op == 2 and b:
        del b[r.randrange(len(b))]
    elif op == 3:
        b = b[:r.randrange(len(b) + 1)]
    elif op == 4:
        b += bytes(r.randrange(256) for _ in range(r.randrange(1, 4)))
    elif op == 5 and len(b) > 1:
        b[1] = r.choice([0x80, 0x81, 0x82, 0x84, 0x85, 0xFF, r.randrange(256)])
    return bytes(b)


def test_der_only_canonical_accepted():
    """For any byte string: the decoder either raises DerError or returns s with encode(s) == input.
    So exactly one encoding of each string is accepted, and nothing else is raised."""
    r = random.Random(SEED + 1)
    accepted = rejected = 0
    for _ in range(30000 * SCALE):
        base = encode_utf8string(rand_str(r))
        data = mutate(r, base) if r.random() < 0.9 else bytes(r.randrange(256) for _ in range(r.randrange(0, 12)))
        try:
            s = decode_utf8string(data)
        except DerError:
            rejected += 1
            continue
        assert encode_utf8string(s) == data
        accepted += 1
    assert accepted > 100 and rejected > 1000


def test_canonical_id_property():
    r = random.Random(SEED + 2)
    for _ in range(20000 * SCALE):
        s = rand_str(r) if r.random() < 0.5 else str(r.randrange(0, 10 ** r.randrange(1, 22)))
        ok = is_canonical_id(s)
        # oracle: ASCII digits only, no leading zero, 1..20 chars
        oracle = 1 <= len(s) <= 20 and all("0" <= ch <= "9" for ch in s) and s[0] != "0"
        assert ok == oracle, repr(s)


# ---------------------------------------------------------------- policy oracle on random certificates
OWNERS = ["1001", "1002", "01001", "", None, "10011"]
ISSUERS = [ISS, "https://gitlab.com", ISS.upper()]
SANS = ["https://github.com/lab-org/pkg/.github/workflows/release.yml@refs/heads/main",
        "https://github.com/renamed/pkg2/.github/workflows/release.yml@refs/heads/main",
        "https://github.com/lab-org/pkg/.github/workflows/other.yml@refs/heads/main",
        "https://github.com/lab-org/pkg/.github/workflows/release.yml@refs/heads/dev",
        "https://github.com/lab-org/.github/workflows/release.yml@refs/heads/main"]
REPOS = ["2001", "2002", None]


def oracle(owner, issuer, san, repo, pol):
    """Independent restatement of SPEC R2-R7 for the generated space (no hand-off)."""
    if issuer != pol.issuer:
        return False
    pre = "https://github.com/"
    if not san.startswith(pre):
        return False
    segs = san[len(pre):].split("/", 2)
    if len(segs) != 3 or not segs[0] or not segs[1] or not segs[2].startswith(".github/workflows/"):
        return False
    file_ref = segs[2][len(".github/workflows/"):]
    if "@" not in file_ref:
        return False
    f, ref = file_ref.split("@", 1)          # generated files contain no '@'
    if not f or "/" in f or not ref.startswith("refs/"):
        return False
    if ".github/workflows/" + f != pol.workflow_path or ref != pol.ref:
        return False
    if pol.repository_ids and (repo is None or repo not in pol.repository_ids):
        return False
    if owner is None or not is_canonical_id(owner):
        return False
    return owner in pol.owner_ids


@pytest.mark.parametrize("repo_pin", [False, True])
def test_policy_matches_oracle(ca, repo_pin):
    r = random.Random(SEED + 3 + repo_pin)
    pol = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=WF, ref=REF,
                 repository_ids=frozenset({"2001"}) if repo_pin else frozenset())
    for _ in range(300 * SCALE):
        o, i, s, rp = r.choice(OWNERS), r.choice(ISSUERS), r.choice(SANS), r.choice(REPOS)
        c = ca.issue(owner_id=o, issuer=i, san=s, repo_id=rp)
        assert decide_certificate(c, pol).accepted == oracle(o, i, s, rp, pol), (o, i, s, rp)


def test_rename_is_metamorphic(ca):
    """Changing only the SAN owner/repo segments never changes the verdict (names are not keys)."""
    r = random.Random(SEED + 5)
    pol = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=WF, ref=REF)
    for _ in range(200 * SCALE):
        o = r.choice(OWNERS)
        n1 = "".join(r.choice("abcXYZ-019") for _ in range(r.randrange(1, 12)))
        n2 = "".join(r.choice("abcXYZ-019") for _ in range(r.randrange(1, 12)))
        a = ca.issue(owner_id=o, san=f"https://github.com/{n1}/p/{WF}@{REF}")
        b = ca.issue(owner_id=o, san=f"https://github.com/{n2}/q/{WF}@{REF}")
        assert decide_certificate(a, pol).code == decide_certificate(b, pol).code


def test_set_semantics(ca):
    """decide_all == (non-empty and all accepted), for random multisets in random order."""
    r = random.Random(SEED + 6)
    pol = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=WF, ref=REF)
    pool = [ca.issue(), ca.issue(owner_id="1002"), ca.issue(san=SANS[2]), ca.issue(owner_id=None), ca.issue()]
    single = [decide_certificate(c, pol).accepted for c in pool]
    for _ in range(500 * SCALE):
        idx = [r.randrange(len(pool)) for _ in range(r.randrange(0, 6))]
        d, _ = decide_all([pool[i] for i in idx], pol)
        assert d.accepted == (bool(idx) and all(single[i] for i in idx))


def test_statement_parser_never_crashes():
    """Random JSON-ish statements: parse_statement either returns or raises its own _Reject."""
    r = random.Random(SEED + 7)
    keys = ["type", "issuer", "name", "from_owner_id", "to_owner_id", "not_before", "x"]
    vals = ["owner-handover/v1", ISS, "1001", "1002", "2026-11-16T18:42:28Z", "", 1001, None, [], {}, "01001"]
    for _ in range(5000 * SCALE):
        d = {k: r.choice(vals) for k in r.sample(keys, r.randrange(0, len(keys) + 1))}
        b = json.dumps(d).encode()
        if r.random() < 0.2:
            b = mutate(r, b)
        try:
            parse_statement(b)
        except _Reject as e:
            assert e.code == "HANDOFF_STATEMENT_MALFORMED"
