"""CLI exit codes (SPEC §8): 0 accept, 1 reject, 2 usage/input error. Runs main() in-process; one test runs the module
entry point in a subprocess, and one runs bundle mode on the real R1 bundles."""
import json
import os
import subprocess
import sys

import pytest

import real
from real import needs_originals

HERE = os.path.dirname(os.path.abspath(__file__))
FX = os.path.join(HERE, "fixtures", "r3b")
VERIFIER = os.path.dirname(HERE)


def run(*args):
    """In-process (so coverage sees the CLI); SystemExit from argparse is mapped to its code."""
    import contextlib, io
    from nakverify.cli import main
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        try:
            rc = main(list(args))
        except SystemExit as e:
            rc = e.code
    return rc, buf.getvalue()


def test_module_entry_point():
    r = subprocess.run([sys.executable, "-m", "nakverify", "lab"], cwd=VERIFIER, capture_output=True, text=True,
                       timeout=60)
    assert r.returncode == 2


@pytest.fixture()
def lab_policy(tmp_path):
    p = tmp_path / "policy.json"
    p.write_text(json.dumps({"issuer": "http://127.0.0.1:8098", "owner_ids": ["1001"],
                             "workflow_path": ".github/workflows/release.yml", "ref": "refs/heads/main"}))
    return str(p)


def f(n):
    return os.path.join(FX, n)


def lab(policy, who, *extra):
    return run("lab", "--policy", policy, "--ca", f("chain.pem"), "--artifact", f(f"artifact-{who}.txt"),
               "--sig", f(f"artifact-{who}.sig"), f(f"cert-{who}.pem"), *extra)


def ho(name):
    return ["--handoff", f(f"handoff-{name}.json"), f(f"handoff-{name}.sig"), f(f"handoff-{name}.cert.pem"),
            f("chain.pem")]


def test_lab_exit_codes(lab_policy):
    assert lab(lab_policy, "P")[0] == 0
    assert lab(lab_policy, "Pr")[0] == 0
    rc, out = lab(lab_policy, "S")
    assert rc == 1 and json.loads(out)["code"] == "OWNER_CHANGED"
    assert lab(lab_policy, "S", *ho("P-to-1002"))[0] == 0
    assert lab(lab_policy, "S", *ho("S-self"))[0] == 1
    assert lab(lab_policy, "S", *ho("P-to-1003"))[0] == 1


def test_bad_policy_is_error(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text(json.dumps({"issuer": "", "owner_ids": ["1001"], "workflow_path": ".github/workflows/r.yml",
                             "ref": "refs/heads/main"}))
    rc, out = lab(str(p), "P")
    assert rc == 2 and json.loads(out)["verdict"] == "ERROR"


def test_usage_error_is_2():
    assert run("lab")[0] == 2
    assert run("nonsense")[0] == 2


def test_missing_file_is_2(lab_policy):
    rc, _ = run("lab", "--policy", lab_policy, "--ca", f("chain.pem"), "--artifact", "/nonexistent",
                "--sig", f("artifact-P.sig"), f("cert-P.pem"))
    assert rc == 2


@needs_originals
def test_bundle_mode(tmp_path):
    case = [c for c in real.MANIFEST["cases"] if c["id"] == "R1-release-fixture"][0]
    pc = real.leaf(real.read(case["P"]["bundle"]))
    from nakverify.policy import owner_id_of
    pol = tmp_path / "p.json"
    pol.write_text(json.dumps({"issuer": "https://token.actions.githubusercontent.com", "owner_ids": [owner_id_of(pc)],
                               "workflow_path": ".github/workflows/release.yml", "ref": "refs/heads/main"}))
    for role, want in (("P", 0), ("S", 1)):
        r = case[role]
        rc, _ = run("bundle", "--policy", str(pol), "--trusted-root", real.path(r["trusted_root"]),
                    "--artifact", real.path(r["artifact"]), "--quiet", real.path(r["bundle"]))
        assert rc == want
        rc, out = run("crypto", "--trusted-root", real.path(r["trusted_root"]), real.path(r["bundle"]))
        assert rc == 0 and json.loads(out)[0]["crypto"] == "PASS"
    rc, _ = run("bundle", "--policy", str(pol), "--trusted-root", real.path(case["P"]["trusted_root"]),
                real.path(case["P"]["bundle"]))              # neither --artifact nor --no-artifact-binding
    assert rc == 2
