#!/usr/bin/env python3
"""Mutation check: apply one deliberate defect at a time to a temporary copy of verifier/ and run the test suite.
Every mutant must be killed (some test fails). Usage: python3 bench/mutation_check.py [--json OUT]
The copy contains only verifier/, so the real-bundle tests are skipped unless NAKVERIFY_ORIGINALS is set (it is passed through)."""
import json, os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MUTANTS = [
    ("der: accept trailing bytes", "der.py", "if len(content) > length:", "if False:"),
    ("der: accept non-minimal long form", "der.py", "if length < 0x80:", "if False:"),
    ("der: accept any tag", "der.py", "if data[0] != UTF8STRING:", "if False:"),
    ("R2: skip issuer comparison", "policy.py", "if iss != policy.issuer:", "if False:"),
    ("R2: skip .1.1 cross-check", "policy.py", "if v1 != policy.issuer:", "if False:"),
    ("R3: skip workflow comparison", "policy.py", "if path != policy.workflow_path:", "if False:"),
    ("R3: skip ref comparison", "policy.py", "if ref != policy.ref:", "if False:"),
    ("R3: accept several SANs", "policy.py", "if len(names) != 1 or", "if len(names) < 1 or"),
    ("R5: skip repository pin", "policy.py", "if rid not in policy.repository_ids:", "if False:"),
    ("R6: missing owner id passes", "policy.py", 'raise _Reject("OWNER_ID_MISSING", "no .1.17 owner identifier (fail closed)")', "return next(iter(policy.owner_ids))"),
    ("R6: no canonical check", "policy.py", "if not is_canonical_id(oid):", "if False:"),
    ("R7: accept any owner", "policy.py", "if oid in policy.owner_ids:", "if True:"),
    ("R9: accept if any accepted", "policy.py", "bad = [(i, d) for i, d in enumerate(per) if not d.accepted]", "bad = [] if any(d.accepted for d in per) else [(0, per[0])]"),
    ("R9: empty set accepted", "policy.py", 'return Decision(REJECT, "EMPTY", "no certificate to verify (fail closed)"), []', 'return Decision(ACCEPT, "EMPTY", ""), []'),
    ("H1: skip statement signature", "handoff.py", "key.verify(h.signature, h.statement, ec.ECDSA(hashes.SHA256()))", "pass"),
    ("H1: skip issuance check", "handoff.py", "h.cert.verify_directly_issued_by(ca)", "pass"),
    ("H2: skip constraints on hand-off cert", "handoff.py", "p = check_constraints(h.cert, policy)", "p = __import__('nakverify.policy').policy.owner_id_of(h.cert)"),
    ("H2: hand-off from any owner", "handoff.py", "if p not in policy.owner_ids:", "if False:"),
    ("H3: allow duplicate keys", "handoff.py", "object_pairs_hook=_dupless", "object_pairs_hook=dict"),
    ("H3: skip type check", "handoff.py", 'if st["type"] != STATEMENT_TYPE:', "if False:"),
    ("H4: skip issuer binding", "handoff.py", 'if st["issuer"] != policy.issuer:', "if False:"),
    ("H4: skip predecessor binding", "handoff.py", 'if st["from_owner_id"] != p:', "if False:"),
    ("H4: skip target binding", "handoff.py", 'if st["to_owner_id"] != observed_owner_id:', "if False:"),
    ("H5a: skip back-dating check", "handoff.py", "if not (hb <= nb <= ha):", "if False:"),
    ("H5b: skip effective-time check", "handoff.py", "if cb < nb:", "if False:"),
    ("H5c: skip staleness bound", "handoff.py", "if policy.handoff_max_age_seconds is not None and", "if False and"),
    ("R10: skip artifact binding", "backends.py", "if digest not in subs:", "if False:"),
    ("R10: skip payload type", "backends.py", 'if ptype != "application/vnd.in-toto+json":', "if False:"),
    ("lab: skip artifact signature", "backends.py", "bad = lab_authentic(cert, anchors, art, sig)", "bad = None"),
]


def main():
    out = sys.argv[sys.argv.index("--json") + 1] if "--json" in sys.argv else None
    results = []
    for name, fname, old, new in MUTANTS:
        tmp = tempfile.mkdtemp(prefix="nakmut-")
        try:
            shutil.copytree(ROOT, os.path.join(tmp, "v"), ignore=shutil.ignore_patterns("__pycache__", ".coverage*"))
            p = os.path.join(tmp, "v", "nakverify", fname)
            src = open(p).read()
            assert src.count(old) == 1, f"mutant anchor not unique: {name}"
            open(p, "w").write(src.replace(old, new))
            env = dict(os.environ, NAKVERIFY_FUZZ_SCALE="1")
            r = subprocess.run([sys.executable, "-m", "pytest", "-x", "-q", "-p", "no:cacheprovider"],
                               cwd=os.path.join(tmp, "v"), capture_output=True, text=True, env=env, timeout=1800)
            killed = r.returncode != 0
            failing = [l.split(" ")[1] for l in r.stdout.splitlines() if l.startswith("FAILED ")][:1]
            results.append({"mutant": name, "killed": killed, "first_failing_test": failing[0] if failing else None})
            print(f"{'KILLED ' if killed else 'SURVIVED'}  {name}  {failing[0] if failing else ''}", flush=True)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    summary = {"mutants": len(results), "killed": sum(r["killed"] for r in results), "results": results}
    print(f"{summary['killed']}/{summary['mutants']} mutants killed")
    if out:
        json.dump(summary, open(out, "w"), indent=1)
    sys.exit(0 if summary["killed"] == summary["mutants"] else 1)


if __name__ == "__main__":
    main()
