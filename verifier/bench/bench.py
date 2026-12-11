#!/usr/bin/env python3
"""Hand-off overhead benchmark (paper Section 8.4). Usage: python3 bench/bench.py [--out results.json] [--n 500]
                                                                           [--trials 5] [--r3b-verifier PATH]

What is measured, per iteration, end to end as in the sealed R3b benchmark: read the PEM/statement/signature files
from disk, parse them, verify the leaf against the laboratory CA, verify the artifact signature, apply the policy,
and (with hand-off) verify the predecessor-signed statement. The inputs are the sealed R3b laboratory material in tests/fixtures/r3b (byte-identical to the sealed run), and the two cases are P (the pinned owner, which needs no hand-off) and S (the new owner, admitted by the P -> 1002 hand-off). The statistic is the median and p90 (p90 = sorted[int(0.9 n) - 1], as in R3b) of
n timed iterations after 20 warm-up iterations, repeated `trials` times; the reported value is the median over
trials of the per-trial medians. Optionally also runs the sealed R3b verifier (handover_verify.py) on the same
inputs, to repeat the paper's R3b measurement on this host."""
import argparse
import json
import os
import platform
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
FX = os.path.join(ROOT, "tests", "fixtures", "r3b")
ISS = "http://127.0.0.1:8098"

import warnings
warnings.filterwarnings("ignore", message="Attribute's length must be")


def f(n):
    return os.path.join(FX, n)


def once(who, with_handoff):
    from cryptography import x509
    from nakverify.backends import verify_lab
    from nakverify.handoff import Handoff
    from nakverify.policy import Policy
    pol = Policy(issuer=ISS, owner_ids=frozenset({"1001"}), workflow_path=".github/workflows/release.yml",
                 ref="refs/heads/main")
    anchors = x509.load_pem_x509_certificates(open(f("chain.pem"), "rb").read())
    cert = x509.load_pem_x509_certificate(open(f(f"cert-{who}.pem"), "rb").read())
    ho = None
    if with_handoff:
        ho = Handoff(open(f("handoff-P-to-1002.json"), "rb").read(), open(f("handoff-P-to-1002.sig"), "rb").read(),
                     x509.load_pem_x509_certificate(open(f("handoff-P-to-1002.cert.pem"), "rb").read()), tuple(anchors))
    d, _ = verify_lab([(cert, open(f(f"artifact-{who}.txt"), "rb").read(), open(f(f"artifact-{who}.sig"), "rb").read())],
                      pol, anchors, ho)
    return d


def timeit(fn, n):
    for _ in range(20):
        fn()
    ts = []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        fn()
        ts.append((time.perf_counter_ns() - t0) / 1000)
    s = sorted(ts)
    return {"median_us": round(statistics.median(ts), 1), "p90_us": round(s[int(0.9 * n) - 1], 1),
            "mean_us": round(statistics.fmean(ts), 1)}


def r3b_original(script, n):
    """Run the sealed R3b verifier exactly as its run.sh did (one process per case, --bench n)."""
    out = {}
    cases = {
        "no_handoff": [f("chain.pem"), ISS, f("artifact-P.txt"), f("artifact-P.sig"), f("cert-P.pem"), "ph", "1001"],
        "with_handoff": [f("chain.pem"), ISS, f("artifact-S.txt"), f("artifact-S.sig"), f("cert-S.pem"), "ph", "1001",
                         f("handoff-P-to-1002.json"), f("handoff-P-to-1002.sig"), f("handoff-P-to-1002.cert.pem")],
    }
    for k, args in cases.items():
        r = subprocess.run([sys.executable, "-W", "ignore", script, *args, "--bench", str(n)], capture_output=True,
                           text=True, timeout=600)
        last = r.stdout.strip().splitlines()[-1]
        out[k] = {"verdict_line": r.stdout.strip().splitlines()[0],
                  "median_us": float(last.split("median_us=")[1].split()[0]),
                  "p90_us": float(last.split("p90_us=")[1].split()[0])}
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("--n", type=int, default=500)
    ap.add_argument("--trials", type=int, default=5)
    ap.add_argument("--r3b-verifier", help="path to the sealed R3b lab/handover_verify.py (records/R3b/lab/)")
    a = ap.parse_args()
    assert once("P", False).code == "SAME_OWNER" and once("S", True).code == "HANDOFF" and once("S", False).code == "OWNER_CHANGED"
    sizes = {k: os.path.getsize(f(f"handoff-P-to-1002.{k}")) for k in ("json", "sig", "cert.pem")}
    trials = []
    for _ in range(a.trials):
        trials.append({"no_handoff": timeit(lambda: once("P", False), a.n),
                       "with_handoff": timeit(lambda: once("S", True), a.n)})
    med = lambda k, s: round(statistics.median(t[k][s] for t in trials), 1)
    import cryptography
    res = {
        "what": "nakverify lab backend, end to end per iteration (file read, parse, chain, signature, policy, hand-off)",
        "inputs": "tests/fixtures/r3b (sealed R3b laboratory material)",
        "n": a.n, "trials": a.trials, "warmup": 20,
        "handoff_size_bytes": sum(sizes.values()),
        "handoff_parts": {"statement": sizes["json"], "signature": sizes["sig"], "certificate": sizes["cert.pem"]},
        "median_us_no_handoff": med("no_handoff", "median_us"), "median_us_with_handoff": med("with_handoff", "median_us"),
        "p90_us_no_handoff": med("no_handoff", "p90_us"), "p90_us_with_handoff": med("with_handoff", "p90_us"),
        "per_trial": trials,
        "host": {"platform": platform.platform(), "machine": platform.machine(), "python": platform.python_version(),
                 "cryptography": cryptography.__version__},
    }
    if a.r3b_verifier:
        res["r3b_original_verifier_on_this_host"] = r3b_original(a.r3b_verifier, a.n)
    print(json.dumps({k: v for k, v in res.items() if k != "per_trial"}, indent=1))
    if a.out:
        json.dump(res, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    main()
