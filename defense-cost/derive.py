#!/usr/bin/env python3
"""Re-derive the defense-cost and hand-off-overhead numbers of Sections 8.3-8.4 from shipped files.
Usage (from the artifact root):  python3 defense-cost/derive.py [--json OUT]
Inputs: census/data/false_reject_cost.summary.json (aggregate of the census timeline; the per-identity timeline it
was computed from is not released), verifier/tests/fixtures/r3b/ (sealed R3b hand-off material),
verifier/bench/results.json (benchmark of the reference verifier), records/R3b/lab/run.log (sealed R3b benchmark)."""
import json
import math
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def wilson(k, n, z=1.959963984540054):
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (c - h) / d, (c + h) / d


def main():
    s = json.load(open(os.path.join(ROOT, "census", "data", "false_reject_cost.summary.json")))
    c, q1, q2, q3, q4 = s["corpus"], s["q1_population_at_risk"], s["q2_hand_labels"], s["q3_who_the_false_rejects_are"], s["q4_rotation_demand"]
    owners, years = c["self_signing_handles"], c["window_days"] / 365.25
    events = q1["realized_handovers"] + q1["latent_handles"]
    rate = events / owners / years * 1000
    fr = q1["realized_successor_attestations"] / c["self_signed_attestations"]
    cluster = q3["brandcluster_successor_attestations"] / q1["realized_successor_attestations"]
    k, n = q2["rates"]["PUBLIC_HANDOVER_NOTICE"]["k_"], q2["rates"]["PUBLIC_HANDOVER_NOTICE"]["n"]
    lo, hi = wilson(k, n)
    out = {
        "owners_with_self_signed_history": owners,
        "window_years": round(years, 3),
        "realized_id_changes": q1["realized_handovers"],
        "latent_discontinuities": q1["latent_handles"],
        "approval_events": events,
        "approvals_per_1000_owners_per_year": round(rate, 2),
        "owners_per_approval_per_year": round(1000 / rate),
        "false_reject_share_pct": round(100 * fr, 3),
        "false_reject_entries": [q1["realized_successor_attestations"], c["self_signed_attestations"]],
        "one_cluster_share_pct": round(100 * cluster, 1),
        "one_cluster_entries": [q3["brandcluster_successor_attestations"], q1["realized_successor_attestations"]],
        "public_handover_notice": {"k": k, "n": n, "pct": round(100 * k / n, 1),
                                   "wilson95_pct": [round(100 * lo, 1), round(100 * hi, 1)]},
        "cross_check_summary_rate": q4["rotations_per_1000_pinned_owners_per_year"],
    }
    assert out["approval_events"] == q4["rotation_events_realized_plus_latent"]
    fx = os.path.join(ROOT, "verifier", "tests", "fixtures", "r3b")
    parts = {k2: os.path.getsize(os.path.join(fx, f"handoff-P-to-1002.{k2}")) for k2 in ("json", "sig", "cert.pem")}
    out["handoff_bytes"] = {"statement": parts["json"], "signature": parts["sig"], "certificate_pem": parts["cert.pem"],
                            "total": sum(parts.values())}
    log = os.path.join(ROOT, "records", "R3b", "lab", "run.log")
    if os.path.exists(log):
        rows = re.findall(r"bench n=(\d+) median_us=([0-9.]+)", open(log, errors="replace").read())
        out["sealed_r3b_median_ms"] = {"no_handoff": round(float(rows[0][1]) / 1000, 2),
                                       "with_handoff": round(float(rows[1][1]) / 1000, 2), "n": int(rows[0][0])}
    bench = os.path.join(ROOT, "verifier", "bench", "results.json")
    if os.path.exists(bench):
        b = json.load(open(bench))
        out["reference_verifier_median_ms"] = {"no_handoff": round(b["median_us_no_handoff"] / 1000, 2),
                                               "with_handoff": round(b["median_us_with_handoff"] / 1000, 2),
                                               "n": b["n"], "trials": b["trials"]}
    print(json.dumps(out, indent=1))
    if "--json" in sys.argv:
        json.dump(out, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)


if __name__ == "__main__":
    main()
