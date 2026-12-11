#!/usr/bin/env python3
"""
handover_classify.py: attach the manual classification to the 60-case evidence
bundle and compute Wilson 95% intervals.

The labels were assigned by hand on 2026-08-01 by reading, for each case:
the current holder's GitHub profile (name/bio/blog/company/repos/events), its
public org-profile README, the current login of the historical self-signing
account id, that account's repos, the public social-circle intersection, and a
web check where a public rebrand was checkable. Every label has the evidence
string that justifies it; the labels are in handover_labels.json, which is not
released because the evidence strings identify third-party accounts.

Rubric (applied strictly; "leaning" is recorded separately and is not counted in
the reported rates):
  SAME_ENTITY      one of:
    S1 the current holder's profile/README explicitly identifies as the
       predecessor or points to the successor account;
    S2 the holder's display name / company / blog domain matches the historical
       account's identity (person's real name, org name, or domain);
    S3 the two accounts appear in each other's public social circle;
    S4 repo-level project continuity (the holder hosts the same named project
       the historical account published), corroborated by a public rebrand.
  DIFFERENT_PARTY  positive evidence of unrelatedness: the holder is a live
    account with independent activity and a clearly different identity, with no
    link of any kind to the historical account.
  INDETERMINATE    everything else, overwhelmingly an empty
    parked account (no repos, no events, no name/bio) whose relation to the
    predecessor cannot be established in either direction.

Input : <data root>/handover_sample_evidence.json (not included)
Output: <data root>/handover_sample_review.json (not included; its counts are in false_reject_cost.summary.json q2)
"""
import json, math, sys

# _i -> (class, defensive_notice, lean, evidence)
# The 60 hand labels are read from handover_labels.json (not included).
# Format: {"<_i>": [class, defensive_notice, lean, evidence], ...}.
# Path: argv[3], else <data root>/handover_labels.json ($NAK_DATA, else census/data).
def _load_labels():
    import os
    import nak_paths as P
    p = sys.argv[3] if len(sys.argv) > 3 else P.d("handover_labels.json")
    if not os.path.exists(p):
        sys.exit("handover_classify.py needs handover_labels.json (not shipped); "
                 "its aggregate result ships inside data/false_reject_cost.summary.json.")
    return {int(k): tuple(v) for k, v in json.load(open(p)).items()}


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def main():
    L = _load_labels()
    d = json.load(open(sys.argv[1]))
    N = 640
    for c in d["cases"]:
        cls, defensive, lean, ev = L[c["_i"]]
        c["classification"] = cls
        c["defensive_reregistration_notice"] = defensive
        c["lean"] = lean
        c["evidence"] = ev

    counts = {}
    for c in d["cases"]:
        counts[c["classification"]] = counts.get(c["classification"], 0) + 1
    n = len(d["cases"])

    stats = {"n": n, "population": N, "counts": counts, "rates": {}}
    for k, v in sorted(counts.items()):
        lo, hi = wilson(v, n)
        stats["rates"][k] = {"k": v, "p": round(v / n, 4),
                             "wilson95": [round(lo, 4), round(hi, 4)],
                             "extrapolated_to_640": [round(lo * N), round(hi * N)],
                             "point_estimate_640": round(v / n * N)}

    dn = sum(1 for c in d["cases"] if c["defensive_reregistration_notice"])
    lo, hi = wilson(dn, n)
    stats["defensive_reregistration_with_public_notice"] = {
        "k": dn, "p": round(dn / n, 4), "wilson95": [round(lo, 4), round(hi, 4)],
        "extrapolated_to_640": [round(lo * N), round(hi * N)],
        "point_estimate_640": round(dn / n * N)}

    # sensitivity: resolve every recorded lean in its leaning direction
    s_same = counts.get("SAME_ENTITY", 0) + sum(1 for c in d["cases"] if c["lean"] == "lean_same")
    s_diff = counts.get("DIFFERENT_PARTY", 0) + sum(1 for c in d["cases"] if c["lean"] == "lean_different")
    lo, hi = wilson(s_same, n)
    lo2, hi2 = wilson(s_diff, n)
    stats["sensitivity_leans_resolved"] = {
        "SAME_ENTITY": {"k": s_same, "p": round(s_same / n, 4),
                        "wilson95": [round(lo, 4), round(hi, 4)]},
        "DIFFERENT_PARTY": {"k": s_diff, "p": round(s_diff / n, 4),
                            "wilson95": [round(lo2, 4), round(hi2, 4)]},
        "still_unknown": n - s_same - s_diff}
    stats["finite_population_correction_factor"] = round(
        math.sqrt((N - n) / (N - 1)), 4)

    d["stats"] = stats
    d["method"] = {
        "seed": d.get("seed"), "sample_size": n, "population": N,
        "sampling": "random.Random(20260801).sample(rows_sorted_by_owner, 60), "
                    "without replacement, from silent_handover.csv",
        "classified_by": "manual review, 2026-08-01",
        "rubric": "see module docstring of handover_classify.py"}
    json.dump(d, open(sys.argv[2], "w"), indent=1)

    print(json.dumps(stats, indent=1))


if __name__ == "__main__":
    main()
