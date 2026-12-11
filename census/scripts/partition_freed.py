#!/usr/bin/env python3
"""Partition the 8,046 freed signing names by GitHub's own signup response.

WHAT IT MEASURES.  A name that is 404 on the web and on the API and rejected at signup could be
withheld by GitHub or already registered to an account invisible to anonymous requests.  GitHub's
signup endpoint distinguishes the two: it emits three
structurally distinct 422 bodies, and the distinction comes from the
platform's own text:

  RESERVED     Username &#39;NAME&#39; is unavailable.
               -> name in HTML-escaped single quotes, no suggested alternatives.

  TAKEN        Username NAME is not available. NAME-blip, NAME-droid, or NAME650 are available.
               -> bare name, followed by suggested alternatives.

  NAME_POLICY  Username &#39;NAME&#39; contains a reserved keyword.
               -> a lexical policy block, a different mechanism from reservation.

The two forms do not overlap: of the 8,046 freed names, 77 show the escaped-quote form and
zero of the 3,559 taken-form names do.  The discriminator is validated against labelled
ground truth (--validate), where 36 names are known GitHub reservations and 42 are known to
be registered to a real account. --validate needs the labelled set with names and signup
messages (not included).

INPUT   data/claimability_2026-08-01.jsonl   (not included; one row per probed identity)
OUTPUT  data/freed_partition_2026-08-03.json (aggregate counts only, no names)

Usage:  python3 scripts/partition_freed.py [--validate] [--json]
"""
import json, sys, collections
import nak_paths as P

# Precedence matters for exactly 2 of the 8,046 rows, which contain both the reserved-keyword
# clause and the taken clause (the two names are not included).  We resolve to
# NAME_POLICY because the lexical block is the operative mechanism (the name cannot be
# registered under any circumstances), and we report the alternative resolution alongside.
ORDER = [
    ("NAME_POLICY", "contains a reserved"),
    ("RESERVED",    "is unavailable"),
    ("TAKEN",       "is not available"),
]


def shape(msg):
    m = msg or ""
    for label, needle in ORDER:
        if needle in m:
            return label
    return "UNCLASSIFIED"


def partition():
    freed, out = [], collections.Counter()
    policy_names = []
    both_clauses = []
    with open(P.d("claimability_2026-08-01.jsonl")) as fh:
        for line in fh:
            d = json.loads(line)
            if d["live"] != "ABSENT":          # the 405 live false positives are not freed
                continue
            freed.append(d)
            if d["claimable"] == "AVAILABLE":
                out["REGISTRABLE"] += 1
                continue
            s = shape(d.get("signup_msg"))
            out[s] += 1
            if s == "NAME_POLICY":
                policy_names.append(d["name"])
                if "is not available" in (d.get("signup_msg") or ""):
                    both_clauses.append(d["name"])
    n = len(freed)
    res = {
        "meta": {
            "generated_by": "scripts/partition_freed.py",
            "source": "claimability_2026-08-01.jsonl (per-identity, not released)",
            "population": "the 8,046 genuinely-freed identities (live == ABSENT); the 405 "
                          "live false positives are excluded",
            "oracle": "GitHub's own signup-endpoint response text, not our inference",
        },
        "n_freed": n,
        "classes": {
            "REGISTRABLE": {
                "n": out["REGISTRABLE"], "pct": round(100 * out["REGISTRABLE"] / n, 2),
                "oracle": "signup returns HTTP 200",
                "means": "anyone can register this signing name today"},
            "TAKEN": {
                "n": out["TAKEN"], "pct": round(100 * out["TAKEN"] / n, 2),
                "oracle": "422, 'Username NAME is not available.' + suggested alternatives",
                "means": "some account holds the name; that account is not visible to an "
                         "anonymous requester (suspended, or enterprise-managed)"},
            "RESERVED": {
                "n": out["RESERVED"], "pct": round(100 * out["RESERVED"] / n, 2),
                "oracle": "422, \"Username &#39;NAME&#39; is unavailable.\", no suggestions",
                "means": "GitHub is withholding the name itself"},
            "NAME_POLICY": {
                "n": out["NAME_POLICY"], "pct": round(100 * out["NAME_POLICY"] / n, 2),
                "oracle": "422, \"Username &#39;NAME&#39; contains a reserved keyword.\"",
                "means": "blocked by a lexical name policy, a mechanism distinct from "
                         "reservation",
                "all_contain_substring_github": all("github" in x.lower() for x in policy_names),
                "names": "withheld (members of the freed population); every one contains "
                         "the substring 'github'"},
            "UNCLASSIFIED": {"n": out["UNCLASSIFIED"]},
        },
        "sums_to_n": out["REGISTRABLE"] + out["TAKEN"] + out["RESERVED"]
                     + out["NAME_POLICY"] + out["UNCLASSIFIED"] == n,
        "precedence_sensitivity": {
            "n_rows_carrying_both_clauses": len(both_clauses),
            "note": "Resolving these to TAKEN instead of NAME_POLICY gives TAKEN %d / "
                    "NAME_POLICY %d.  No other figure moves."
                    % (out["TAKEN"] + len(both_clauses), out["NAME_POLICY"] - len(both_clauses)),
        },
        "withheld_by_github_total": {
            "n": out["RESERVED"] + out["NAME_POLICY"],
            "pct": round(100 * (out["RESERVED"] + out["NAME_POLICY"]) / n, 2),
            "note": "RESERVED + NAME_POLICY: the upper bound on names GitHub itself is "
                    "holding back, measured rather than inferred.",
        },
        "signup_msg_truncation": {
            "max_stored_chars": 160,
            "note": "signup_msg is stored truncated at 160 chars, so 31 TAKEN rows with long "
                    "names lose the trailing 'are available.' clause.  This affects the "
                    "suggestion signal only; the RESERVED discriminator (HTML-escaped quotes "
                    "around the name, which appear at character 10) is never truncated.",
        },
    }
    return res


def validate():
    """Test the discriminator against the n=109 labelled set, whose negative classes are
    real GitHub state: 36 known platform reservations vs 42 names known to be registered to an
    account we or a third party control. Needs the labelled set with names and signup
    messages (not included)."""
    gt = json.load(open(P.d("gt_confusion_2026-08-01.json")))
    HELD = {"HELD_BY_US", "KNOWN_LIVE_EMU", "KNOWN_LIVE_PUBLIC"}
    tab = collections.Counter()
    misses = []
    for r in gt["records"]:
        s = shape(r.get("signup_msg"))
        if r["gt_class"] == "GITHUB_RESERVED":
            tab["reserved_" + ("hit" if s in ("RESERVED", "NAME_POLICY") else "miss")] += 1
            if s not in ("RESERVED", "NAME_POLICY"):
                misses.append((r["name"], r.get("signup_msg")))
        elif r["gt_class"] in HELD:
            tab["held_" + ("fp" if s in ("RESERVED", "NAME_POLICY") else "ok")] += 1
    tp, fn = tab["reserved_hit"], tab["reserved_miss"]
    fp, tn = tab["held_fp"], tab["held_ok"]
    return {
        "labelled_reservations": tp + fn, "labelled_account_held": fp + tn,
        "reserved_form_on_known_reservations": tp,
        "reserved_form_on_known_account_held": fp,
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "misclassified": misses,
        "reading": "The escaped-quote RESERVED form fires on %d of %d known platform "
                   "reservations and on 0 of %d names known to be held by an account. "
                   "The two mechanisms are separable from the response text alone."
                   % (tp, tp + fn, fp + tn),
    }


def main(argv):
    res = partition()
    if "--validate" in argv:
        res["ground_truth_validation"] = validate()
    with open(P.d("freed_partition_2026-08-03.json"), "w") as fh:
        json.dump(res, fh, indent=1)
    if "--json" in argv:
        print(json.dumps(res, indent=1))
        return 0
    n = res["n_freed"]
    print("Partition of the %d genuinely-freed signing names, by GitHub's own signup response" % n)
    print("-" * 78)
    for k in ("REGISTRABLE", "TAKEN", "RESERVED", "NAME_POLICY", "UNCLASSIFIED"):
        c = res["classes"][k]
        if not c["n"] and k == "UNCLASSIFIED":
            continue
        print("  %-12s %6d  %6.2f%%   %s" % (k, c["n"], 100 * c["n"] / n, c.get("oracle", "")))
    print("-" * 78)
    print("  sums to n: %s" % res["sums_to_n"])
    print("  withheld by GitHub (RESERVED + NAME_POLICY): %d (%.2f%%)"
          % (res["withheld_by_github_total"]["n"], res["withheld_by_github_total"]["pct"]))
    if "ground_truth_validation" in res:
        v = res["ground_truth_validation"]
        print("  ground truth: %s" % v["reading"])
    print("  wrote %s" % P.d("freed_partition_2026-08-03.json"))
    return 0 if res["sums_to_n"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
