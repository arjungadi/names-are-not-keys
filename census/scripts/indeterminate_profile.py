#!/usr/bin/env python3
"""Counts-only profile of the INDETERMINATE cases in the 60-name latent-handover sample (Section 5.5).

Usage: python3 indeterminate_profile.py HANDOVER_SAMPLE_REVIEW_JSON OUT_JSON
Input (not included; per-identity): handover_sample_review.json, the hand-labelled sample with, per case, the
classification and the current account's public profile as fetched on 2026-08-01 (public_repos, name, bio) and its
public event count. "Empty" follows the rubric of handover_classify.py: no repositories, no public events, and no
display name or bio. Writes counts only."""
import json
import sys


def blank(v):
    return v is None or (isinstance(v, str) and v.strip() == "")


def main(inp, out):
    d = json.load(open(inp))
    cases = d["cases"]
    ind = [c for c in cases if c["classification"] == "INDETERMINATE"]
    rows = []
    for c in ind:
        a = c.get("current_account") or {}
        rows.append({"record": bool(a), "no_repos": (a.get("public_repos") or 0) == 0,
                     "no_events": (c.get("current_event_count") or 0) == 0,
                     "no_name": blank(a.get("name")), "no_bio": blank(a.get("bio"))})
    empty = [r for r in rows if r["no_repos"] and r["no_events"] and r["no_name"] and r["no_bio"]]
    res = {
        "schema": "nak/indeterminate_profile/1",
        "sample_n": len(cases),
        "classes": {k: sum(1 for c in cases if c["classification"] == k)
                    for k in ("SAME_ENTITY", "DIFFERENT_PARTY", "INDETERMINATE")},
        "indeterminate": len(ind),
        "indeterminate_empty_no_repos_events_name_bio": len(empty),
        "of_which_profile_record_missing": sum(1 for r in empty if not r["record"]),
        "indeterminate_with_profile_record": sum(1 for r in rows if r["record"]),
        "indeterminate_no_repos": sum(r["no_repos"] for r in rows),
        "indeterminate_no_events": sum(r["no_events"] for r in rows),
        "indeterminate_no_repos_and_no_events": sum(r["no_repos"] and r["no_events"] for r in rows),
        "definition": "empty = public_repos 0, public event count 0, no display name, no bio (rubric of handover_classify.py)",
        "profile_fetched": "2026-08-01",
    }
    json.dump(res, open(out, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(*sys.argv[1:])
