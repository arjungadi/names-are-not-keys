#!/usr/bin/env python3
# Joins the per-owner R9 result (gated CSV) with the 2026-08-01 claimability snapshot; prints aggregates only.
import csv, json, sys, statistics
res, claim_path = sys.argv[1], sys.argv[2]
rer = set()
for line in open(claim_path):
    j = json.loads(line)
    if j.get("live") == "ABSENT" and j.get("claimable") == "AVAILABLE": rer.add(j["name"].lower())
rows = [r for r in csv.DictReader(open(res)) if (r["owner_name"] or "").lower() in rer]
sans = [int(r["distinct_sans"]) for r in rows]; repos = [int(r["distinct_repos"]) for r in rows]
print(json.dumps({"reregistrable_owners_in_snapshot": len(rer), "matched_in_r9": len(rows),
  "distinct_exact_sans_total": sum(sans), "distinct_repositories_total": sum(repos),
  "sans_per_owner_median": statistics.median(sans) if sans else None, "sans_per_owner_max": max(sans) if sans else None,
  "owners_with_one_san": sum(1 for s in sans if s == 1)}, indent=1))
