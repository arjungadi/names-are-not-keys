#!/usr/bin/env python3
# Aggregate recomputation from timeline.csv (per-identity, not released; columns san_owner, src_owner_id, entries, first_sign, last_sign).
# Prints counts only; no name or id is printed.
import csv, sys, collections
rows = list(csv.DictReader(open(sys.argv[1])))
YEARS = 2.552; BASE = 208432          # window and denominator stated in false_reject_cost.json "corpus"
print(f"rows={len(rows)}")
for label, norm in (("exact-case", lambda s: s), ("case-folded", lambda s: s.lower())):
    ids_by_name = collections.defaultdict(set); names_by_id = collections.defaultdict(set)
    first = collections.defaultdict(dict)
    for r in rows:
        n = norm(r["san_owner"]); i = r["src_owner_id"]
        ids_by_name[n].add(i); names_by_id[i].add(n)
        first[i][n] = min(first[i].get(n, r["first_sign"]), r["first_sign"])
    multi_id = {n: len(s) for n, s in ids_by_name.items() if len(s) >= 2}
    dist = collections.Counter(multi_id.values())
    id_changes = sum(k - 1 for k in multi_id.values())
    multi_name = {i: len(s) for i, s in names_by_id.items() if len(s) >= 2}
    renames = sum(k - 1 for k in multi_name.values())
    print(f"[{label}] distinct names={len(ids_by_name)} distinct owner ids={len(names_by_id)}")
    print(f"[{label}] names signed by >=2 owner ids={len(multi_id)} distribution={dict(sorted(dist.items()))} owner-id changes (sum k-1)={id_changes}")
    print(f"[{label}] owner ids seen under >=2 names={len(multi_name)} rename transitions (sum k-1)={renames}")
    print(f"[{label}] per 1,000 names per year over {BASE} names and {YEARS} y: renames={1000*renames/BASE/YEARS:.3f} owner-id changes={1000*id_changes/BASE/YEARS:.3f} ratio={renames/id_changes:.2f}")
