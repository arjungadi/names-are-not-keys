#!/usr/bin/env python3
# Offline classification of harvested pins. Inputs: gated raw pages; census inputs (not released).
# Writes gated per-pin rows to GATED/pins.jsonl and prints aggregate counts only.
import json, re, glob, sys, csv, collections, os
GATED = sys.argv[1]; DATA = sys.argv[2]
OWNER_PATTERNS = [
    r"https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/",                     # SAN / identity URIs
    r"github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]+",              # source URIs
    r"(?:--owner|--signer-repo|-R|--repo)[ =]+[\"']?([A-Za-z0-9][A-Za-z0-9-]{0,38})(?:/|[\"'\s])",
    r"owner:\s*[\"']?([A-Za-z0-9][A-Za-z0-9-]{0,38})",
]
SKIP = {"orgs", "settings", "features", "marketplace", "sponsors", "login", "about", "apps", "topics", "OWNER",
        "ORGANIZATION_NAME", "owner", "org", "user", "USER", "ORG", "your-org", "my-org", "example"}
pins = []
for f in sorted(glob.glob(os.path.join(GATED, "pages", "*.json"))):
    try: d = json.load(open(f))
    except Exception: continue
    for it in d.get("items", []):
        repo = it["repository"]; frags = " ".join(m.get("fragment", "") for m in it.get("text_matches", []))
        owners = set()
        for p in OWNER_PATTERNS: owners |= {m for m in re.findall(p, frags) if m not in SKIP and not m.startswith("$")}
        for o in owners:
            pins.append({"pin_repo": repo["full_name"], "pin_repo_owner_id": repo["owner"]["id"], "fork": repo.get("fork"),
                         "path": it["path"], "pinned_owner": o})
# de-duplicate pin locations (repo, path, pinned owner)
uniq = {(p["pin_repo"], p["path"], p["pinned_owner"].lower()): p for p in pins}.values()
ids = collections.defaultdict(set)
for r in csv.DictReader(open(os.path.join(DATA, "timeline.csv"))): ids[r["san_owner"].lower()].add(int(r["src_owner_id"]))
claim = {}
for line in open(os.path.join(DATA, "claimability_2026-08-01.jsonl")):
    j = json.loads(line); claim[j["name"].lower()] = (j.get("live"), j.get("claimable"))
rows = []; C = collections.Counter(); pinned = collections.defaultdict(set)
for p in uniq:
    o = p["pinned_owner"].lower(); hist = ids.get(o, set())
    live, claimable = claim.get(o, (None, None))
    p.update({"signing_identity": bool(hist), "freed": live == "ABSENT", "reregistrable": claimable == "AVAILABLE",
              "self_pin_by_id": p["pin_repo_owner_id"] in hist})
    rows.append(p); pinned[o].add(p["self_pin_by_id"])
    C["pin_locations"] += 1; C["pin_locations_non_fork"] += (not p["fork"])
with open(os.path.join(GATED, "pins.jsonl"), "w") as w:
    for r in rows: w.write(json.dumps(r) + "\n")
sig = {o for o in pinned if ids.get(o)}
freed = {o for o in sig if claim.get(o, (None,))[0] == "ABSENT"}
rereg = {o for o in freed if claim.get(o, (None, None))[1] == "AVAILABLE"}
ext = lambda S: {o for o in S if False in pinned[o]}
print(json.dumps({
  "pin_locations": C["pin_locations"], "pin_locations_non_fork": C["pin_locations_non_fork"],
  "distinct_pinned_owners": len(pinned), "pinned_owners_that_are_census_signing_identities": len(sig),
  "of_which_externally_pinned_by_id": len(ext(sig)),
  "pinned_signing_identities_freed_2026_08_01": len(freed), "of_which_reregistrable": len(rereg),
  "freed_reregistrable_pinned_externally_by_id": len(ext(rereg)),
  "freed_reregistrable_pinned_only_by_self_by_id": len(rereg - ext(rereg)),
}, indent=1))
