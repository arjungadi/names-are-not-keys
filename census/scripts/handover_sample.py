#!/usr/bin/env python3
"""
handover_sample.py: draw a reproducible random sample from silent_handover.csv
and gather GitHub-API evidence for manual classification of each case.

Provenance:
  input   <data root>/silent_handover.csv        (640 rows; not included)
  output  <data root>/handover_sample_evidence.json (not included)
  seed    20260801  (random.Random(SEED).sample(sorted_rows, 60))

The script only collects evidence. Classification (SAME_ENTITY /
DIFFERENT_PARTY / INDETERMINATE) is done by hand from this evidence and recorded
separately in handover_sample_review.json (not included).
"""
import csv, json, os, random, sys, time
import urllib.request, urllib.error

SEED = 20260801
N = 60
API = "https://api.github.com"

import nak_paths as P
tok = P.token("~/.gh_token")
if not tok:
    sys.exit("handover_sample.py needs a read-only GitHub API token in ~/.gh_token . "
             "Its output is not released; its counts are in false_reject_cost.summary.json q2.")
HDR = {"Authorization": "Bearer " + tok,
       "Accept": "application/vnd.github+json",
       "User-Agent": "nak-handover-review"}


def get(path):
    """GET path; return (status, parsed-json-or-None)."""
    req = urllib.request.Request(API + path, headers=HDR)
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                time.sleep(20)
                continue
            return e.code, None
        except Exception:
            time.sleep(3)
    return -1, None


def user_facts(u):
    if not u:
        return None
    return {k: u.get(k) for k in
            ("login", "id", "type", "name", "company", "blog", "location",
             "email", "bio", "twitter_username", "public_repos", "followers",
             "created_at", "updated_at")}


def main():
    src = sys.argv[1]
    dst = sys.argv[2]
    rows = list(csv.DictReader(open(src)))
    rows.sort(key=lambda r: r["owner"])          # deterministic base order
    sample = random.Random(SEED).sample(rows, N)
    sample.sort(key=lambda r: r["owner"])

    out = []
    for i, r in enumerate(sample, 1):
        rec = dict(r)
        rec["_i"] = i

        # 1. the account that currently has the handle, looked up by numeric id
        _, cur = get("/user/" + r["current_id"])
        rec["current_account"] = user_facts(cur)

        # 2. its public repos (names only; signal for what the account does)
        login = (cur or {}).get("login") or r["current_login"]
        _, repos = get("/users/%s/repos?per_page=30&sort=updated" % login)
        rec["current_repos"] = [
            {"name": x.get("name"), "fork": x.get("fork"),
             "desc": (x.get("description") or "")[:160],
             "pushed_at": x.get("pushed_at")}
            for x in (repos or [])][:30] if isinstance(repos, list) else []

        # 3. the historical self-signing account(s), looked up by numeric id ->
        #    gives the login that account uses today (rename evidence)
        hist = []
        for hid in r["historical_selfsigned_ids"].split("|"):
            st, hu = get("/user/" + hid)
            hist.append({"id": hid, "status": st, "facts": user_facts(hu)})
        rec["historical_accounts"] = hist

        out.append(rec)
        print("[%2d/%d] %-28s cur=%-24s hist=%s" % (
            i, N, r["owner"], (cur or {}).get("login"),
            ",".join(str((h["facts"] or {}).get("login")) for h in hist)),
            flush=True)

    json.dump({"seed": SEED, "n": N, "source": os.path.basename(src),
               "source_rows": len(rows), "cases": out},
              open(dst, "w"), indent=1)
    print("wrote", dst)


if __name__ == "__main__":
    main()
