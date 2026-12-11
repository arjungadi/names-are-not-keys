#!/usr/bin/env python3
"""Classify each freed handle FREED_RENAMED / FREED_DELETED / EMU_STILL_EXISTS by resolving its
historical Fulcio owner-id through GitHub's /user/{id} endpoint (ids are immutable, names are not).

Bound: this resolves exactly one historical owner identifier per freed handle (freed_ids.csv,
8,450 rows / 8,450 distinct owners). 39 of those handles have more than one distinct owner-id in
owner_ids.csv, and only one is resolved. Bounding the worst case against timeline.csv: 15 freed
handles have no self-signed row at all and 37 have a resolved id that is not among their self-signed
ids, so at most 52 of 8,450 = 0.62% could be classed off the wrong id. The bound applies to the
RENAMED/DELETED split only; whether a handle is freed does not depend on which id was resolved."""
import csv, json, os, sys, time, urllib.request, urllib.error
import nak_paths as P                     # data root: $NAK_DATA or census/data

TOKS = [t for t in (P.token(p) for p in ("~/.gh_token", "~/.tok_a", "~/.tok_b")) if t]
if not TOKS:
    sys.exit("emu_resolve.py needs a GitHub API token in ~/.gh_token . "
             "Its per-identity result (freed_emu_check.jsonl) is not released.")
IN = P.d("freed_ids.csv")
OUT = P.d("freed_emu_check.jsonl")

done = set()
if os.path.exists(OUT):
    for line in open(OUT):
        try: done.add(json.loads(line)["owner"])
        except: pass

rows = [r for r in csv.reader(open(IN))][1:]
ti = 0

def resolve(hist_id):
    global ti
    for _ in range(6):
        tok = TOKS[ti % len(TOKS)]; ti += 1
        req = urllib.request.Request("https://api.github.com/user/%s" % hist_id,
              headers={"Authorization": "Bearer " + tok, "User-Agent": "nak-emu",
                       "Accept": "application/vnd.github+json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return 200, json.load(r).get("login")
        except urllib.error.HTTPError as e:
            if e.code == 404: return 404, None
            if e.code in (403, 429):  # rate limit
                time.sleep(5); continue
            return e.code, None
        except Exception:
            time.sleep(2); continue
    return -1, None

out = open(OUT, "a")
n = 0
for owner, hid in rows:
    if owner in done: continue
    http, login = resolve(hid)
    if http == 200:
        cls = "EMU_STILL_EXISTS" if (login or "").lower() == owner.lower() else "FREED_RENAMED"
    elif http == 404:
        cls = "FREED_DELETED"
    else:
        cls = "ERROR_%s" % http
    out.write(json.dumps({"owner": owner, "hist_id": hid, "http": http,
                          "current_login": login, "class": cls}) + "\n")
    out.flush()
    n += 1
    if n % 250 == 0:
        print("processed", n, flush=True)
    time.sleep(0.12)
out.close()
print("DONE new=%d total_done=%d" % (n, len(done) + n), flush=True)
