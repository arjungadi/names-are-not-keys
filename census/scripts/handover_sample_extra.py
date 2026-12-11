#!/usr/bin/env python3
"""
handover_sample_extra.py: second evidence pass over the 60-case sample.

Adds the signals that actually discriminate SAME_ENTITY from DIFFERENT_PARTY
when neither account shows an explicit "moved to" notice:

  * public org members (orgs) / followers+following (users) for both the current
    holder and the historical self-signing account, and their intersection;
  * public event stream of the current holder (an empty placeholder account that
    reserves a name differs clearly from a live third-party account);
  * the gap in days between the handle's last self-signature and the current
    holder account's creation.

Input : <data root>/handover_sample_evidence.json  (from handover_sample.py; not included)
Output: same file, enriched, written to argv[2].
"""
import json, sys, time, datetime
import urllib.request, urllib.error

API = "https://api.github.com"
import nak_paths as P
tok = P.token("~/.gh_token")
if not tok:
    sys.exit("handover_sample_extra.py needs a read-only GitHub API token in ~/.gh_token . "
             "Its output is not released; its counts are in false_reject_cost.summary.json q2.")
HDR = {"Authorization": "Bearer " + tok,
       "Accept": "application/vnd.github+json",
       "User-Agent": "nak-handover-review"}


def get(path):
    req = urllib.request.Request(API + path, headers=HDR)
    for _ in range(4):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                time.sleep(20); continue
            return None
        except Exception:
            time.sleep(3)
    return None


def circle(f):
    """Public social circle of an account: org members, or followers+following."""
    if not f:
        return {"members": [], "followers": [], "following": []}
    login, typ = f.get("login"), f.get("type")
    out = {"members": [], "followers": [], "following": []}
    if typ == "Organization":
        m = get("/orgs/%s/members?per_page=100" % login)
        out["members"] = [u["login"] for u in m] if isinstance(m, list) else []
    else:
        a = get("/users/%s/followers?per_page=100" % login)
        b = get("/users/%s/following?per_page=100" % login)
        out["followers"] = [u["login"] for u in a] if isinstance(a, list) else []
        out["following"] = [u["login"] for u in b] if isinstance(b, list) else []
    return out


def main():
    d = json.load(open(sys.argv[1]))
    for c in d["cases"]:
        cur = c.get("current_account")
        hist = (c["historical_accounts"][0].get("facts")
                if c.get("historical_accounts") else None)

        c["current_circle"] = circle(cur)
        c["historical_circle"] = circle(hist)
        cs = set(sum(c["current_circle"].values(), []))
        hs = set(sum(c["historical_circle"].values(), []))
        c["circle_overlap"] = sorted(cs & hs)
        # does either account's circle list the other?
        c["cross_reference"] = sorted(
            ({(hist or {}).get("login")} & cs) |
            ({(cur or {}).get("login")} & hs))

        ev = get("/users/%s/events/public?per_page=100" % cur["login"]) if cur else None
        c["current_events"] = ([{"type": e.get("type"),
                                 "repo": (e.get("repo") or {}).get("name"),
                                 "at": e.get("created_at")} for e in ev][:20]
                               if isinstance(ev, list) else [])
        c["current_event_count"] = len(ev) if isinstance(ev, list) else None

        # days from the handle's last self-signature to the holder's creation
        try:
            t0 = datetime.datetime.strptime(c["last_selfsign"], "%Y-%m-%d %H:%M:%S")
            t1 = datetime.datetime.strptime(cur["created_at"], "%Y-%m-%dT%H:%M:%SZ")
            c["days_lastsign_to_holder_creation"] = round((t1 - t0).total_seconds() / 86400, 2)
        except Exception:
            c["days_lastsign_to_holder_creation"] = None

        print("[%2d] %-28s overlap=%s xref=%s events=%s gap=%s" % (
            c["_i"], c["owner"], c["circle_overlap"][:4], c["cross_reference"],
            c["current_event_count"], c["days_lastsign_to_holder_creation"]),
            flush=True)

    json.dump(d, open(sys.argv[2], "w"), indent=1)
    print("wrote", sys.argv[2])


if __name__ == "__main__":
    main()
