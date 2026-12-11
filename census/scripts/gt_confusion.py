#!/usr/bin/env python3
"""Labelled ground-truth validation of the claimability instrument.

The claimability census calls a handle AVAILABLE iff
    GET github.com/signup_check/username?value=<n>  ->  200
and NOT_AVAILABLE iff it returns 422.  This script validates it against six
labelled classes whose true status we know independently of the instrument:

  HELD_BY_US        handles our own PoC accounts currently use        -> truth NOT_FREE
  FREED_BY_US       handles our own PoC accounts renamed away from   -> truth FREE
  GITHUB_RESERVED   GitHub reserved route/keyword names              -> truth NOT_FREE
  KNOWN_LIVE_PUBLIC famous accounts anyone can load in a browser     -> truth NOT_FREE
  KNOWN_LIVE_EMU    live enterprise-SSO orgs invisible to the API    -> truth NOT_FREE
  CANARY_FREE       random 20-char names, free by construction       -> truth FREE

"Free" means that no account currently has the name, so a new account
could take it.  The instrument is a predictor of that; this measures how good a
predictor it is.

All requests are unauthenticated read-only GETs with an identifying User-Agent.
Nothing is registered and no account is created; canaries are probed, never registered.

Run: python3 scripts/gt_confusion.py            (writes data/gt_confusion_<date>.json)
"""
import json, os, random, sys, time, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import claimability as C            # reuse the exact production probe + identifying UA
import nak_paths as P

DATE = "2026-08-01"
D = P.D

# ---------------------------------------------------------------- labelled set
# The self-owned fixture handles and the 20 public accounts are read from withheld_names.json
# (see nak_paths.withheld; not included).
HELD_BY_US = P.withheld("gt_held_by_us")
FREED_BY_US = P.withheld("gt_freed_by_us")

GITHUB_RESERVED = [
    "admin", "support", "help", "about", "settings", "security", "login", "signup",
    "join", "pricing", "features", "enterprise", "explore", "marketplace", "sponsors",
    "collections", "topics", "trending", "notifications", "new", "organizations",
    "dashboard", "api", "blog", "contact", "site", "staff", "system", "sessions",
    "account", "search", "pulls", "issues", "stars", "watching", "logout",
]

KNOWN_LIVE_PUBLIC = P.withheld("gt_known_live_public")   # 20 famous public accounts

def known_live_emu(k=20):
    """Live enterprise-SSO orgs from our own census: web 302 -> /enterprises/<e>/sso."""
    rows = [json.loads(l) for l in open(f"{D}/claimability_{DATE}.jsonl")]
    emu = sorted(r["name"] for r in rows if r["live"] == "LIVE_EMU")
    random.Random(20260801).shuffle(emu)
    return emu[:k]

def canaries(k=30):
    """Random 20-char names: free by construction ("nakc" + 16 random characters, 36^16 space, 208K names observed)."""
    rnd = random.Random(20260801)
    al = "abcdefghijklmnopqrstuvwxyz0123456789"
    return ["nakc" + "".join(rnd.choice(al) for _ in range(16)) for _ in range(k)]


def main():
    if not (HELD_BY_US and FREED_BY_US and KNOWN_LIVE_PUBLIC):
        sys.exit("gt_confusion.py needs withheld_names.json (not shipped); its output ships as data/gt_confusion_2026-08-01.json.")
    classes = {
        "HELD_BY_US":        (HELD_BY_US,          "NOT_FREE"),
        "FREED_BY_US":       (FREED_BY_US,         "FREE"),
        "GITHUB_RESERVED":   (GITHUB_RESERVED,     "NOT_FREE"),
        "KNOWN_LIVE_PUBLIC": (KNOWN_LIVE_PUBLIC,   "NOT_FREE"),
        "KNOWN_LIVE_EMU":    (known_live_emu(),    "NOT_FREE"),
        "CANARY_FREE":       (canaries(),          "FREE"),
    }
    recs = []
    for cls, (names, truth) in classes.items():
        for n in names:
            r = C.probe(n)                       # the production probe, unchanged
            r["gt_class"], r["gt_truth"] = cls, truth
            r["predicted"] = "FREE" if r["claimable"] == "AVAILABLE" else "NOT_FREE"
            recs.append(r)
            print(f"{cls:18} {n:42} web={r['web']:<4} signup={r['signup']:<4} "
                  f"pred={r['predicted']:<9} truth={truth}", flush=True)
            time.sleep(0.4)                      # ~2.5 req/s, well under any limit

    # ------------------------------------------------------------- confusion
    cm = collections.Counter((r["gt_truth"], r["predicted"]) for r in recs)
    TP = cm[("FREE", "FREE")]          # correctly called re-registrable
    FP = cm[("NOT_FREE", "FREE")]      # called free but registered to an account -> inflates the 4,401
    FN = cm[("FREE", "NOT_FREE")]      # actually free but called taken -> deflates the 4,401
    TN = cm[("NOT_FREE", "NOT_FREE")]
    prec = TP / (TP + FP) if TP + FP else None
    rec = TP / (TP + FN) if TP + FN else None
    acc = (TP + TN) / len(recs)

    out = {
        "generated": DATE,
        "n": len(recs),
        "per_class": {
            c: {
                "n": sum(1 for r in recs if r["gt_class"] == c),
                "truth": t,
                "correct": sum(1 for r in recs
                               if r["gt_class"] == c and r["predicted"] == r["gt_truth"]),
                "misclassified": [r["name"] for r in recs
                                  if r["gt_class"] == c and r["predicted"] != r["gt_truth"]],
            } for c, (_, t) in classes.items()
        },
        "confusion": {"TP": TP, "FP": FP, "FN": FN, "TN": TN},
        "precision": prec, "recall": rec, "accuracy": acc,
        "records": recs,
    }
    path = f"{D}/gt_confusion_{DATE}.json"
    with open(path, "w") as fh:
        json.dump(out, fh, indent=1, sort_keys=True)
    print(f"\nTP={TP} FP={FP} FN={FN} TN={TN}")
    print(f"precision={prec} recall={rec} accuracy={acc:.4f}")
    print("wrote", path)


if __name__ == "__main__":
    main()
