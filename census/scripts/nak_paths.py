#!/usr/bin/env python3
"""The single configurable data root shared by most analysis scripts in this artifact.

Most scripts resolve their inputs and outputs through this module (census/README.md lists the
exceptions), so they work from a fresh checkout and from any working directory:

    python3 scripts/verify_headlines.py          # from census/
    python3 /abs/path/scripts/verify_headlines.py   # from anywhere

Resolution order for the data root:
  1. $NAK_DATA:         override, e.g. to point at a re-generated census
  2. census/data:       the shipped, pinned default
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
D = os.environ.get("NAK_DATA") or os.path.join(ROOT, "data")
FIGURES = os.environ.get("NAK_FIGURES") or os.path.join(ROOT, "figures")


def d(name):
    """Absolute path of a file inside the data root."""
    return os.path.join(D, name)


def fig(name):
    """Absolute path of a file inside the figures directory."""
    return os.path.join(FIGURES, name)


def token(*candidates):
    """First readable credential file among `candidates` (default ~/.gh_token), else None.

    Scripts that need the GitHub API call this and exit with a clear message when it
    returns None, instead of raising FileNotFoundError.
    """
    for c in (candidates or ("~/.gh_token",)):
        p = os.path.expanduser(c)
        if os.path.exists(p):
            return open(p).read().strip()
    return None


def lfh_predicate():
    """Predicate f(owner)->bool for the largest-freed-holder org family.

    The membership rule (name prefixes + exact handles) is loaded from the config
    `lfh_family.json` (not included; or a JSON string in $NAK_LFH_FAMILY). Without the config
    the predicate matches nothing; the shipped aggregates were computed with it.
    """
    import json as _json
    cfg = os.environ.get("NAK_LFH_FAMILY")
    fam = None
    if cfg:
        fam = _json.loads(cfg)
    else:
        # $NAK_DATA/lfh_family.json first, then census/data.
        for p in (os.path.join(D, "lfh_family.json"), os.path.join(ROOT, "data", "lfh_family.json")):
            if os.path.exists(p):
                fam = _json.load(open(p)); break
    if not fam:
        return lambda o: False
    prefixes = tuple(x.lower() for x in fam.get("prefixes", []))
    exact = set(fam.get("exact", []))
    return lambda o: o.lower().startswith(prefixes) or o in exact


def withheld(key):
    """List of withheld names (fixture handles and third-party accounts), read from the
    file `withheld_names.json` (not included) (path in $NAK_WITHHELD, else <data root>/withheld_names.json).

    Keys: "top_signer_handles" (concentration.py), "gt_held_by_us", "gt_freed_by_us",
    "gt_known_live_public" (gt_confusion.py). Returns [] when the file or key is absent.
    """
    import json as _json
    p = os.environ.get("NAK_WITHHELD") or os.path.join(D, "withheld_names.json")
    if not os.path.exists(p):
        return []
    return list(_json.load(open(p)).get(key, []))


if __name__ == "__main__":
    print("ROOT   =", ROOT)
    print("DATA   =", D, "(exists)" if os.path.isdir(D) else "(MISSING)")
    print("FIGURES=", FIGURES)
