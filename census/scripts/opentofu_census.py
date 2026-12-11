#!/usr/bin/env python3
"""OpenTofu provider-registry identity-mutability census (Names Are Not Keys).

What it measures
----------------
The OpenTofu public registry (github.com/opentofu/registry) stores each provider
under providers/<letter>/<namespace>/<provider>.json, keyed on the mutable GitHub
namespace string. Admission is a one-time public-org-membership check; there is no
immutable GitHub numeric ID anywhere in the record. Every trust-bearing URL
(download_url, shasums_url, shasums_signature_url) embeds that same mutable string.
So a namespace whose GitHub org has been freed (renamed away or deleted) can be
re-registered by anyone, who then passes the same membership gate and can publish a new GPG signing key + new provider versions under the inherited
namespace. This is the OpenTofu analogue of our GitHub/Sigstore "freed signing
identity" census.

Method (read-only; nothing is registered or acquired)
----------------------------------------------------
1. Enumerate every providers/<letter>/<namespace>/<provider>.json in the registry
   git tree (GitHub trees API, recursive). Record distinct namespaces + provider
   count per namespace.
2. For each distinct namespace, resolve it to its GitHub org/user via the exact
   three-signal claimability logic (claimability.probe): web github.com/<name>
   (200 LIVE / 302->/enterprises LIVE_EMU / 404 ABSENT) + signup_check availability.
3. For the ABSENT (freed) namespaces, fetch their provider JSON records and count how
   many still ship a signed provider version (shasums_signature_url present). Those
   are the ones where a re-registered owner could substitute the signing key.

INPUTS
------
- Registry git tree, fetched live from
  api.github.com/repos/opentofu/registry/git/trees/main?recursive=1
  (cached to <data>/opentofu_tree_<date>.json; pass --tree to reuse a cache).
- Reuses claimability.probe (same scripts/ dir) verbatim -> identical envelope
  and identifying User-Agent as the Rekor/GitHub census.

OUTPUTS (under census/data/)
------------------------------
- opentofu_census_<date>.jsonl : one row per distinct namespace with resolution,
  claimability, provider count, and (for freed) signed-provider status.
- opentofu_census_<date>.summary.json : aggregate counts with denominators.

HOW TO RUN
----------
  cd census/scripts
  python3 opentofu_census.py            # fetch tree, resolve all namespaces
  python3 opentofu_census.py --workers 6
  python3 opentofu_census.py --tree /path/to/cached_tree.json
Resumable: re-running skips namespaces already in the .jsonl.

Ethics: unauthenticated read-only GETs against public endpoints; no account created,
no provider/module/namespace registered; honours GitHub's default rate envelope.
Results are date-stamped because registry and GitHub state change over time.
"""
import json
import os
import sys
import time
import argparse
import collections
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor

# Reuse the exact three-signal probe + UA/headers from the GitHub census.
from claimability import probe, get, H  # noqa: F401

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.abspath(os.path.join(SCRIPTS, "..", "data"))
TREE_API = ("https://api.github.com/repos/opentofu/registry/"
            "git/trees/main?recursive=1")
RAW = "https://raw.githubusercontent.com/opentofu/registry/main/"


def fetch_tree(cache):
    if cache and os.path.exists(cache):
        return json.load(open(cache))
    req = urllib.request.Request(TREE_API, headers=H)
    with urllib.request.urlopen(req, timeout=60) as r:
        d = json.loads(r.read().decode())
    if d.get("truncated"):
        raise SystemExit("ERROR: registry tree is truncated; use a shallow clone.")
    if cache:
        json.dump(d, open(cache, "w"))
    return d


def enumerate_providers(tree):
    """Return {namespace: [provider_json_path, ...]} from the git tree.

    Path shape: providers/<letter>/<namespace>/<provider>.json
    A handful of records nest one level deeper
    (providers/<l>/<ns>/<ns>/x.json); the namespace is always path
    component index 2, verified to map to the GitHub org in that record.
    """
    ns = collections.defaultdict(list)
    for t in tree["tree"]:
        p = t["path"]
        if not (p.startswith("providers/") and p.endswith(".json")):
            continue
        parts = p.split("/")
        if len(parts) < 4:
            continue
        ns[parts[2]].append(p)
    return dict(ns)


def _fetch_full(url):
    """Full-body GET (get() truncates to 2000 bytes; provider records are big)."""
    req = urllib.request.Request(url, headers=H)
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, r.read().decode(errors="replace")
        except urllib.error.HTTPError as e:
            return e.code, ""
        except Exception:
            time.sleep(5 * (attempt + 1))
    return -1, ""


def signed_status(paths):
    """For a namespace's provider records, return (n_providers_checked,
    n_with_signed_version, total_signed_versions, sample_repo)."""
    n_checked = 0
    n_signed = 0
    total_sigs = 0
    sample_repo = ""
    for path in paths:
        code, body = _fetch_full(RAW + path)
        if code != 200:
            continue
        try:
            rec = json.loads(body)
        except Exception:
            continue
        n_checked += 1
        sigs = [v for v in rec.get("versions", [])
                if v.get("shasums_signature_url")]
        if sigs:
            n_signed += 1
            total_sigs += len(sigs)
            if not sample_repo:
                url = sigs[0]["shasums_signature_url"]
                # https://github.com/<owner>/<repo>/releases/...
                try:
                    seg = url.split("github.com/", 1)[1].split("/")
                    sample_repo = seg[0] + "/" + seg[1]
                except Exception:
                    pass
    return n_checked, n_signed, total_sigs, sample_repo


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", default=None,
                    help="cached tree.json (else fetch live)")
    ap.add_argument("--workers", type=int, default=5)
    ap.add_argument("--date", default=time.strftime("%Y-%m-%d"))
    args = ap.parse_args()

    os.makedirs(DATA, exist_ok=True)
    tree_cache = args.tree or os.path.join(DATA, f"opentofu_tree_{args.date}.json")
    out = os.path.join(DATA, f"opentofu_census_{args.date}.jsonl")
    summ = os.path.join(DATA, f"opentofu_census_{args.date}.summary.json")

    tree = fetch_tree(tree_cache)
    ns_map = enumerate_providers(tree)
    total_providers = sum(len(v) for v in ns_map.values())
    namespaces = sorted(ns_map)
    print(f"providers={total_providers} distinct_namespaces={len(namespaces)}",
          flush=True)

    done = {}
    if os.path.exists(out):
        for l in open(out):
            r = json.loads(l)
            done[r["name"]] = r
    todo = [n for n in namespaces if n not in done]
    print(f"{len(done)} already resolved, {len(todo)} to probe", flush=True)

    # Phase 1: resolve every namespace with the shared three-signal probe.
    t0 = time.time()
    with open(out, "a") as fh, ThreadPoolExecutor(args.workers) as ex:
        def work(n):
            r = probe(n)
            r["providers"] = len(ns_map[n])
            return r
        for i, r in enumerate(ex.map(work, todo), 1):
            fh.write(json.dumps(r) + "\n")
            done[r["name"]] = r
            if i % 100 == 0:
                fh.flush()
                el = time.time() - t0
                print(f"  probe {i}/{len(todo)} {el:.0f}s {i/el:.1f}/s", flush=True)
    print(f"phase1 done {time.time()-t0:.0f}s", flush=True)

    # Phase 2: for freed (ABSENT) namespaces, check whether they still ship
    # signed provider versions (a stored key the successor can substitute).
    freed = [n for n, r in done.items() if r.get("live") == "ABSENT"]
    print(f"freed(ABSENT)={len(freed)}; checking signed-provider status",
          flush=True)
    rows = {r["name"]: r for r in done.values()}
    for i, n in enumerate(freed, 1):
        r = rows[n]
        if "signed_providers" in r:
            continue
        nc, nsg, tsig, repo = signed_status(ns_map[n])
        r["signed_providers"] = nsg
        r["providers_checked"] = nc
        r["signed_versions"] = tsig
        r["sample_repo"] = repo
        if i % 25 == 0:
            print(f"  signed-check {i}/{len(freed)}", flush=True)
    # rewrite jsonl with enriched freed rows
    with open(out, "w") as fh:
        for n in sorted(rows):
            fh.write(json.dumps(rows[n]) + "\n")

    # Summary
    c = collections.Counter(r.get("live", "ERR") for r in rows.values())
    claim = collections.Counter(
        r.get("claimable") for r in rows.values() if r.get("live") == "ABSENT")
    freed_signed = [n for n in freed if rows[n].get("signed_providers", 0) > 0]
    freed_signed_registrable = [
        n for n in freed_signed if rows[n].get("claimable") == "AVAILABLE"]
    providers_on_freed = sum(rows[n]["providers"] for n in freed)
    providers_on_freed_signed = sum(rows[n]["providers"] for n in freed_signed)

    summary = {
        "date": args.date,
        "registry": "github.com/opentofu/registry@main",
        "total_provider_records": total_providers,
        "distinct_namespaces": len(namespaces),
        "resolution": dict(c),
        "freed_absent": len(freed),
        "freed_rate_pct": round(100 * len(freed) / len(namespaces), 3),
        "freed_claimable_breakdown": dict(claim),
        "freed_registrable_available": claim.get("AVAILABLE", 0),
        "freed_registrable_pct_of_freed": (
            round(100 * claim.get("AVAILABLE", 0) / len(freed), 2) if freed else 0),
        "freed_and_still_shipping_signed": len(freed_signed),
        "freed_signed_and_registrable": len(freed_signed_registrable),
        "provider_records_on_freed_namespaces": providers_on_freed,
        "provider_records_on_freed_signed_namespaces": providers_on_freed_signed,
    }
    json.dump(summary, open(summ, "w"), indent=2)
    print(json.dumps(summary, indent=2), flush=True)
    print(f"\nwrote {out}\nwrote {summ}", flush=True)


if __name__ == "__main__":
    main()
