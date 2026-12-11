#!/usr/bin/env python3
"""Attestation-mass concentration (Lorenz / Gini) across identities.

Computes Gini + top-k shares for (a) all 208,541 GitHub signing identities and
(b) the freed identities, and reports the share of each population that its single
largest member accounts for.

Cohort: "freed" means the 8,046 identities that the claimability census found
`live == "ABSENT"` (no account has the name). The raw `DANGLING_404` signal in
availability.jsonl (8,451 handles) also contains 405 live accounts (398
enterprise-managed organizations invisible to the anonymous API and 7 otherwise
live accounts); that cohort is kept only under `superseded_raw_dangling404_cohort`.

Input : data/census.csv, data/claimability_*.jsonl, data/availability.jsonl,
        data/consumed.csv, data/downstream_downloads.jsonl
Output: data/concentration.json, figures/fig_lorenz.svg
Run   : python3 scripts/concentration.py   (run from census/)
"""
import csv, glob, json, os

import nak_paths as _paths               # data root: $NAK_DATA or census/data
D = _paths.D


def gini(xs):
    """Gini coefficient of a non-negative list (unbiased population form)."""
    xs = sorted(xs)
    n = len(xs)
    tot = sum(xs)
    if n == 0 or tot == 0:
        return None
    cum = 0
    for i, x in enumerate(xs, 1):
        cum += i * x
    return round((2 * cum) / (n * tot) - (n + 1) / n, 4)


def shares(xs):
    xs = sorted(xs, reverse=True)
    tot = sum(xs)
    out = {}
    for k in (1, 5, 10, 16, 50, 100, 963, 1000):
        if k <= len(xs):
            out[f"top{k}_share"] = round(100 * sum(xs[:k]) / tot, 3)
    # smallest share needed to reach 50% / 90% of mass
    run = 0
    n50 = n90 = None
    for i, x in enumerate(xs, 1):
        run += x
        if n50 is None and run >= 0.5 * tot:
            n50 = i
        if n90 is None and run >= 0.9 * tot:
            n90 = i
            break
    out["n_identities_for_50pct_of_mass"] = n50
    out["n_identities_for_90pct_of_mass"] = n90
    out["n"] = len(xs)
    out["total"] = tot
    return out


def lorenz_points(xs, k=200):
    xs = sorted(xs)
    n, tot = len(xs), sum(xs)
    pts, run = [(0.0, 0.0)], 0
    step = max(1, n // k)
    for i, x in enumerate(xs, 1):
        run += x
        if i % step == 0 or i == n:
            pts.append((i / n, run / tot))
    return pts


def main():
    census = {r["owner_name"]: int(r["entries"]) for r in csv.DictReader(open(f"{D}/census.csv"))}

    # The freed cohort (live == "ABSENT"). GitHub handles are case-insensitive,
    # so the join against census.csv is case-folded.
    cpath = sorted(glob.glob(f"{D}/claimability_*.jsonl"))[-1]
    absent = {json.loads(l)["name"].lower() for l in open(cpath)
              if json.loads(l)["live"] == "ABSENT"}
    freed = {o for o in census if o.lower() in absent}

    # Retained only for the raw-signal comparison cohort below.
    raw404 = set()
    for line in open(f"{D}/availability.jsonl"):
        d = json.loads(line)
        if d["status"] == "DANGLING_404":
            raw404.add(d["owner"])

    all_e = list(census.values())
    freed_e = [census[o] for o in freed if o in census]

    # consumed-package identities
    consumed = {r["src_owner"]: int(r["packages"]) for r in csv.DictReader(open(f"{D}/consumed.csv"))}
    freed_lc = {f.lower() for f in freed}  # GitHub handles are case-insensitive, so this join is case-folded too
    freed_consumed_pkgs = [v for k, v in consumed.items() if k.lower() in freed_lc]

    # downstream weekly downloads
    dl = []
    for line in open(f"{D}/downstream_downloads.jsonl"):
        try:
            d = json.loads(line)
        except Exception:
            continue
        for key in ("weekly", "downloads", "weekly_downloads", "dl"):
            if isinstance(d.get(key), (int, float)):
                dl.append(d[key])
                break

    res = {
        "cohort": ("FREED = the 8,046 genuinely-freed identities (claimability live == "
                   "'ABSENT'). Every `freed_*` figure in this file, including "
                   "single_org_concentration and top20_freed, is over that cohort and is "
                   "the same cohort the paper prints. The raw DANGLING_404 signal (8,451 "
                   "handles / 9,716,382 attestations) is NOT used here except under the "
                   "explicitly labelled superseded_raw_dangling404_cohort key."),
        "all_github_identities": dict(gini=gini(all_e), **shares(all_e)),
        "freed_identities": dict(gini=gini(freed_e), **shares(freed_e)),
        "freed_identities_packages_consumed": (
            dict(gini=gini(freed_consumed_pkgs), **shares(freed_consumed_pkgs))
            if freed_consumed_pkgs else None),
        "downstream_weekly_downloads": (dict(gini=gini(dl), **shares(dl)) if dl else None),
        "note": ("Gini is over attestation COUNT per identity. A Gini near 1.0 means the "
                 "exploitable mass is carried by a handful of identities."),
    }
    # Single-organisation concentration over the largest-freed-holder org family. The membership
    # rule is read by nak_paths.lfh_predicate() from data/lfh_family.json (not included), so no organisation
    # name or rule is hard-coded here.
    LFH = _paths.lfh_predicate()
    lfh_freed = sorted(((census[o], o) for o in freed if o in census and LFH(o)), reverse=True)
    tot_f = sum(freed_e)
    cons = [o for o in freed if census.get(o, 0) >= 100]
    res["single_org_concentration"] = dict(
        largest_identity_overall=dict(
            owner=max(census, key=census.get), attestations=max(census.values()),
            pct_of_311_6M=round(100 * max(census.values()) / sum(all_e), 2)),
        top_signer_two_handles_pct=round(
            100 * sum(census.get(h, 0) for h in _paths.withheld("top_signer_handles")) / sum(all_e), 2),
        lfh_family_freed_handles=len(lfh_freed),
        lfh_family_freed_attestations=sum(e for e, _ in lfh_freed),
        lfh_family_pct_of_freed_mass=round(100 * sum(e for e, _ in lfh_freed) / tot_f, 2),
        freed_mass_excluding_lfh_family=tot_f - sum(e for e, _ in lfh_freed),
        freed_handles_excluding_lfh_family=len(freed_e) - len(lfh_freed),
        consequential_ge100_total=len(cons),
        consequential_ge100_lfh_family=sum(1 for o in cons if LFH(o)),
        consequential_ge100_non_lfh=sum(1 for o in cons if not LFH(o)),
        lfh_family_list=[{"owner": o, "attestations": e} for e, o in lfh_freed],
        verdict=(f"Over the genuinely-freed 8,046 cohort: the {tot_f:,} exploitable mass is "
                 f"{round(100 * sum(e for e, _ in lfh_freed) / tot_f, 2)}% one company's freed "
                 "org handles and the 311.6M ceiling is ~69% one company's handle. The "
                 f"COUNT-based results ({len(freed_e):,} freed handles; {len(cons)} "
                 f"consequential, {sum(1 for o in cons if not LFH(o))} of them non-LFH) are "
                 "the robust ones."),
    )

    # Raw DANGLING_404 cohort, kept for comparison.
    raw_e = [census[o] for o in raw404 if o in census]
    raw_lfh = [census[o] for o in raw404 if o in census and LFH(o)]
    res["superseded_raw_dangling404_cohort"] = dict(
        n=len(raw_e), total=sum(raw_e),
        gini=gini(raw_e),
        lfh_family_freed_handles=len(raw_lfh),
        lfh_family_freed_attestations=sum(raw_lfh),
        lfh_family_pct_of_freed_mass=round(100 * sum(raw_lfh) / sum(raw_e), 2),
        note=("The raw DANGLING_404 cohort, before the 405 live enterprise-managed false positives "
              "were removed. Superseded by the 8,046 cohort above."))

    # explicit top-20 freed
    top = sorted(((census[o], o) for o in freed if o in census), reverse=True)[:20]
    res["top20_freed"] = [{"owner": o, "attestations": e, "pct_of_freed_mass": round(100 * e / tot_f, 3)}
                          for e, o in top]

    json.dump(res, open(f"{D}/concentration.json", "w"), indent=2)
    print(json.dumps({k: v for k, v in res.items() if k != "top20_freed"}, indent=2))
    print("\ntop20 freed:")
    for r in res["top20_freed"]:
        print(f"  {r['owner']:24} {r['attestations']:>9}  {r['pct_of_freed_mass']:>6}%")

    # Lorenz SVG
    W, H, P = 520, 420, 55
    def path(pts):
        return " ".join(f"{'M' if i == 0 else 'L'}{P + x * (W - 2 * P):.2f},{H - P - y * (H - 2 * P):.2f}"
                        for i, (x, y) in enumerate(pts))
    svg = f'''<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" font-family="Helvetica,Arial" font-size="12">
<rect width="{W}" height="{H}" fill="white"/>
<line x1="{P}" y1="{H-P}" x2="{W-P}" y2="{H-P}" stroke="#333"/>
<line x1="{P}" y1="{P}" x2="{P}" y2="{H-P}" stroke="#333"/>
<line x1="{P}" y1="{H-P}" x2="{W-P}" y2="{P}" stroke="#bbb" stroke-dasharray="4,3"/>
<path d="{path(lorenz_points(all_e))}" fill="none" stroke="#1f77b4" stroke-width="2"/>
<path d="{path(lorenz_points(freed_e))}" fill="none" stroke="#d62728" stroke-width="2"/>
<text x="{W/2}" y="{H-14}" text-anchor="middle">cumulative share of signing identities</text>
<text x="16" y="{H/2}" text-anchor="middle" transform="rotate(-90 16 {H/2})">cumulative share of attestations</text>
<text x="{P+12}" y="{P+16}" fill="#1f77b4">all identities (Gini {res["all_github_identities"]["gini"]})</text>
<text x="{P+12}" y="{P+34}" fill="#d62728">freed identities (Gini {res["freed_identities"]["gini"]})</text>
<text x="{P+12}" y="{P+52}" fill="#666">dashed = perfect equality</text>
</svg>'''
    os.makedirs("figures", exist_ok=True)
    open(_paths.fig("fig_lorenz.svg"), "w").write(svg)
    print("\nwrote figures/fig_lorenz.svg")


if __name__ == "__main__":
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    main()
