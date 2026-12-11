#!/usr/bin/env python3
"""Both-axes population: packages that are both repojackable and provenance-forgeable after one free
account registration.

A package qualifies when its provenance owner is a *renamed* freed identity: renamed (not deleted)
means the historical numeric owner-id still resolves to a live, different login (`freed_emu_check.jsonl`
class == FREED_RENAMED), so the old name's source redirects are live and repojackable, and the old
name is freed, so provenance minted under it verifies under the freed name. One re-registration
of that freed name hijacks the source redirect and mints forgeable provenance at once.

Convention: the reported owner join is case-folded, because GitHub handles are case-insensitive
(github.com/Foo == github.com/foo).
The script also emits the exact-case companion, the more conservative
join that matches only when the recorded cases are identical.

Input : data/freed_emu_check.jsonl (owner, class), data/consumed_names.csv (System, Name, src_owner),
        data/claimability_*.jsonl (name, claimable) for the registrable-today subset.
Output: data/both_axes.json + a printed summary.
Reported (2026-08-08, case-folded): both-axes = 2,614 pkgs (npm 1,817 / PyPI 796 / RubyGems 1);
registrable-today = 2,597. The exact-case companion is <= these and is emitted under "exact_case_variant".
"""
import csv, json, glob
from collections import defaultdict
import nak_paths as _paths
D = _paths.D


def _load():
    recs = [json.loads(l) for l in open(f"{D}/freed_emu_check.jsonl")]
    renamed_lc = {r["owner"].lower() for r in recs if r.get("class") == "FREED_RENAMED"}
    renamed_ex = {r["owner"] for r in recs if r.get("class") == "FREED_RENAMED"}
    cp = sorted(glob.glob(f"{D}/claimability_*.jsonl"))[-1]
    av = [json.loads(l) for l in open(cp)]
    avail_lc = {r["name"].lower() for r in av if r.get("claimable") == "AVAILABLE"}
    avail_ex = {r["name"] for r in av if r.get("claimable") == "AVAILABLE"}
    return renamed_lc, renamed_ex, avail_lc, avail_ex


def _join(renamed, avail, fold):
    """Return (packages-by-system, registrable-subset-by-system) for one case convention."""
    pk, pkr = defaultdict(set), defaultdict(set)              # System -> {package names}
    for r in csv.DictReader(open(f"{D}/consumed_names.csv")):
        o = r["src_owner"] or ""
        key = o.lower() if fold else o
        if key in renamed:
            pk[r["System"]].add(r["Name"])
            if key in avail:
                pkr[r["System"]].add(r["Name"])
    return pk, pkr


def _owners(renamed, avail, fold):
    """The identity axis: distinct renamed-freed owners that own >=1 consumed package (and the
    registrable-today subset). This is the owner-count companion to the package-count both-axes join."""
    own, own_reg = set(), set()
    for r in csv.DictReader(open(f"{D}/consumed_names.csv")):
        o = r["src_owner"] or ""
        key = o.lower() if fold else o
        if key in renamed:
            own.add(key)
            if key in avail:
                own_reg.add(key)
    return {"total": len(own), "registrable_today": len(own_reg)}


def _block(pk, pkr):
    return {
        "both_axes_packages": {
            "total": sum(len(v) for v in pk.values()),
            "by_system": {k: len(v) for k, v in sorted(pk.items())},
        },
        "registrable_today_subset": {
            "total": sum(len(v) for v in pkr.values()),
            "by_system": {k: len(v) for k, v in sorted(pkr.items())},
        },
    }


def _dep_join(pk):
    """Depended-upon subset of the both-axes package set + its downstream dependents.
    freed_dep_edges.csv rows are (System, Name = a freed depended-upon package; dep_system, dep_name =
    a downstream package that depends on it). Intersect the depended-upon side with the both-axes set."""
    ba_set = {(s, n) for s, ns in pk.items() for n in ns}
    dep_upon, downstream = defaultdict(set), set()
    for e in csv.DictReader(open(f"{D}/freed_dep_edges.csv")):
        if (e["System"], e["Name"]) in ba_set:
            dep_upon[e["System"]].add(e["Name"])
            downstream.add((e["dep_system"], e["dep_name"]))
    return {
        "depended_upon": {
            "total": sum(len(v) for v in dep_upon.values()),
            "by_system": {k: len(v) for k, v in sorted(dep_upon.items())},
        },
        "downstream_dependents_total": len(downstream),
    }


def main():
    renamed_lc, renamed_ex, avail_lc, avail_ex = _load()
    pk, pkr = _join(renamed_lc, avail_lc, fold=True)          # case-folded (reported)
    pk_e, pkr_e = _join(renamed_ex, avail_ex, fold=False)     # exact-case companion

    res = {
        "schema": "nak/both_axes/2",
        "convention": "case-folded owner join (GitHub handles are case-insensitive) -- CANONICAL; exact-case companion also emitted",
        "renamed_freed_owners": len(renamed_lc),
        # reported (case-folded) figures
        "both_axes_packages": _block(pk, pkr)["both_axes_packages"],
        "registrable_today_subset": _block(pk, pkr)["registrable_today_subset"],
        # identity axis: renamed-freed owners owning >=1 consumed package (1,045; registrable subset 1,040)
        "owners_with_consumed_pkg": _owners(renamed_lc, avail_lc, fold=True),
        # depended-upon subset of the both-axes packages + downstream dependents (freed_dep_edges.csv join)
        **_dep_join(pk),
        # robustness companion: the more conservative exact-case join
        "exact_case_variant": {
            "note": "matches only when recorded cases are identical; case variants of one name count separately.",
            "renamed_freed_owners": len(renamed_ex),
            "owners_with_consumed_pkg": _owners(renamed_ex, avail_ex, fold=False),
            **_block(pk_e, pkr_e),
        },
    }
    json.dump(res, open(f"{D}/both_axes.json", "w"), indent=2)
    print(json.dumps(res, indent=2))
    return res


if __name__ == "__main__":
    main()
