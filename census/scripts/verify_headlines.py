#!/usr/bin/env python3
"""Write data/census.acc.json, the census aggregate, from the per-identity inputs (not included).

build_acc() recomputes the population, freed, re-registrable, exposure, concentration, owner-identifier,
re-registration and consumed-package figures from census.csv, availability.jsonl, claimability_*.jsonl,
consumed_names.csv, timeline.csv and the other inputs listed below, and reads a few scalars from aggregates
produced by their own scripts (takeover_summary.json, gt_confusion_2026-08-01.json). check/check_claims.py
checks the figures the paper prints against the written aggregate.

    python3 scripts/verify_headlines.py

Runtime: about 7 s and 560 MB peak memory. It needs no network access, credentials or BigQuery.

"Freed" means the 8,046 names the claimability census found `live == "ABSENT"`. The raw `DANGLING_404`
signal (8,451 names) includes 405 live accounts that the anonymous API does not show (398 enterprise-managed organizations and 7 others);
the aggregate keeps the values over the raw signal under keys marked `superseded`. Counts over the whole
population are a census, so the aggregate reports no confidence intervals for them.

Input : data/{census.csv, consequential_freed.csv, availability.jsonl, claimability_*.jsonl, freed_emu_check.jsonl,
        owner_ids.csv, consumed_names.csv, freed_dep_edges.csv, downstream_downloads.jsonl,
        timeline.csv, email_domains.csv, rereg_correct.csv, freed_accumulation_corrected_2026-08-01.csv,
        takeover_summary.json, breadth_sample_2026-08-01.jsonl, gt_confusion_2026-08-01.json}
Output: data/census.acc.json. Three name fields it writes (without_owner_id_names,
        consequential_casefold_only, largest_identity) are pseudonymised in the released copy, and the
        per-entry breadth sample and per-name ground-truth records are not copied into it.
"""
import csv, glob, json, os, sys, time
from collections import defaultdict
from datetime import datetime, timedelta

import nak_paths as P                     # data root: $NAK_DATA or census/data


def gini(xs):
    """Gini coefficient of a non-negative list (same estimator as scripts/concentration.py)."""
    xs = sorted(xs)
    n, tot = len(xs), sum(xs)
    if n == 0 or tot == 0:
        return None
    cum = sum(i * x for i, x in enumerate(xs, 1))
    return round((2 * cum) / (n * tot) - (n + 1) / n, 4)


def parse_dt(s):
    s = (s or "").strip().replace("T", " ").replace("Z", "").split(".")[0]
    for f in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(s, f)
        except ValueError:
            pass
    return None


# ------------------------------------------------------------------ the accumulator
def build_acc():
    """Recompute every aggregate from the per-identity inputs. Returns the acc dict."""
    t0 = time.time()

    # --- population -------------------------------------------------------------
    census = [(r["owner_name"], int(r["entries"])) for r in csv.DictReader(open(P.d("census.csv")))]
    entries_of = {}
    for name, e in census:
        entries_of[name.lower()] = entries_of.get(name.lower(), 0) + e
    attest_total = sum(e for _, e in census)

    avail = [json.loads(l) for l in open(P.d("availability.jsonl"))]
    freed_rows = [j for j in avail if j["status"] == "DANGLING_404"]
    live_rows = [j for j in avail if j["status"] == "exists"]
    raw404 = {j["owner"].lower() for j in freed_rows}    # raw DANGLING_404 cohort, kept for comparison (see module docstring)
    live = {j["owner"].lower() for j in live_rows}

    # --- claimability census: the instrument that decides whether a name is free --
    cpath = sorted(glob.glob(P.d("claimability_*.jsonl")))[-1]
    clm = [json.loads(l) for l in open(cpath)]
    by_name = {r["name"].lower(): r for r in clm}   # GitHub handles are case-insensitive
    absent = [r for r in clm if r["live"] == "ABSENT"]
    live_fp = [r for r in clm if r["live"] != "ABSENT"]
    claimable = [r for r in clm if r["claimable"] == "AVAILABLE"]

    # The freed cohort: no account has the name.
    freed = {r["name"].lower() for r in absent}
    freed_mass = sum(entries_of.get(o, 0) for o in freed)
    raw404_mass = sum(entries_of.get(o, 0) for o in raw404)
    # 963 is the raw count: 963 raw handles have >=100 attestations, of which 156 are
    # live-EMU false positives, leaving 807; it is therefore computed over raw404.
    consequential = sorted(((o, entries_of.get(o, 0)) for o in raw404 if entries_of.get(o, 0) >= 100),
                           key=lambda t: -t[1])
    consequential_genuine = [o for o in freed if entries_of.get(o, 0) >= 100]

    # Re-registrable rate by rename/delete class, restricted to the 8,046 freed names. The same
    # tally over all 8,451 probed handles (98.74% / 17.82%) is kept under `superseded_by_class`.
    emu = {json.loads(l)["owner"]: json.loads(l)["class"] for l in open(P.d("freed_emu_check.jsonl"))}
    by_class = defaultdict(lambda: [0, 0])                 # class -> [members, claimable]
    sup_class = defaultdict(lambda: [0, 0])
    for owner, cls in emu.items():
        r = by_name.get(owner.lower(), {})
        sup_class[cls][0] += 1
        if r.get("claimable") == "AVAILABLE":
            sup_class[cls][1] += 1
        if r.get("live") != "ABSENT":
            continue
        by_class[cls][0] += 1
        if r.get("claimable") == "AVAILABLE":
            by_class[cls][1] += 1

    # --- owner-id (.1.17) coverage, at the only granularity the artifact can prove -----
    # owner_ids.csv is `sql/owner_ids.sql`: one row per GitHub SAN owner, with the count of
    # DISTINCT non-null values of Fulcio OID 1.3.6.1.4.1.57264.1.17 seen across its certificates.
    # It records whether an identity has an owner identifier, which differs from per-certificate
    # coverage; no shipped query counts certificates with a NULL .1.17, so a per-certificate
    # figure cannot be derived here. See acc["owner_id_coverage"]["scope"].
    oid_rows = list(csv.DictReader(open(P.d("owner_ids.csv"))))
    oid_with = [r for r in oid_rows if int(r["distinct_owner_ids"]) > 0]
    oid_without = [r["owner_name"] for r in oid_rows if int(r["distinct_owner_ids"]) == 0]

    # The 963 list is data/consequential_freed.csv (not included); the 156-false-positive figure is a
    # property of that list, so it is checked against it. Recomputing the >=100 cut from census.csv
    # after case-folding (GitHub handles are case-insensitive) also yields 963 names, but not quite
    # the same 963: the list contains 2 case-variant duplicate pairs, and case-folding
    # promotes 2 owners (names not included) whose per-row counts are each <100 but
    # whose case-folded totals are 159 and 135.
    cons_shipped = [r["owner"] for r in csv.DictReader(open(P.d("consequential_freed.csv")))]
    cons_live_fp = [o for o in cons_shipped if by_name.get(o.lower(), {}).get("live", "ABSENT") != "ABSENT"]
    cons_casefold_only = sorted({o for o, _ in consequential} - {o.lower() for o in cons_shipped})

    # --- supply chain -----------------------------------------------------------
    # The package counts are computed over the raw 8,451 DANGLING_404 cohort. Restricting them to the 8,046
    # freed names moves 3,477 -> 3,471 packages (6 packages whose only freed-looking owner is a
    # live enterprise-SSO org). Both are emitted; the paper uses the
    # 8,046 variant.
    owners_of_pkg = defaultdict(set)
    for r in csv.DictReader(open(P.d("consumed_names.csv"))):
        owners_of_pkg[(r["System"], r["Name"])].add((r["src_owner"] or "").lower())
    consumed_freed = {k for k, ow in owners_of_pkg.items() if ow & raw404}
    consumed_genuine = {k for k, ow in owners_of_pkg.items() if ow & freed}
    stuck = {k for k in consumed_freed if not (owners_of_pkg[k] & live)}
    eco = defaultdict(int)
    for sysname, _ in consumed_freed:
        eco[sysname] += 1

    edges = list(csv.DictReader(open(P.d("freed_dep_edges.csv"))))
    weekly = {}
    for l in open(P.d("downstream_downloads.jsonl")):
        d = json.loads(l)
        weekly[(d["system"], d["name"])] = d.get("weekly") or 0
    down_all = {(r["dep_system"], r["dep_name"]) for r in edges}
    down_stuck = {(r["dep_system"], r["dep_name"]) for r in edges if (r["System"], r["Name"]) in stuck}
    src_with_deps = {(r["System"], r["Name"]) for r in edges}

    # --- realized re-registration (de-confounded: self-signed windows only) ------
    sig_ids, first_sign = defaultdict(set), {}
    for r in csv.DictReader(open(P.d("timeline.csv"))):
        o = r["san_owner"]
        sig_ids[o].add(r["src_owner_id"].strip())
        if o not in first_sign or r["first_sign"] < first_sign[o]:
            first_sign[o] = r["first_sign"]
    changed = strict = safe = 0
    for j in live_rows:
        cur, h = str(j.get("id", "")), sig_ids.get(j["owner"], set())
        if cur and h and cur not in h:
            changed += 1
            ca = parse_dt(j.get("created_at"))
            fs = parse_dt(first_sign.get(j["owner"]) or j.get("first_seen"))
            if ca and fs and ca >= fs + timedelta(days=30):
                strict += 1
        else:
            safe += 1
    provable = sum(1 for _ in csv.DictReader(open(P.d("rereg_correct.csv"))))

    # --- concentration ----------------------------------------------------------
    all_mass = [e for _, e in census]
    freed_mass_list = [entries_of.get(o, 0) for o in freed]
    top_owner, top_mass = max(census, key=lambda t: t[1])

    # --- other fronts -----------------------------------------------------------
    # Email-SAN only. This sums data/email_domains.csv, a table of email domains; the
    # population it measures is entirely email-SAN certificates.
    idless = sum(int(r["entries"]) for r in csv.DictReader(open(P.d("email_domains.csv"))))
    accum = list(csv.reader(open(P.d("freed_accumulation_corrected_2026-08-01.csv"))))[1:]
    takeover = json.load(open(P.d("takeover_summary.json")))

    # --- breadth census: the issuer-front two-regime (aggregate counts only) ---------
    # scripts/breadth_sample.py (not included) sampled 10,000 public Rekor entries and recorded each
    # entry's issuer front and SAN owner. The two-regime result is a count: every
    # issuer.enforce.dev owner is an opaque 40-char hex id; every github.com owner is a
    # human-readable handle. Only the counts are written to the aggregate; no per-entry row
    # or owner name is stored.
    br_front, br_opaque = defaultdict(int), defaultdict(int)
    for l in open(P.d("breadth_sample_2026-08-01.jsonl")):
        b = json.loads(l)
        br_front[b.get("front")] += 1
        o = (b.get("owner") or "")
        if len(o) == 40 and all(c in "0123456789abcdef" for c in o.lower()):
            br_opaque[b.get("front")] += 1
    ed_n, gh_n = br_front.get("issuer.enforce.dev", 0), br_front.get("github.com", 0)
    ed_opaque = br_opaque.get("issuer.enforce.dev", 0)
    gh_human = gh_n - br_opaque.get("github.com", 0)

    # --- ground-truth validation of the re-registrability instrument (aggregate matrix only) -----
    # data/gt_confusion_2026-08-01.json contains 109 labelled records (names not included).
    # Only the aggregate confusion matrix is copied into the aggregate;
    # the per-name records are never read into a scalar.
    gt = json.load(open(P.d("gt_confusion_2026-08-01.json")))
    gtc = gt["confusion"]

    n_scanned = len(avail)
    acc = {
        "meta": {
            "artifact": "Names Are Not Keys",
            "generated_by": "scripts/verify_headlines.py",
            "data_root": os.path.relpath(P.D, P.ROOT),
            "census_snapshot": "public Rekor via BigQuery, 2026-07-30",
            "deps_dev_snapshot": "2026-07-20 partition",
            "claimability_snapshot": os.path.basename(cpath),
            "seconds_to_build": round(time.time() - t0, 1),
        },
        "population": {
            "census_rows": len(census),
            "distinct_casefolded_names": len(entries_of),
            "scanned": n_scanned,
            "live": len(live_rows),
            "attestations_total": attest_total,
        },
        "basis": ("Every rate below is a CENSUS -- the whole population was enumerated and probed, "
                  "so there is no sampling error and no confidence interval is reported. Keys "
                  "containing 'superseded' retain the pre-correction values for auditability and are "
                  "not headline figures."),
        "freed": {
            "genuinely_absent": len(absent),
            "genuinely_absent_rate_pct": round(100 * len(absent) / n_scanned, 4),
            "live_false_positives": len(live_fp),
            "live_false_positive_rate_pct": round(100 * len(live_fp) / len(clm), 4),
            "superseded_dangling_404": len(freed_rows),
            "superseded_dangling_404_rate_pct": round(100 * len(freed_rows) / n_scanned, 4),
        },
        "claimability": {
            "probed": len(clm),
            "claimable": len(claimable),
            "claimable_rate_of_absent_pct": round(100 * len(claimable) / len(absent), 4),
            "claimable_rate_of_scanned_pct": round(100 * len(claimable) / n_scanned, 4),
            "by_class": {c: {"n": v[0], "claimable": v[1], "rate_pct": round(100 * v[1] / v[0], 2)}
                         for c, v in sorted(by_class.items())},
            "by_class_unclassified_absent": len(absent) - sum(v[0] for v in by_class.values()),
            "superseded_by_class_raw_8451": {
                c: {"n": v[0], "claimable": v[1], "rate_pct": round(100 * v[1] / v[0], 2)}
                for c, v in sorted(sup_class.items())},
        },
        "owner_id_coverage": {
            "scope": ("IDENTITY level, not certificate level. sql/owner_ids.sql counts DISTINCT "
                      "non-null Fulcio OID 1.3.6.1.4.1.57264.1.17 values per GitHub SAN owner; no "
                      "released query counts certificates without .1.17."),
            "identities": len(oid_rows),
            "identities_with_owner_id": len(oid_with),
            "identities_without_owner_id": len(oid_without),
            "coverage_pct": round(100 * len(oid_with) / len(oid_rows), 4),
            "without_owner_id_names": sorted(oid_without),
            "without_owner_id_attestations": sum(entries_of.get(o.lower(), 0) for o in oid_without),
        },
        "exposure": {
            "attestations_on_freed": freed_mass,
            "attestations_on_freed_pct_of_github_actions": round(100 * freed_mass / attest_total, 4),
            "superseded_attestations_on_dangling_404": raw404_mass,
            "superseded_attestations_on_dangling_404_pct": round(100 * raw404_mass / attest_total, 4),
            "consequential_ge100": len(consequential),           # raw 8,451 cohort, by definition
            # Consequential freed names = the 963-name list (consequential_freed.csv) minus its live false positives
            # = 807 (exact-case owners; matches concentration.json and the 793 non-LFH / 14 LFH split). A
            # case-insensitive definition that sums attestations across case-variant handles yields 808
            # (one lowercased identity whose variants each have <100 but sum to >=100); shipped as a
            # documented sensitivity below.
            "consequential_ge100_recomputed_genuine": len(cons_shipped) - len(cons_live_fp),
            "consequential_ge100_casefold_summed": len(consequential_genuine),
            "consequential_ge100_shipped_list": len(cons_shipped),
            "consequential_casefold_only": cons_casefold_only,
            "consequential_live_false_positives": len(cons_live_fp),
            "consequential_genuinely_freed": len(cons_shipped) - len(cons_live_fp),
            "idless_attestations_email_san": idless,
        },
        "supply_chain": {
            "consumed_distinct_packages": len(owners_of_pkg),   # distinct (System, Name) keys
            "consumed_under_freed_owner": len(consumed_freed),  # raw 8,451 cohort; see note above
            "consumed_under_genuinely_freed_owner": len(consumed_genuine),   # 8,046 cohort
            "consumed_by_ecosystem": dict(sorted(eco.items())),
            "stuck_all_owners_freed": len(stuck),
            "freed_pkgs_with_dependents": len(src_with_deps),
            "stuck_pkgs_with_dependents": len(src_with_deps & stuck),
            "downstream_current_badge": len(down_stuck),
            "downstream_current_badge_weekly_downloads": sum(weekly.get(k, 0) for k in down_stuck),
            "downstream_incl_historical": len(down_all),
            "downstream_incl_historical_weekly_downloads": sum(weekly.get(k, 0) for k in down_all),
        },
        "realized_reregistration": {
            "provable_selfsigned_multi_id": provable,
            "owner_id_discontinuity_any": changed,
            # >=30 d after the handle's first self-signature. This is not
            # silent_handover.py's coldness class, which is >=30 d after the handle's last
            # self-signature (398). Two different quantities; do not conflate the names.
            "owner_id_discontinuity_created_ge30d_after_first_selfsign": strict,
            "continuous_safe": safe,
            "clean_handovers": takeover["n_clean_sequential_handovers"],
            "handover_gap_days_median": takeover["gap_days_clean_only"]["median"],
            "handover_gap_days_max": takeover["gap_days_clean_only"]["max"],
        },
        "concentration": {
            "gini_all_identities": gini(all_mass),
            "gini_freed_identities": gini(freed_mass_list),
            "largest_identity": top_owner,
            "largest_identity_attestations": top_mass,
            "largest_identity_pct_of_total": round(100 * top_mass / attest_total, 2),
        },
        "longitudinal": {
            "cumulative_freed_first_month": [accum[0][0], int(accum[0][4])],
            "cumulative_freed_last_month": [accum[-1][0], int(accum[-1][4])],
            "cumulative_freed_2025_06": next(int(r[4]) for r in accum if r[0] == "2025-06"),
        },
        "breadth": {
            "scope": ("Issuer-front two-regime over a 10,000-entry public-Rekor sample "
                      "(breadth_sample.py, not shipped). Aggregate counts only: no per-entry "
                      "row and no owner name is stored."),
            "sample_size": sum(br_front.values()),
            "enforce_dev_total": ed_n,
            "enforce_dev_opaque_hex40": ed_opaque,
            "enforce_dev_opaque_pct": round(100 * ed_opaque / ed_n, 4) if ed_n else None,
            "github_total": gh_n,
            "github_human_readable": gh_human,
            "github_human_pct": round(100 * gh_human / gh_n, 4) if gh_n else None,
            "two_regime_observations": ed_n + gh_n,
        },
        "ground_truth_validation": {
            "scope": ("Aggregate confusion matrix of the FREED classifier against a "
                      "109-case labelled set. The per-name records are in "
                      "gt_confusion_2026-08-01.json (released with names removed), not here."),
            "n": gt["n"],
            "tp": gtc["TP"], "tn": gtc["TN"], "fp": gtc["FP"], "fn": gtc["FN"],
            "accuracy_pct": round(100 * gt["accuracy"], 4),
            "precision_pct": round(100 * gt["precision"], 4),
            "recall_pct": round(100 * gt["recall"], 4),
        },
    }
    return acc


# ------------------------------------------------------------------ write the aggregate
def main(argv):
    acc = build_acc()
    out = P.d("census.acc.json")
    json.dump(acc, open(out, "w"), indent=1, sort_keys=False)
    print("wrote", out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
