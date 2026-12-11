#!/usr/bin/env python3
"""Owner-identifier change windows and post-handover signing.

Input : data/timeline.csv   (san_owner, src_owner_id, entries, first_sign, last_sign)
                This file is already de-confounded: rows exist only where the Fulcio .1.16 source-repo
        owner equals the SAN owner, i.e. the account self-signed under that handle.
        data/availability.jsonl (current status of each handle)
        data/freed_emu_check.jsonl (renamed-vs-deleted class for freed handles)
        data/consumed.csv (handles whose attestations were consumed by a package)

Output: data/takeover_windows.csv   one row per handover (id_k -> id_{k+1})
        data/takeover_summary.json  aggregate statistics

Run: python3 scripts/takeover_window.py   (run from census/)
"""
import csv, json, collections, statistics, datetime, os

import nak_paths as P                     # data root: $NAK_DATA or census/data
D = P.D
FMT = "%Y-%m-%d %H:%M:%S"


def parse(s):
    return datetime.datetime.strptime(s.strip(), FMT)


def main():
    rows = list(csv.DictReader(open(f"{D}/timeline.csv")))
    by = collections.defaultdict(list)
    for r in rows:
        by[r["san_owner"]].append(r)
    multi = {k: v for k, v in by.items() if len(v) > 1}

    # current status of each handle
    status, cur_login, cur_id = {}, {}, {}
    for line in open(f"{D}/availability.jsonl"):
        d = json.loads(line)
        status[d["owner"]] = d["status"]
        if d.get("login"):
            cur_login[d["owner"]] = d["login"]
        if d.get("id"):
            cur_id[d["owner"]] = str(d["id"])

    freed_class = {}
    for line in open(f"{D}/freed_emu_check.jsonl"):
        d = json.loads(line)
        freed_class[d["owner"]] = d.get("class")

    consumed = set()
    for r in csv.DictReader(open(f"{D}/consumed.csv")):
        consumed.add(r["src_owner"])

    out = []
    for owner, rs in multi.items():
        rs.sort(key=lambda r: parse(r["first_sign"]))
        for a, b in zip(rs, rs[1:]):
            gap = (parse(b["first_sign"]) - parse(a["last_sign"])).total_seconds() / 86400.0
            # overlap = both ids signing in the same wall-clock interval
            overlap = parse(b["first_sign"]) < parse(a["last_sign"])
            # the successor's signing span (its first to its last signature)
            succ_span = (parse(b["last_sign"]) - parse(b["first_sign"])).total_seconds() / 86400.0
            out.append(dict(
                owner=owner,
                prev_id=a["src_owner_id"], next_id=b["src_owner_id"],
                prev_entries=int(a["entries"]), next_entries=int(b["entries"]),
                prev_first=a["first_sign"], prev_last=a["last_sign"],
                next_first=b["first_sign"], next_last=b["last_sign"],
                gap_days=round(gap, 3),
                overlapping=overlap,
                next_span_days=round(succ_span, 3),
                current_status=status.get(owner, "UNSCANNED"),
                current_login=cur_login.get(owner, ""),
                current_id=cur_id.get(owner, ""),
                freed_class=freed_class.get(owner, ""),
                consumed_by_package=owner in consumed,
            ))

    out.sort(key=lambda r: r["gap_days"])
    with open(f"{D}/takeover_windows.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(out[0]))
        w.writeheader()
        w.writerows(out)

    gaps = [r["gap_days"] for r in out]
    clean = [g for g in gaps if g > 0]
    ov = [r for r in out if r["overlapping"]]
    # attestations minted by a successor account under an inherited handle
    succ_att = sum(r["next_entries"] for r in out)
    succ_att_clean = sum(r["next_entries"] for r in out if not r["overlapping"])

    def pct(xs, p):
        # method="inclusive": the empirical percentile, which never falls outside the
        # observed range (the default "exclusive" method can extrapolate beyond it).
        # With ~10 observations in the tail, p90 and above are unstable; the median is
        # method-invariant (12.16 d).
        return (round(statistics.quantiles(sorted(xs), n=100, method="inclusive")[p - 1], 2)
                if len(xs) > 1 else None)

    summary = dict(
        n_owners_with_multiple_selfsigned_ids=len(multi),
        n_handovers=len(out),
        n_clean_sequential_handovers=len(clean),
        n_overlapping_handovers=len(ov),
        gap_days_all=dict(min=round(min(gaps), 2), max=round(max(gaps), 2),
                          median=round(statistics.median(gaps), 2),
                          mean=round(statistics.fmean(gaps), 2)),
        gap_days_clean_only=dict(
            n=len(clean), min=round(min(clean), 2), max=round(max(clean), 2),
            median=round(statistics.median(clean), 2), mean=round(statistics.fmean(clean), 2),
            p10=pct(clean, 10), p25=pct(clean, 25), p75=pct(clean, 75), p90=pct(clean, 90)),
        clean_gap_buckets={
            "<1d": sum(1 for g in clean if g < 1),
            "1-7d": sum(1 for g in clean if 1 <= g < 7),
            "7-30d": sum(1 for g in clean if 7 <= g < 30),
            "30-90d": sum(1 for g in clean if 30 <= g < 90),
            "90-180d": sum(1 for g in clean if 90 <= g < 180),
            ">=180d": sum(1 for g in clean if g >= 180)},
        attestations_by_successor_accounts=succ_att,
        attestations_by_successor_accounts_clean_handover_only=succ_att_clean,
        attestations_by_first_account=sum(
            int(sorted(rs, key=lambda r: parse(r["first_sign"]))[0]["entries"]) for rs in multi.values()),
        handovers_where_handle_now_freed=sum(1 for r in out if r["current_status"] == "DANGLING_404"),
        handovers_where_handle_consumed_by_package=sum(1 for r in out if r["consumed_by_package"]),
        top10_by_successor_attestations=sorted(
            [{k: r[k] for k in ("owner", "prev_id", "next_id", "prev_entries", "next_entries",
                                "gap_days", "overlapping", "current_status", "consumed_by_package")}
             for r in out], key=lambda r: -r["next_entries"])[:10],
    )
    json.dump(summary, open(f"{D}/takeover_summary.json", "w"), indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    main()
