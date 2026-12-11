#!/usr/bin/env python3
"""Silent handovers (latent owner-identifier changes): handles that still exist on GitHub but now
resolve to a numeric account id that never self-signed under that handle.

These are invisible to the DANGLING_404 freed scan (the handle is registered, so the
scan does not flag it) and invisible to the 86-provable re-registration count (the new
holder has not signed yet).

De-confounding: we compare the current account id only against the set of
self-signed ids from data/timeline.csv (rows exist only where Fulcio .1.16
source-repo owner == SAN owner). owner_ids.csv is not used because it also
contains the ids of *callers* of reusable workflows, which inflates the count.

Input : data/availability.jsonl, data/timeline.csv, data/consumed.csv
Output: data/silent_handover.csv, data/silent_handover_summary.json
Run   : python3 scripts/silent_handover.py   (run from census/)
"""
import csv, json, collections, os, datetime

import nak_paths as P                     # data root: $NAK_DATA or census/data
D = P.D


def main():
    self_ids = collections.defaultdict(set)
    self_rows = collections.defaultdict(list)
    for r in csv.DictReader(open(f"{D}/timeline.csv")):
        self_ids[r["san_owner"]].add(r["src_owner_id"])
        self_rows[r["san_owner"]].append(r)

    consumed = {r["src_owner"] for r in csv.DictReader(open(f"{D}/consumed.csv"))}

    rows, naive_flag = [], 0
    no_selfsign = 0
    for line in open(f"{D}/availability.jsonl"):
        d = json.loads(line)
        if d.get("status") != "exists":
            continue
        # Counted only to report how badly the naive string test overcounts; never used as a result.
        if d.get("reregistered_naive_datestring", d.get("reregistered")):
            naive_flag += 1
        cur = str(d.get("id"))
        sids = self_ids.get(d["owner"])
        if not sids:
            no_selfsign += 1          # every attestation was minted by a caller repo
            continue
        if cur in sids:
            continue                   # current holder did sign -> not a handover
        # current holder never self-signed under this handle
        last = max(r["last_sign"] for r in self_rows[d["owner"]])
        rows.append(dict(
            owner=d["owner"], current_id=cur, current_login=d.get("login"),
            current_type=d.get("type"), current_created_at=d.get("created_at"),
            historical_selfsigned_ids="|".join(sorted(sids)),
            n_historical_selfsigned_ids=len(sids),
            attestations=int(d.get("entries", 0)),
            last_selfsign=last,
            days_since_last_selfsign=round(
                (datetime.datetime(2026, 7, 30) -
                 datetime.datetime.strptime(last.strip(), "%Y-%m-%d %H:%M:%S")).days, 0),
            consumed_by_package=d["owner"] in consumed,
        ))

    rows.sort(key=lambda r: -r["attestations"])
    with open(f"{D}/silent_handover.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    att = [r["attestations"] for r in rows]
    # Coldness: gap between the handle's last self-signature and the creation of
    # the account that now has it. A same-day gap is almost always a self-
    # migration (org move); a gap of >=30d suggests that a later-created
    # account took over a handle that had already been used for signing.
    LFH = P.lfh_predicate()   # membership rule read from data/lfh_family.json (not included)
    buckets = collections.Counter()
    bucket_att = collections.Counter()
    created_after, cold = 0, []
    for r in rows:
        try:
            ca = datetime.datetime.strptime(r["current_created_at"], "%Y-%m-%dT%H:%M:%SZ")
            ls = datetime.datetime.strptime(r["last_selfsign"].strip(), "%Y-%m-%d %H:%M:%S")
        except Exception:
            buckets["no_created_at"] += 1
            continue
        g = (ca - ls).total_seconds() / 86400.0
        r["days_last_signature_to_new_account_creation"] = round(g, 2)
        if g > 0:
            created_after += 1
        k = ("pre_existing_account" if g < 0 else "same_day" if g < 1 else
             "1-7d" if g < 7 else "7-30d" if g < 30 else "30-180d" if g < 180 else "ge_180d")
        buckets[k] += 1
        bucket_att[k] += r["attestations"]
        if g >= 30:
            cold.append(r)
    cold_att = sum(r["attestations"] for r in cold)

    summary = dict(
        naive_reregistered_flag_in_availability_jsonl=naive_flag,
        deconfounded_silent_handovers=len(rows),
        existing_handles_with_no_selfsigned_attestation_excluded=no_selfsign,
        total_attestations_on_silent_handover_handles=sum(att),
        max_attestations=max(att), median_attestations=sorted(att)[len(att) // 2],
        n_ge_100_attestations=sum(1 for a in att if a >= 100),
        n_ge_1000_attestations=sum(1 for a in att if a >= 1000),
        n_consumed_by_package=sum(1 for r in rows if r["consumed_by_package"]),
        n_current_account_created_after_last_selfsign=created_after,
        coldness_buckets_n=dict(buckets),
        coldness_buckets_attestations=dict(bucket_att),
        COLD_handovers_ge30d=dict(
            definition=("current holder never self-signed under the handle AND the holding "
                        "account was created >=30 days after the handle's last signature -- "
                        "excludes same-day org self-migration by construction"),
            n=len(cold), attestations=cold_att,
            n_consumed_by_package=sum(1 for r in cold if r["consumed_by_package"]),
            n_ge_100_attestations=sum(1 for r in cold if r["attestations"] >= 100),
            n_type_org=sum(1 for r in cold if r["current_type"] == "Organization"),
            n_type_user=sum(1 for r in cold if r["current_type"] == "User"),
            n_lfh_family=sum(1 for r in cold if LFH(r["owner"])),
            top1_share_of_cold_attestations_pct=round(
                100 * max(r["attestations"] for r in cold) / cold_att, 2),
            top10=[{k: r[k] for k in ("owner", "attestations", "current_type",
                                      "days_last_signature_to_new_account_creation",
                                      "consumed_by_package")}
                   for r in sorted(cold, key=lambda r: -r["attestations"])[:10]]),
        n_type_org=sum(1 for r in rows if r["current_type"] == "Organization"),
        n_type_user=sum(1 for r in rows if r["current_type"] == "User"),
        top15=[{k: r[k] for k in ("owner", "current_id", "current_type",
                                  "current_created_at", "historical_selfsigned_ids",
                                  "attestations", "last_selfsign", "consumed_by_package")}
               for r in rows[:15]],
    )
    json.dump(summary, open(f"{D}/silent_handover_summary.json", "w"), indent=2)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
    main()
