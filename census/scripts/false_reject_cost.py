#!/usr/bin/env python3
"""false_reject_cost.py: operational false-reject cost of the owner-identifier pin.

The defense pins the immutable Fulcio
owner identifier (OID 1.3.6.1.4.1.57264.1.17) and rejects any attestation whose
owner-id differs from the pinned one. A pin that rejects benign rebrands and
org-migrations is not deployable. This script measures that cost against the
historical record, and evaluates whether a refined policy recovers it without
accepting our demonstrated forgery.

Inputs (all local, read-only; no network):
  data/timeline.csv            de-confounded self-signing population
                               (.1.16 source-repo owner == SAN owner), the correct
                               denominator for an owner-id pin
  data/owner_ids.csv           not de-confounded; kept only to show the inflation
  data/takeover_windows.csv    the 91 realized handovers (two ids both signed)
  data/silent_handover.csv     the 640 latent handovers (new holder has not signed)
  data/handover_sample_review.json   the 60 hand-labelled cases (drawn from the 640)
  data/freed_emu_check.jsonl   current login of a handle's historical id(s)
  poc-evidence/attestation_{A,B}.json   the demonstrated forgery's two log entries (not included)

Output:
  data/false_reject_cost.json  the cost aggregate behind Table 7 (the shipped copy is false_reject_cost.summary.json)
  stdout: the same as a readable report

Run:  python3 scripts/false_reject_cost.py        (from any directory)
"""
import csv, json, math, datetime, collections, os
import nak_paths                          # for lfh_predicate(); this script's own data root is fixed to census/data (D below)

FMT = "%Y-%m-%d %H:%M:%S"
A = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # census/
D = os.path.join(A, "data")
P = os.path.join(A, "poc-evidence")


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (round((c - h) / d, 4), round((c + h) / d, 4))


def dt(s):
    return datetime.datetime.strptime(s.strip(), FMT)


# ---------------------------------------------------------------- population
tl = list(csv.DictReader(open(f"{D}/timeline.csv")))
by = collections.defaultdict(list)
for r in tl:
    by[r["san_owner"]].append(r)
multi = {k: sorted(v, key=lambda r: dt(r["first_sign"])) for k, v in by.items() if len(v) > 1}

N_HANDLES = len(by)
N_ATT = sum(int(r["entries"]) for r in tl)
SPAN_D = (max(dt(r["last_sign"]) for r in tl) - min(dt(r["first_sign"]) for r in tl)).days
SPAN_Y = SPAN_D / 365.25

succ_att = sum(int(r["entries"]) for v in multi.values() for r in v[1:])

# the confounded count, for contrast only
oid = list(csv.DictReader(open(f"{D}/owner_ids.csv")))
confounded = sum(1 for r in oid if int(r["distinct_owner_ids"]) >= 2)
worst = max(oid, key=lambda r: int(r["distinct_owner_ids"]))

tw = list(csv.DictReader(open(f"{D}/takeover_windows.csv")))
TOT_H, TOT_A = len(tw), sum(int(r["next_entries"]) for r in tw)

sh = list(csv.DictReader(open(f"{D}/silent_handover.csv")))
latent = set(r["owner"] for r in sh)
latent_att = sum(int(r["attestations"]) for r in sh)

# ---------------------------------------------------------------- the PoC gap
def itime(f):
    b = json.load(open(f"{P}/{f}"))["attestations"][0]["bundle"]
    return int(b["verificationMaterial"]["tlogEntries"][0]["integratedTime"])

POC_GAP_D = (itime("attestation_B.json") - itime("attestation_A.json")) / 86400.0

# ---------------------------------------------------------------- policies
# Each policy returns the set of handovers it exempts (accepts despite the id change).
def ex_none(rs):            return []
def ex_overlap(rs):         return [r for r in rs if r["overlapping"] == "True"]
def ex_gap(T):              return lambda rs: [r for r in rs if float(r["gap_days"]) < T]
def ex_holder(rs):          return [r for r in rs if r["current_id"] == r["next_id"]]

POLICIES = [
    ("P0  naive: reject ANY owner-id change", ex_none, "sound"),
    ("P1  exempt overlapping signing windows", ex_overlap, "sound"),
    ("P3  exempt if successor still holds the handle today", ex_holder, "attacker-controlled"),
] + [(f"P2  exempt if freeing gap < {T} d", ex_gap(T), "attacker-controlled")
     for T in (0.02, 0.1, 1, 7, 30, 90, 180)]

policy_rows = []
for name, fn, cls in POLICIES:
    ex = fn(tw)
    ex_a = sum(int(r["next_entries"]) for r in ex)
    # does the policy still reject our demonstrated forgery?
    # the PoC: non-overlapping, gap = POC_GAP_D, successor is the current holder of the handle
    if name.startswith("P1"):
        poc_rejected = True                      # PoC windows do not overlap
    elif name.startswith("P3"):
        poc_rejected = False                     # the successor S has fixture-name-poc today
    elif name.startswith("P2"):
        T = float(name.rsplit("< ", 1)[1].split()[0])
        poc_rejected = not (POC_GAP_D < T)
    else:
        poc_rejected = True
    policy_rows.append(dict(
        policy=name, discriminator_class=cls,
        handovers_rejected=TOT_H - len(ex), handovers_exempted=len(ex),
        attestations_rejected=TOT_A - ex_a, attestations_exempted=ex_a,
        false_reject_rate_attestation_pct=round(100 * (TOT_A - ex_a) / N_ATT, 6),
        rejected_handovers_as_pct_of_all_handles=round(100 * (TOT_H - len(ex)) / N_HANDLES, 6),
        share_of_naive_false_rejects_recovered_pct=round(100 * ex_a / TOT_A, 4),
        rejects_our_demonstrated_forgery=poc_rejected))

# ---------------------------------------------------------------- who the false rejects are
fe = {}
for line in open(f"{D}/freed_emu_check.jsonl"):
    d = json.loads(line)
    fe[d["owner"]] = d
renamed = {o: v["current_login"] for o, v in fe.items()
           if v["class"] == "FREED_RENAMED" and o in set(r["owner"] for r in tw)}

LFH = nak_paths.lfh_predicate()   # membership rule read from data/lfh_family.json (not included)
fam = [r for r in tw if LFH(r["owner"])]
fam_a = sum(int(r["next_entries"]) for r in fam)
fam_window = sorted(r["next_first"][:10] for r in fam)

# ---------------------------------------------------------------- hand labels (latent only)
rev = json.load(open(f"{D}/handover_sample_review.json"))
cases = rev["cases"]
n = len(cases)
lab = collections.Counter(c["classification"] for c in cases)
notice = sum(1 for c in cases if c["defensive_reregistration_notice"])
sample_owners = set(c["owner"] for c in cases)

hand = {k: dict(k_=v, n=n, p=round(v / n, 4), wilson95=wilson(v, n),
                extrapolated_to_640=[math.floor(wilson(v, n)[0] * len(latent)),
                                     math.ceil(wilson(v, n)[1] * len(latent))])
        for k, v in lab.items()}
hand["PUBLIC_HANDOVER_NOTICE"] = dict(k_=notice, n=n, p=round(notice / n, 4),
                                      wilson95=wilson(notice, n),
                                      extrapolated_to_640=[math.floor(wilson(notice, n)[0] * len(latent)),
                                                           math.ceil(wilson(notice, n)[1] * len(latent))])

# ---------------------------------------------------------------- rotation demand
events = TOT_H + len(sh)
handles_ever = len(set(multi) | latent)
rot_per_1k_yr = round(1000 * events / N_HANDLES / SPAN_Y, 3)

out = dict(
    generated="2026-08-01",
    corpus=dict(source="data/timeline.csv (de-confounded: Fulcio .1.16 owner == SAN owner)",
                self_signing_handles=N_HANDLES, self_signed_attestations=N_ATT,
                window_first=min(r["first_sign"] for r in tl),
                window_last=max(r["last_sign"] for r in tl),
                window_days=SPAN_D, window_years=round(SPAN_Y, 3)),
    confounded_contrast=dict(
        handles_with_ge2_owner_ids_in_owner_ids_csv=confounded,
        worst_case=dict(owner=worst["owner_name"], distinct_owner_ids=int(worst["distinct_owner_ids"])),
        note="owner_ids.csv counts every .1.17 seen against a SAN owner, including reusable-workflow "
             "callers, so it is NOT the pin's population. Use timeline.csv."),
    q1_population_at_risk=dict(
        realized_handles=len(multi), realized_handovers=TOT_H,
        realized_successor_attestations=succ_att,
        realized_handle_pct=round(100 * len(multi) / N_HANDLES, 5),
        realized_attestation_pct=round(100 * succ_att / N_ATT, 5),
        latent_handles=len(latent), latent_attestations_already_on_those_handles=latent_att,
        latent_handle_pct=round(100 * len(latent) / N_HANDLES, 5),
        overlap_realized_and_latent=sorted(set(multi) & latent)),
    q2_hand_labels=dict(
        sample_source=rev["source"], sample_n=n, sample_population=rev["source_rows"],
        counts=dict(lab), rates=hand,
        sample_cases_also_in_realized_population=sorted(sample_owners & set(multi)),
        transportability="ZERO overlap: the 60 hand-labelled cases are all drawn from the 640 LATENT "
                         "handovers, which are disjoint from the 86 REALIZED ones by construction "
                         "(silent_handover requires the current holder never self-signed). The labelled "
                         "rates describe the latent population only."),
    q3_policies=policy_rows,
    q3_poc=dict(prev_id="P_OWNER_ID_POC", next_id="S_OWNER_ID_POC",
                gap_days=round(POC_GAP_D, 5), gap_seconds=round(POC_GAP_D * 86400),
                min_positive_gap_observed_in_corpus=min(float(r["gap_days"]) for r in tw
                                                        if float(r["gap_days"]) > 0),
                in_pinned_rekor_dataset=False,
                note="The PoC accounts postdate the pinned Rekor export, so the PoC is evaluated by its "
                     "shape (gap, overlap, current holder), not by a row in takeover_windows.csv."),
    q3_who_the_false_rejects_are=dict(
        brandcluster_handovers=len(fam), brandcluster_successor_attestations=fam_a,
        brandcluster_share_of_all_false_rejected_attestations_pct=round(100 * fam_a / TOT_A, 3),
        brandcluster_handles=sorted(set(r["owner"] for r in fam)),
        brandcluster_next_first_dates=fam_window,
        predecessor_renamed_away_evidence=renamed,
        non_brandcluster_successor_attestations=TOT_A - fam_a,
        non_brandcluster_attestation_pct=round(100 * (TOT_A - fam_a) / N_ATT, 6)),
    q4_rotation_demand=dict(
        rotation_events_realized_plus_latent=events, distinct_handles=handles_ever,
        rotations_per_1000_pinned_owners_per_year=rot_per_1k_yr,
        auto_verifiable_share_pct=[100 * x for x in hand["PUBLIC_HANDOVER_NOTICE"]["wilson95"]]),
)

json.dump(out, open(f"{D}/false_reject_cost.json", "w"), indent=2)
print(json.dumps(out, indent=2))
