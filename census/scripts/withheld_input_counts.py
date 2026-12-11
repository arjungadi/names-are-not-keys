#!/usr/bin/env python3
"""Counts-only aggregates over per-identity inputs that are not included. It prints and writes counts; no name,
id, or row leaves the inputs.

Usage: python3 withheld_input_counts.py CENSUS_CSV AVAILABILITY_JSONL CLAIMABILITY_JSONL R9_CSV R8_PINS_JSONL OUT_JSON

Inputs (not included): census.csv (owner_name, entries, first_seen, last_seen per owner row),
availability.jsonl (one probe result per scanned owner, key "owner"), claimability_2026-08-01.jsonl (one signup-path
check per unresolvable name: "name", "claimable", "live"), R9's per-owner result r9.csv (owner_name, distinct_sans,
distinct_repos, entries; produced by records/R9/exact_san.sql) and R8's per-location pins.jsonl (one code-search hit
per line, key "path"; produced by records/R8/harvest.sh and classify.py).
"""
import csv
import json
import os
import statistics
import sys

WINDOW_END = "2026-07-31"   # census window ends 2026-07-30; last_seen is MAX(NotAfter) (census.sql)


def main(census_csv, availability, claimability, r9_csv, r8_pins, out):
    rows = list(csv.DictReader(open(census_csv)))
    scanned = set()
    for line in open(availability):
        try:
            scanned.add(json.loads(line).get("owner"))
        except ValueError:
            pass
    unscanned = [r["owner_name"] for r in rows if r["owner_name"] not in scanned]
    late = [r for r in rows if r["last_seen"] > WINDOW_END]

    live, reg = {}, set()
    for line in open(claimability):
        j = json.loads(line)
        live[j["live"]] = live.get(j["live"], 0) + 1
        if j["claimable"] == "AVAILABLE" and j["live"] == "ABSENT":
            reg.add(j["name"])

    r9 = list(csv.DictReader(open(r9_csv)))
    regl = {n.lower() for n in reg}

    def agg(sel):
        sans = [int(r["distinct_sans"]) for r in sel]
        return {"owners": len(sel), "distinct_exact_sans": sum(sans),
                "distinct_repositories": sum(int(r["distinct_repos"]) for r in sel),
                "sans_per_owner_median": statistics.median(sans), "sans_per_owner_max": max(sans),
                "owners_with_one_san": sum(1 for x in sans if x == 1)}

    exts = {}
    n_pins = 0
    for line in open(r8_pins):
        n_pins += 1
        e = os.path.splitext(json.loads(line)["path"].lower())[1]
        exts[e] = exts.get(e, 0) + 1
    other_docs = (".rst", ".txt", ".adoc", ".markdown", ".mdx", ".html")
    res = {
        "schema": "nak/withheld_input_counts/1",
        "note": "counts only, computed from per-identity inputs that are not released",
        "section4_population": {
            "census_rows": len(rows), "scanned": len(rows) - len(unscanned), "unscanned": len(unscanned),
            "unscanned_empty_owner": sum(1 for n in unscanned if n == ""),
            "unscanned_enterprise_short_codes": sum(1 for n in unscanned if "_" in n),
            "rows_with_last_seen_after_window": len(late),
            "entries_on_those_rows": sum(int(r["entries"]) for r in late),
        },
        "section4_false_positives": {
            "unresolvable_names_checked": sum(live.values()),
            "freed": live.get("ABSENT", 0),
            "enterprise_managed_resolving_via_sso": live.get("LIVE_EMU", 0),
            "resolved_on_reprobe": live.get("LIVE", 0),
            "false_positives_removed": live.get("LIVE_EMU", 0) + live.get("LIVE", 0),
            "registrable": len(reg),
        },
        "section5_4_pin_locations": {
            "pin_locations": n_pins,
            "in_markdown_files": exts.get(".md", 0),
            "rule": "documentation = file extension .md (case-insensitive); the rest are scripts and configuration",
            "in_other_documentation_like_extensions": sum(exts.get(e, 0) for e in other_docs),
        },
        "section5_3_exact_san": {
            "exact_case_owner_match": agg([r for r in r9 if r["owner_name"] in reg]),
            "case_insensitive_owner_match": agg([r for r in r9 if r["owner_name"].lower() in regl]),
        },
    }
    json.dump(res, open(out, "w"), indent=1)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 7:
        sys.exit(__doc__)
    main(*sys.argv[1:])
