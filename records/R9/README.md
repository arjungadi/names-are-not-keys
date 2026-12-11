# R9 — owner-level vs exact-SAN exposure (Section 5.3)

Date: 2026-11-26. Ran on an author-owned GCP VM via `bq`; query over the PUBLIC dataset
`bigquery-public-data.rekor.Identities`. Read-only; one column (`SANExtensionURIs`) with the same
GitHub-front SAN filter as the census. Bytes billed 304,869,277,696 (~0.305 TB, ~$1.91 at $6.25/TB).

Query: `exact_san.sql` (per-owner COUNT(DISTINCT san), COUNT(DISTINCT repo)). The raw per-owner result
(`gated/r9.csv`) is per-identity and not released. Aggregation over the 2026-08-01
re-registrable snapshot (`aggregate.py`, offline) prints aggregates only:

```
reregistrable_owners_in_snapshot : 4,389
matched_in_r9                    : 4,402   (= the paper's 4,401 owner-level figure)
distinct_exact_sans_total        : 24,066
distinct_repositories_total      : 6,862
sans_per_owner_median            : 1.0
sans_per_owner_max               : 906
owners_with_one_san              : 2,399   (~55%)
```

## What it establishes
The bound: **owner-scoped** pins (`gh --owner`, cosign owner regexp, Kubewarden
`owner`) are reproducible by any successor of the owner name for **all 4,401** re-registrable owners.
**Exact-SAN** pins are reproducible for the owner's **24,066 distinct SANs** across 6,862 repositories,
*unless* GitHub retired that owner/repository pair (retirement depends on clone/Actions-use counts that
are not public — so this is the upper bound, stated as the condition). For ~55% of owners the two
exposures coincide (a single exact SAN); a few owners carry many (max 906).

Files: `exact_san.sql`, `aggregate.py`, `r9-aggregate.json`, `gated/r9.csv` (not released), `SHA256SUMS`.
