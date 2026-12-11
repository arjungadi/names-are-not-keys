# census/: measurement pipeline and aggregate outputs

This folder contains the queries and scripts behind the measurements in Sections 4, 5, 6.5 (certificate issuance), 7.3
(OpenTofu) and 8.3 (cost of the pin), with the aggregate outputs they produced. The census counts the GitHub
workflow signing identities in the public Rekor log whose owner was later freed (renamed or deleted), and how many
of the freed names are re-registrable.

```
sql/        BigQuery queries against bigquery-public-data.rekor and deps_dev_v1 (9 files)
scripts/    analysis and probe scripts, Python standard library only except oid_124_census.py, which needs cryptography (22 files)
data/       aggregate outputs (20 files and SHA256SUMS)
CHANGES.md  the labels used in the data, and known caveats of the scripts
```

## Data included

The per-identity inputs are not included: `census.csv`, `owner_ids.csv`, `timeline.csv`, `availability*.jsonl`,
`claimability_*.jsonl`, `freed_*.csv`, `consumed*.csv`, `takeover_windows.csv`, `silent_handover.csv`, the
hand-label and evidence files, and the other row-level outputs. `data/` contains aggregates only. Where an aggregate
keeps per-case rows, the rows are pseudonymous (`ID-NNN`, `PKG-NNN`, `DOMAIN-NNN`, `GT-NNN`, `ORG-GT-NN`) and
numeric account identifiers are removed.

`check/check_claims.py` checks every number the paper takes from `data/`, so the census figures can be checked from
this folder without the inputs. Regenerating an aggregate needs the per-identity inputs and, for the SQL, a billed
BigQuery project.

Most scripts find their data folder through `scripts/nak_paths.py` (`$NAK_DATA`, else `census/data`). The exceptions
are `false_reject_cost.py` and `opentofu_census.py`, which always use `census/data`; `oid_124_census.py`, which
writes to the working directory; and `claimability.py`, `withheld_input_counts.py` and `indeterminate_profile.py`,
which take their paths as arguments. Network probes only read: GET requests, plus read-only POST requests for
GraphQL queries (`graphql_scan.py`, no mutations) and Rekor entry retrieval (`oid_124_census.py`), and DNS, RDAP and
WHOIS lookups (`email_front.py`). The scripts that call the GitHub API with a token (`emu_resolve.py`,
`graphql_scan.py`, `handover_sample.py`, `handover_sample_extra.py`) read it from `~/.gh_token`.

## Inputs that are not included

| Input | Used by |
|---|---|
| the per-identity census inputs (above) | every regeneration step except `oid_124_census.py` and `opentofu_census.py` |
| `withheld_names.json` (`$NAK_WITHHELD`) | `concentration.py` (top-signer handles), `gt_confusion.py` (fixture handles and 20 public control accounts) |
| `lfh_family.json` (`$NAK_LFH_FAMILY`) | `concentration.py`, `false_reject_cost.py`, `silent_handover.py` (membership rule of the one enterprise family) |
| `handover_labels.json` | `handover_classify.py` (the 60 hand labels with their evidence) |
| `mal_set.tsv` (`$NAK_MALSET`), one row per OSV `MAL-` affected package from OSV `all.zip` | `dharm_malware_join.py` |
| `osv_resweep_2026-08-01.json` (the 13-package positive-control list) | `indep_malfeed_sweep.py` |
| a table loaded from `freed_pkgs.csv` (`${FREED_PKGS_TABLE}`) | `sql/freed_dep_edges.sql` |
| the two proof-of-concept log entries `poc-evidence/attestation_{A,B}.json` (self-owned; not included) | `false_reject_cost.py` (proof-of-concept gap only) |

## Pipeline

The paper section is in brackets; "(no)" marks an input that is not included.

| Stage | Script(s) | Input (ships?) | Output in `data/` | Paper numbers |
|---|---|---|---|---|
| 1 Enumeration | `sql/census.sql` | public Rekor dataset (public) | `census.acc.json` `population` | 208,541 owner rows, 311,581,466 entries [§4] |
| 1 Owner-id extraction | `sql/owner_ids.sql` | public Rekor dataset | `census.acc.json` `owner_id_coverage` | 208,531 of 208,541 = 99.995% include the owner identifier `.1.17` [§5.2] |
| 1 Self-signed timeline | `sql/timeline.sql`, `sql/rereg_correct.sql` | public Rekor dataset | `census.acc.json` `realized_reregistration`; `false_reject_cost.summary.json` `corpus` | 86 exact-case names under ≥2 accounts [§5.5]; 208,432 names, 2.552 years, 310,211,902 self-signed entries [§8.3] |
| 1 E-mail front | `sql/exp_domains_full.sql` → `scripts/email_front.py` | `email_domains.csv` (no) | `email_front_2026-08-03.json` | e-mail SANs 6.60% of the log [§4] (`email_front_pct_of_whole_log`; the log-size denominator is a constant in the script) |
| 2 Availability scan | `scripts/graphql_scan.py` | `census.csv` (no), token | `census.acc.json` `population.scanned` | 208,520 probed [§4] |
| 3 Name-status probe | `scripts/claimability.py` | freed-name list (no) | `census.acc.json` `freed`, `claimability` | 8,046 freed (3.86%), 405 false positives removed, 4,401 re-registrable (54.7%) [§4, §5.1] |
| 3 Signup-response partition | `scripts/partition_freed.py` | `claimability_2026-08-01.jsonl` (no) | `freed_partition_2026-08-03.json` | TAKEN 3,559, RESERVED 77, NAME_POLICY 9 [§5.1] |
| 3 Renamed vs deleted | `scripts/emu_resolve.py` | `freed_ids.csv` (no), token | `census.acc.json` `claimability.by_class` | 3,533 of 3,570 renamed = 98.96%; 867 of 4,475 deleted = 19.37%; 5.1-fold [§5.5] |
| 4 Validation, constructed set | `scripts/gt_confusion.py` | `withheld_names.json`, `claimability_*.jsonl` (no) | `gt_confusion_2026-08-01.json`, `census.acc.json` `ground_truth_validation` | 109 cases (31 free: 30 random + 1 self-freed; 78 taken), 0 errors [§4] |
| 4 Validation, third-party names | none (a manual check against GitHub's own lookup by numeric id, 2026-08-09) | none | `gt_organic_freed_2026-08-09.json` | 28 names: 22 freed correct (Wilson 85.1–100%), 6 enterprise controls rejected [§4] |
| 5 Census aggregate | `scripts/verify_headlines.py` | per-identity inputs (no) | `census.acc.json` | combines stages 1-3 |
| 6 deps.dev join | `sql/consumed_names.sql`, `sql/consumed.sql`, `sql/freed_dep_edges.sql` → `scripts/both_axes.py` | `consumed_names.csv`, `freed_emu_check.jsonl`, `freed_dep_edges.csv` (no) | `both_axes.json` | 2,614 packages (npm 1,817, PyPI 796, RubyGems 1); 2,597 re-registrable; 643 depended upon [§5.1] |
| 7 `.1.24` coverage | `scripts/oid_124_census.py` | live public Rekor API (public) | `oid_124_2026-08-03.json` `by_issuer` (GitHub Actions) | 538 of 543 = 99.08% since 2026-05-26 [§5.2] |
| 8 Realized handovers | `scripts/takeover_window.py` | `timeline.csv`, `availability.jsonl`, `freed_emu_check.jsonl`, `consumed.csv` (no) | `takeover_summary.json` | 91 handovers [§5.5, §8.3] |
| 8 Handover review | none (manual census of the 91, 2026-08-02) | `takeover_windows.csv` (no) | `handover_91_review.json` | 67 same organisation, 24 unattributable, 0 unrelated [§5.5] |
| 8 Latent handovers | `scripts/silent_handover.py` | `timeline.csv`, `availability.jsonl`, `consumed.csv` (no), `lfh_family.json` | `false_reject_cost.summary.json` `q1` | 640 latent discontinuities [§8.3] |
| 8 Handover sample | `scripts/handover_sample.py` → `scripts/handover_sample_extra.py` → `scripts/handover_classify.py` | `silent_handover.csv` (no), token, `handover_labels.json` | `false_reject_cost.summary.json` `q2` | 11 of 60 with a public notice = 18.3% (Wilson 10.6–29.9%) [§8.3] |
| 8 Latent sample profile | `scripts/indeterminate_profile.py` | `handover_sample_review.json` (no) | `indeterminate_profile_2026-11-29.json` | of the 35 INDETERMINATE latent cases, 23 have a fetched profile with no repositories, events, name or bio (a 24th has no profile record) [§5.5] |
| 8 Cost of the pin | `scripts/false_reject_cost.py` | the handover outputs above (no), PoC bundles | `false_reject_cost.summary.json` (projection of `false_reject_cost.json` with per-identity lists dropped) | 731 events, 1.37 approvals per 1,000 owners per year; 1,413,225 of 310,211,902 = 0.456%; 1,377,476 = 97.5% in one cluster [§8.3] |
| 9 Concentration | `scripts/concentration.py` | `census.csv`, `claimability_*.jsonl`, `availability.jsonl`, `consumed.csv`, `downstream_downloads.jsonl` (no), `withheld_names.json`, `lfh_family.json` | `concentration.json`, `census.acc.json` `concentration` | Gini 0.988 / 0.993; largest identity 69.06%; 16 identities = 89.61% of freed entries; package Gini 0.536 over 1,355; 793 of 807 outside the enterprise [§5.6] |
| 10 Malware join | `scripts/dharm_malware_join.py` | `mal_set.tsv`, `consumed_names.csv`, `freed_emu_check.jsonl` (no) | `dharm_malware_join.summary.json` (aggregate of `dharm_malware_join.json`, not included) | 234,449 malicious packages, 525 with keyless provenance, 14 under a freed identity, 0 rebindings [§5.5] |
| 10 Held-out corpus | `scripts/indep_malfeed_sweep.py` | `freed_pkgs.csv`, `rereg_correct.csv`, `consumed_names.csv`, `freed_dep_edges.csv`, `osv_resweep_2026-08-01.json` (no) | `indep_malfeed_sweep_2026-08-03.json` `set_CTL_positive_control` | 2 of 13 recovered [§5.5] |
| 11 OpenTofu | `scripts/opentofu_census.py` | public registry tree and GitHub (public) | `opentofu_census_2026-08-02.summary.json` | 3,375 namespaces, 39 freed (1.16%), 36 re-registrable [§7.3] |
| 12 Fulcio issuance | `sql/fulcio_issuance_by_quarter.sql` | public Rekor dataset (public) | `fulcio_issuance.json` `complete_quarters_millions` | 402.0 million (2026-Q1) and 797.0 million (2026-Q2) certificates, all identity types [§6.5] |

`scripts/nak_paths.py` provides the data root, `lfh_predicate()` and `withheld()` to the other scripts. The remaining
files in `data/`:

| File | Content |
|---|---|
| `panel_prospective_2026-08-20.json` | the schedule of the daily availability re-probes counted in the Ethics section (18 days, 8,046 names); the panel's results are not reported |
| `public_suffix_list_2026-08-03.dat` | the public suffix list read by `scripts/email_front.py` |
| `DEPENDENTS-METHOD.txt` | how `sql/freed_dep_edges.sql` was run against the deps.dev dependents table |

## Numbers that need a record or a counts-only aggregate

- Section 4 (398 + 7 false positives; 21 unprobed rows, 20 enterprise short codes and 1 empty owner; the footnote's
  3 owner rows and 7 entries with long-lived certificates) and Section 5.3 (24,064 and 24,066 exact SANs, 6,860 and
  6,862 repositories, a median of one SAN, 2,399 owners with one SAN): `data/withheld_input_counts_2026-11-28.json`,
  written by `scripts/withheld_input_counts.py`, which reads the per-identity inputs (not included) and writes
  counts only.
- Section 5.4 (20,098 pin locations, 6,778 of them in documentation, 2,768 identities, 603 pinned by another
  account, 7 freed and pinned only by their former account): the code-search record `../records/R8/r8-aggregate.json`;
  the 6,778 pin locations in `.md` files are in `data/withheld_input_counts_2026-11-28.json`
  (`section5_4_pin_locations`).
- Section 5.5 (94 case-folded names under two or more accounts): the record `../records/census-metrics/`; the
  exact-case 86 is in `data/census.acc.json`.
- Section 7.3 (the `tofu init` substitution test, OpenTofu 1.12.5): the experiment record `../records/R5/`.

Scripts and queries of the measurement that produce no number in the paper are not included.
