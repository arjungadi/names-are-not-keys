# Names Are Not Keys: Identity Rebinding in Keyless Software Signing (research artifact)

Arjun Gadi (Independent Researcher, ORCID [0009-0002-2067-5219](https://orcid.org/0009-0002-2067-5219)).
Artifact of the paper published at ACM ASIA CCS 2027, https://doi.org/10.1145/3862624.3873996.
Repository: https://github.com/arjungadi/names-are-not-keys (version 1.0).

This is the full research artifact. Everything is released except records that identify third-party accounts (the
list of freed names, the per-identity census rows, the per-identity results of the code-search and exact-SAN runs,
and the restricted evidence of the GitLab reproduction), because publishing them would give an attacker a ready list
of targets. One command re-derives every number in the paper from the released files.

In the text records, the self-owned fixture organizations, accounts and packages used in the experiments, their
numeric identifiers, transparency-log indices, artifact digests and run identifiers are replaced by labels such as
`fixture-name-r1`, `P_OWNER_ID_R1` and `SHA256_R1_P_A_ARTIFACT`; equal labels mean equal values. The production
certificates, Sigstore bundles and artifacts of those runs are included unchanged (status `verbatim` in each run's
`SANITIZATION.tsv`), so the literal values can be read from them.

## Quick start (Python >= 3.10; no network after a one-time pip install)

    python3 check/check_claims.py                     # seals + every paper sentence that states a number -> PASS/FAIL
    pip install -r verifier/requirements-lock.txt     # exact tested versions (or requirements.txt for ranges)
    (cd verifier && ./run_tests.sh)                   # reference verifier test suite (results go to a temp dir)
    python3 defense-cost/derive.py                    # Sections 8.3-8.4 cost and overhead numbers

## Expected results

Measured on macOS 15.4 (Darwin 24.4.0, x86_64, Intel Core i5-8257U) with CPython 3.12.3 and the exact package
versions in `verifier/requirements-lock.txt`. Runtimes are wall-clock on that machine.

| Command | Expected output | Runtime |
|---|---|---|
| `python3 check/check_claims.py` | last line `RESULT  PASS=101  WITHHELD=0  FAIL=0  NOT-DERIVABLE=0  SEAL-FAIL=0  exit=0`; `seals: 13 checked, 0 failing` | < 1 s |
| `(cd verifier && ./run_tests.sh)` | `242 passed, 3 skipped` (the 3 need the sigstore-go driver, see `verifier/README.md`); branch coverage 99% | about 15 s |
| `(cd verifier && python3 bench/mutation_check.py)` | `29/29 mutants killed` | about 45 s |
| `python3 verifier/bench/bench.py` | medians about 0.70 ms without and 1.32 ms with a hand-off on the machine above (they scale with the host); `handoff_size_bytes` 2317 | about 7 s |
| `python3 defense-cost/derive.py` | `approvals_per_1000_owners_per_year` 1.37, `false_reject_share_pct` 0.456 | < 1 s |

Re-running the queries in `census/sql/` is billed by BigQuery. Two costs are recorded: the exact-SAN query of R9
billed 304,869,277,696 bytes (`records/R9/README.md`), and one deps.dev dependents scan billed 542.9 GB
(`census/data/DEPENDENTS-METHOD.txt`). The cost of the other queries was not recorded.

## Contents

| Folder | What | Paper |
|---|---|---|
| `census/` | measurement pipeline (SQL, classifier, false-positive controls, validation, joins) and its aggregate outputs; counts-only aggregates over the withheld per-identity inputs | Sections 4, 5, 6.5, 7.3, 8.3 |
| `replay/` | how the end-to-end demonstration was run on organizations we own (scripts as run are in `records/R1`) | Section 6 |
| `verifier/` | the reference verifier (the defense): specification `SPEC.md`, implementation, test suite, mutation check, benchmark | Sections 8.1-8.4, Algorithm 1, Listing 2 |
| `defense-cost/` | derivation of the approval rate, false-reject share, hand-off size and timing | Sections 8.3-8.4 |
| `records/` | the experiment records, with checksums for every run we sealed and, for six runs, hashes of the predictions recorded before the run; sanitization table per run | Sections 5-8 |
| `classification/` | the 145-system classification (Appendix C), as CSV and Markdown | Section 7.1, Appendix C |
| `check/` | the claim checker and its claim list | all |

## Paper claims → files → commands

| Claim (section) | Files | Command |
|---|---|---|
| 208,520 identities; 8,046 freed (3.86%); 4,401 re-registrable (54.7%); partition 3,559 / 77 / 9 (Abstract, 1, 5.1) | `census/data/census.acc.json`, `freed_partition_2026-08-03.json` | `check/check_claims.py` (claims `5.1-*`) |
| 405 false positives = 398 + 7; 21 unprobed rows; 109-name ground truth; 22/22 third-party names (Wilson 85.1-100%) (4) | `census/data/withheld_input_counts_2026-11-28.json`, `gt_confusion_2026-08-01.json`, `gt_organic_freed_2026-08-09.json` | checker `4-*` |
| 2,614 / 2,597 / 643 packages (5.1) | `census/data/both_axes.json` | checker |
| 99.995% `.1.17` coverage; 99.08% `.1.24` (5.2) | `census/data/census.acc.json`, `oid_124_2026-08-03.json` | checker |
| 24,064 exact SANs / 6,860 repositories (24,066 / 6,862 case-folded); median 1; 2,399 single (5.3) | `census/data/withheld_input_counts_2026-11-28.json`; `records/R9/` | checker |
| 20,098 pin locations (6,778 in Markdown); 2,768; 603; 7 self-pins; 0 third-party (5.4) | `records/R8/r8-aggregate.json`, `census/data/withheld_input_counts_2026-11-28.json` | checker |
| 94 / 86 names under two accounts; 91 handovers, 67 / 24 / 0; 98.96% vs 19.37% (5.5) | `records/census-metrics/`, `census/data/census.acc.json`, `handover_91_review.json` | checker |
| malware 234,449 / 525 / 14; recall 2 of 13 (5.5); Gini, 69.06%, 89.61% (5.6) | `census/data/dharm_malware_join.summary.json`, `indep_malfeed_sweep_2026-08-03.json`, `concentration.json` | checker |
| byte-identical SAN, differing `.1.17`/`.1.15`/`.1.24` (6.1) | `records/R1/out/*/*/fields.txt`, `san_der_sha256.txt`, `bundle.jsonl` | checker |
| delivery: same URL, different artifact, `gh` exit 0, owner-identifier pins reject (6.2); HTTP 422 under immutable releases | `records/R1/out/`, `records/R1-publish-log/` | checker |
| five verifiers accept S; versions; no CLI flag (6.3, Table 5) | `records/R1`, `records/R2`, `records/R2-linux` | checker |
| admission controllers; Kyverno `.1.17` pin fails (6.4, Listing 1) | `records/R3/`, `records/unsealed/kind-demo/` | checker |
| 145 systems: 39 / 8 / 16 / 67 / 11 / 4 (7.1, App. C) | `classification/systems.csv` | checker |
| OpenTofu 3,375 / 39 / 36; `tofu init` (7.3); npm first-use window (7.3) | `census/data/opentofu_census_2026-08-02.summary.json`, `records/R5/`, `records/unsealed/npm-poc/` | checker |
| verifier accepts P, rejects S, crypto passes; rename accepted; bypasses handled (8.1) | `verifier/`, `records/verifier-fix/` | `(cd verifier && ./run_tests.sh)` |
| 1.37 approvals per 1,000 owners per year; 0.456%; 97.5%; 18.3% (8.3) | `census/data/false_reject_cost.summary.json` | `python3 defense-cost/derive.py` |
| admission rules P0-P3; hand-off cases; 2,317 bytes; timing (8.4) | `records/R3b/`, `verifier/tests/fixtures/r3b/`, `verifier/bench/results.json` | `python3 verifier/bench/bench.py` |

## Verifying the seals by hand

    cd records/R1 && shasum -a 256 -c SHA256SUMS      # the shipped files of one run

`records/<run>/ORIGINAL-SHA256SUMS` is the seal written when the run was made, with paths relabelled. Three folders
have no run-time seal: `records/unsealed/` contains the kind demonstration and the npm proof of concept, and
E3-MIN's `ORIGINAL-SHA256SUMS` comes from a manifest taken on 2026-11-16 (`records/E3-MIN/UNSEALED.md`).
`SANITIZATION.tsv` lists every original file as `verbatim` (shipped hash = original hash), `redacted` (labels
substituted) or `withheld` (with the reason, and a `.withheld.json` stub of non-identifying derived fields where
useful). `records/RECORDS.md` describes each run, the hand check of the predictions recorded before a run, and the
known deviations between a record's prose and its raw outputs.

## Ethics

Every experiment ran on accounts and infrastructure we created. Beyond that, the shipped scripts only read public
data: the public Rekor and deps.dev datasets in BigQuery (`census/sql/`, `records/R9/`); the live Rekor API
(`census/scripts/oid_124_census.py`); the GitHub REST and GraphQL APIs (`handover_sample.py`,
`handover_sample_extra.py`, `graphql_scan.py`, `emu_resolve.py`, `opentofu_census.py`); GitHub code search
(`records/R8/harvest.sh`); account pages and the username-availability check of GitHub's signup path
(`claimability.py`, used by `opentofu_census.py`), which does not reserve or alter a name; the OpenTofu registry index
on GitHub (`opentofu_census.py`); Datadog's public malicious-package manifest (`indep_malfeed_sweep.py`); and DNS,
RDAP and WHOIS lookups of e-mail domains (`email_front.py`). We registered no third-party name and signed under no
third-party identity. Nothing in this artifact needs network access to check the paper's numbers. Do not use the
replay against names or consumers that belong to others.

## How to cite

Please cite the paper (`CITATION.cff` has the same data). ACM Reference Format:

Arjun Gadi. 2027. Names Are Not Keys: Identity Rebinding in Keyless Software Signing. In 22nd ACM Asia Conference on Computer and Communications Security (ASIA CCS ’27), July 12–16, 2027, Macau, Macao. ACM, New York, NY, USA, 22 pages. https://doi.org/10.1145/3862624.3873996

    @inproceedings{gadi2027names,
      author    = {Gadi, Arjun},
      title     = {Names Are Not Keys: Identity Rebinding in Keyless Software Signing},
      booktitle = {22nd ACM Asia Conference on Computer and Communications Security (ASIA CCS '27)},
      year      = {2027},
      publisher = {ACM},
      address   = {New York, NY, USA},
      location  = {Macau, Macao},
      isbn      = {979-8-4007-3103-7},
      doi       = {10.1145/3862624.3873996},
      series    = {ASIA CCS '27}
    }

## License

Apache-2.0 (`LICENSE`), for the code and the data. One third-party file keeps its own licence:
`census/data/public_suffix_list_2026-08-03.dat` is a copy of the Public Suffix List, under MPL-2.0 (see its header).
The Sigstore trusted roots in `records/` are public Sigstore data.
