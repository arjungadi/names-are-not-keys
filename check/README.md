# check/: re-derive every number the paper prints

`check_claims.py` re-derives each number in the paper from the files shipped in this artifact and prints one
line per paper sentence. It needs Python 3.10 or later and nothing else (standard library only, no network).

```
python3 check/check_claims.py                         # seals + every claim, against this artifact
python3 check/check_claims.py --json results.json     # machine-readable results as well
python3 check/check_claims.py --root path/to/artifact
```

Two options are for the author only. `--originals ROOT` reads the author's unredacted experiment directories in
place of `records/`, so the values that the text records replace by labels can be confirmed, and re-hashes the
original files listed in each record's `ORIGINAL-SHA256SUMS`. `--paper` scans a Markdown version of the paper for
numbers no claim covers. Both need material that is not included (the unredacted records and the paper source).

The last line is a one-line summary, for example
`RESULT  PASS=101  WITHHELD=0  FAIL=0  NOT-DERIVABLE=0  SEAL-FAIL=0  exit=0`. `--json OUT` writes per-claim results
(id, section, sentence, printed, derived, derivation, rule, status, notes, sources), the seal lines, and the list
of needed files that are missing.

Counts that can only be computed from per-identity inputs (the census exclusions, the 398/7 false-positive split,
the exact-case R9 join, the documentation share of the R8 pins) are shipped as counts only in
`census/data/withheld_input_counts_2026-11-28.json`; each claim that uses it also checks it against the sealed or public
aggregate it must agree with. The Table 6 row list is stored in `claims.json`.

Exit status 0 means: every seal verifies and no claim is FAIL or NOT-DERIVABLE.

## What it does

1. **Seals.** For every `records/<RUN>/` it re-hashes each file listed in `SHA256SUMS` and flags shipped files
   that the list omits. It then checks every row of `SANITIZATION.tsv`
   (`path  status  reason  original_sha256  shipped_sha256`):
   - `verbatim`: the shipped file hashes to `shipped_sha256`, which equals `original_sha256`, and that hash is in
     `ORIGINAL-SHA256SUMS`;
   - `redacted`: the shipped file hashes to `shipped_sha256`, which differs from `original_sha256`, the original
     hash is in `ORIGINAL-SHA256SUMS`, and a reason is given;
   - `withheld`: the file is absent from the release, its original hash is listed, and a reason is given.
   Every `ORIGINAL-SHA256SUMS` entry must have a row. `records/unsealed/*` (the kind demo and the npm PoC) were
   never sealed; they are reported `UNSEALED`, which does not fail the run. If `census/data/SHA256SUMS` exists (else `census/SHA256SUMS` or the top-level `SHA256SUMS`), it
   is verified too.
2. **Claims.** `claims.json` has one entry per sentence that contains a number: `id`, `section`, `sentence` (a
   verbatim excerpt with Markdown emphasis and backticks removed), `printed` (the values as printed), `derive`
   (the derivation function in `check_claims.py`), `sources` (shipped paths), `rule` (per printed value, see
   below) and `rule_text`. Derivations of type
   `expr` list their inputs as JSON paths (`vars`), the arithmetic (`values`), and consistency constraints that
   must also be satisfied (`also`, for example "the four availability classes sum to the freed count"), so each one can
   be audited by reading `claims.json` alone. The others parse raw experiment outputs in `records/`
   (transcripts, logs, certificates).

### Rules

| rule | printed value relates to the derived one as |
|---|---|
| `int` | exact integer (commas ignored) |
| `dec` | derived value rounded half-up to the number of decimals printed (percent signs ignored) |
| `sig2`, `sig3` | rounded to two or three significant figures (sentences that say "about") |
| `word` | a number word ("five", "none", "Eleven") equal to the derived integer |
| `version` | equal, ignoring a leading `v` |
| `str`, `date` | exact string |

## Status

| status | meaning |
|---|---|
| `PASS` | every printed value equals the derived one under the rule, and every consistency constraint is satisfied |
| `FAIL` | a value does not match or a constraint is violated; the line shows the derived value marked `(!)` and the constraint |
| `WITHHELD` | the value can only be derived from material the release does not include. No claim is WITHHELD in this release |
| `NOT-DERIVABLE` | no shipped file yields the value; the reason gives the aggregate that would be needed |
| `UNSEALED` | a record directory that was never sealed (by design) |
| `INFO` | informational, never affects the exit status (the reference verifier's own benchmark in `verifier/bench/results.json` and test counts in `verifier/tests/RESULTS.json`, when present) |

## Verifying the seals by hand

From inside a record directory:

```
cd records/R1
shasum -a 256 -c SHA256SUMS                    # every shipped file (Linux: sha256sum -c SHA256SUMS)
awk -F'\t' 'NR>1 && $2=="verbatim" && $4!=$5' SANITIZATION.tsv        # must print nothing
awk -F'\t' 'NR>1 {print $4}' SANITIZATION.tsv | sort > /tmp/a
awk '{print $1}' ORIGINAL-SHA256SUMS | sort > /tmp/b
comm -3 /tmp/a /tmp/b                          # every original file has a row; lines that remain are files outside
                                               # the run-time seal, which SANITIZATION.tsv marks "not listed in the original"
awk -F'\t' 'NR>1 && $2=="verbatim" {print $5"  "$1}' SANITIZATION.tsv | shasum -a 256 -c
```

A `verbatim` file is byte-identical to the file sealed at the time of the experiment, so its hash also appears
in `ORIGINAL-SHA256SUMS`. A `redacted` file differs from its original only by the label substitutions its reason
states; its original hash is kept so that the author can prove, with the unredacted file, which file it was.
