# Experiment records

Each folder contains the raw outputs of one of our experiments, copied from the original record (sealed unless noted), with fixture identifiers in text replaced by labels.
Self-owned fixture accounts, organizations, npm scopes and packages, their numeric ids, Rekor log indices, workflow
run, job and check-suite ids, commit and image digests, certificate serials and artifact subject digests are replaced
by labels (`fixture-name-r1`, `P_OWNER_ID_R1`, `LOGINDEX_R1_P_A`, `SHA256_R1_P_A_ARTIFACT`, ...). Equal labels mean
equal values. The production certificates, bundles and artifacts are included unchanged (see below). Local paths are shown as `$HOME`, `$REPO`, `$TMP`,
`$SCRATCHDIR`.

Every run folder contains:
- the shipped files at their original relative paths (fixture names in file names are replaced by labels);
- `SANITIZATION.tsv`: one row per original file, with status `verbatim` (identical bytes), `redacted` (labels
  substituted, structure kept, JSON still valid), `redacted (internal workspace reference)` (paths into our working
  directories and notes for our own use replaced by neutral wording; no observation changed) or `withheld` (not
  shipped), the reason, the original sha256 and the shipped sha256;
- `ORIGINAL-SHA256SUMS`: the seal written when the run happened, with labels in paths, line order kept (for E3-MIN
  and `unsealed/*`, which have no run-time seal, the later hash record their `UNSEALED.md` describes);
- `SHA256SUMS`: a fresh seal over every shipped file;
- `*.withheld.json` stubs: summaries of derived, labelled fields for the bundles and certificates, and the upstream
  source and checksum for withheld third-party binaries;
- `UNSEALED.md` for folders that were never sealed at run time.

## Runs

| Run | What it tested | Original seal | Verbatim / redacted / withheld | Notes |
|---|---|---|---|---|
| R1 | End-to-end delivery on two self-owned orgs: after the name changes hands, the successor's artifact at the identical release URL (byte-identical SAN, different owner id) is accepted by gh and cosign name/owner pins and rejected by owner-identifier pins; an immutable-release repo blocks the successor's republish | OK 89/89 | 29 / 61 / 0 | Successor run logs were not archived. `PREDICTIONS.sha256` is not in the run-time seal. |
| R1-publish-log | Raw log of the successor's failed publish in the immutable-releases repository (R1 run S/B), fetched read-only on 2026-11-28 | sealed at fetch (1 file) | 0 / 1 / 0 | Supports the Section 6.2 quote "was used by an immutable release"; fixture name, run id, release id relabelled. |
| R2 | Verifier matrix on current releases (macOS, offline, archived PoC and E3 bundles): name and owner pins accept the successor; owner-identifier pins reject it; no command-line flag for the owner identifier | OK 391/391 | 25 / 125 / 241 | 238 withheld files are the extracted gh 2.104.0 release; the other 3 are the gh zip, the slsa-verifier binary and its provenance file. |
| R2-linux | The R2 matrix repeated on Linux (Ubuntu 24.04): same verdicts for gh, cosign, sigstore-python and nak-verify, except sigstore-python on poc-A, which has no archived artifact (see its README) | OK 32/32 | 2 / 30 / 0 | |
| R3 | Offline owner-id gate and nak-verify on the PoC A/B material; in-cluster kind + Kyverno v1.18.2 + local Fulcio: name pin admits the successor; the `.1.17` pin denies both predecessor and successor | OK 54/54 (verifier 12, incluster 42) | 43 / 12 / 0 | Top-level `README.md` was not in either seal. `ORIGINAL-SHA256SUMS` concatenates both seals with paths re-rooted at `R3/`. |
| R3b | Owner-change admission rules P0–P3 on real bundles, and a predecessor-signed hand-off in a local Fulcio lab, with overhead | OK 54/54 | 41 / 13 / 1 | Withheld: a socket file (not regular, not sealed). Lab tokens in `lab/out/req-*.json` replaced by their sha256 (they match `lab/out/tokens.sha256`). |
| R5 | OpenTofu with a local stand-in registry: `tofu init -upgrade` installs a provider signed by the successor's key; the lock file blocks changed content but not a changed signer | OK 45/45 | 46 / 1 / 0 | Added after the run: `poc-source/setup.sh`, `poc-source/registry_server.py` (see Known deviations). |
| R8 | Read-only GitHub code search for verifier pins, classified by owner id: 0 external pins on freed, re-registrable identities | OK 1590/1590 | 7 / 4 / 1579 | Withheld: `gated/` (raw result pages and per-pin rows, per-identity). `harvest*.log` contain only query ids, counts and the instrument's query strings. |
| R9 | Exact-SAN vs owner-level exposure over the public Rekor BigQuery dataset (aggregates) | OK 5/5 | 2 / 2 / 1 | Withheld: `gated/r9.csv` (per-owner rows). |
| verifier-fix | `nak_idpin.py`: real E3 bundles (the owner-identifier pin accepts P and rejects S; the name pin accepts S), R3b lab certs and hand-offs, overhead | OK 18/18 | 5 / 13 / 0 | |
| census-metrics | Rename and owner-id-change rates recomputed from the census timeline (aggregates) | OK 3/3 | 0 / 3 / 0 | |
| E3-MIN | The original rename/re-registration experiment on two self-owned orgs: name-pinned consumer accepts the successor, owner-identifier-pinned consumer rejects it | not sealed at run time; 42/42 match the post-hoc manifest of 2026-11-16 | 20 / 26 / 1 | See `E3-MIN/UNSEALED.md`. Withheld: `STEPS.md` (coordination checklist). Added after the run: `toolkit/` (see Known deviations). |
| unsealed/kind-demo | 2026-08-02 kind admission demo (policy-controller, Kyverno) with the PoC successor image | never sealed | 11 / 14 / 0 | See `UNSEALED.md`. |
| unsealed/npm-poc | npm trusted-publishing runs (baseline, first attack attempt, TOFU variant) and the consumer `npm audit signatures` check | never sealed | 2 / 5 / 0 | See `UNSEALED.md`. |

## Files the run READMEs do not describe
- `R8/harvest.console.log`: the console copy of the harvest, identical to `harvest.log` lines 10-800 (it lacks the
  aborted first start); `R8/r8-classify.err`: the stderr of `classify.py`, empty.
- `R5/r5a-setup.tm`, `R5/r5a-setup-run2.tm`, `R5/r5b-run.tm`: `script(1)` timing files for the typescripts of the
  same name (replay with `scriptreplay -t <name>.tm <name>.log`); `R5/r5a-setup-run2.log`: the setup re-run before
  the second execution (`R5/CORRECTIONS.md`, correction C1).
- `E3-MIN/capture_ids.sh`: the script that recorded P's owner and repository ids before the rename
  (`evidence/ids-before.txt`).
- `verifier-fix/PREDICTIONS.hashed-at.txt`: the time `PREDICTIONS.sha256` was written.

## Withheld, relabelled and included material
- Per-identity data (R8 `gated/`, R9 `gated/`) identifies third-party accounts and is not included; only aggregates
  are.
- The production bundles, attestation files, certificates and artifacts of the fixture accounts ship unchanged
  (status `verbatim`), next to `*.withheld.json` stubs with their derived, labelled fields.
- Third-party binaries (gh 2.104.0, slsa-verifier 2.7.1) are not included; their stubs give the upstream release and
  checksum.

Other substitutions: timestamps with a local time-zone offset are converted to UTC (`Z`, sub-second digits kept),
and a local wall-clock time in R1 prose likewise; edge/cache-location response headers in R1 `fetch.headers`
(`x-github-edge-region`, `x-served-by`, `x-cache*`, `via`) read `REDACTED-EDGE`; strings written by the fixture
repositories that mention the venue or paper (repository description, workflow `echo` text) read
`FIXTURE-TEXT-REDACTED` in the text records only; GitHub node ids, release-asset UUIDs, the signed query string of
release-asset redirect URLs, npm `integrity:` values and the artifact MD5 in R1 `fetch.headers` (`WITHHELD-MD5`) are
replaced by placeholders, and JWTs by `WITHHELD-JWT-sha256-<hash>`. `script(1)` typescripts and BSD `script -r`
recordings were redacted chunk by chunk and their timing byte counts or record lengths recomputed, so they still
replay. Inside verifier transcripts (for example `gh attestation verify --format json`), the embedded bundle is
replaced by the string `WITHHELD-FIXTURE-SIGSTORE-BUNDLE`; the verification result stays.

## Predictions recorded before a run

`check/check_claims.py` verifies the seals (see `check/README.md`). For a redacted file, the original hash is in
`ORIGINAL-SHA256SUMS`; the original is not included.

Predictions recorded before a run are hashed in `PREDICTIONS.sha256` (R1, R3, R3b, R5, R8, verifier-fix; R3 has two, in `incluster/` and `verifier/`). R5's `PREDICTIONS.sha256` and R3's `incluster/PREDICTIONS.sha256` verify directly with `shasum -a 256 -c` (R3's from `records/R3`). The hash files of R1, R3b and R8 give the path the predictions had in the author's working directory, and R5's `PREDICTIONS-run1-harnessbug.sha256` gives the name `PREDICTIONS.md`, so `shasum -c` does not apply to them; check them by hand, in the run's folder:

    shasum -a 256 PREDICTIONS.md                 # compare with the first field of PREDICTIONS.sha256
    awk '{print $1}' PREDICTIONS.sha256

(for R5's first run, `PREDICTIONS-run1-harnessbug.md` against `PREDICTIONS-run1-harnessbug.sha256`). The hashes match for R1, R3b, R5 (both files) and R8, whose predictions files are shipped byte-identical. The predictions files of verifier-fix and of R3's `verifier/` contain fixture identifiers and are redacted (see their `SANITIZATION.tsv`), so their hashes verify against the originals only, which are not included.

## Known deviations
The list below gives, per run, where a record's own prose or scripts and its raw outputs disagree, or where a record refers to a file the folder did not contain. Line numbers refer to the
shipped files.

### R1
- `RESULTS.md:31` says N1-N4 fail for the successor in the immutable repository. Only N1 and N2 ran there
  (`out/after/release-fixture-immutable/` has no N3/N4 output): `consume.sh:19-21` runs N3/N4 only when a bundle
  was downloaded, and none was.
- `consume.sh:40-43` writes N5/N6 (image channel) for `release-fixture`, but no N5/N6 output exists in either phase;
  `RESULTS.md:40` lists them as pending.
- `RESULTS.md:32` says the successor's attestation step succeeded in the immutable repository. No shipped output shows
  that step; `R1-publish-log/` contains only the failed publish step. The workflow hash `7663cf53...`
  (`RESULTS.md:6`) also appears in no raw output.
- The quoted successor error (`HTTP 422: Validation Failed ... creations being restricted ...`) and the run id
  `RUNID_R1_S_B` were in no raw output of the run; the raw log was fetched on 2026-11-28 and ships as
  `R1-publish-log/` (lines 9-18).
- `RESULTS.md:28` says R1 resolves Appendix C row V58; the paper and `classification/` keep V58 undetermined.

### R2-linux
- `r2lin-run.sh:10` reads `inputs/`, `harness/` and `nak-verify.py`, which this folder does not contain. Their
  hashes are in `r2lin-run.log`. The inputs are the production bundles and artifacts of the fixture accounts, which
  ship in `R2/inputs/`. `harness/cases.py` and `harness/py_verify.py` are byte-identical to `R2/harness/`. `nak-verify.py`
  (sha256 `c55af500...`) is nak-verify v3, an earlier prototype verifier; R1 and R2 call the same file as `<nak-verify v3>/nak-verify.py`.

### R3
- `incluster/r3-incluster-setup.sh:8-12` tries two patches for Kyverno's `--allowInsecureRegistry=true`. The first
  replaces the container arguments with an empty list (errors suppressed); the second fails
  (`incluster/r3-incluster-setup.log:6-7`, "Cannot iterate over null", "no objects passed to apply"), and the flag
  check prints nothing (`log:10`). `README.md:59` and `incluster/CORRECTIONS.md:27` state that Kyverno ran with the
  flag. The paper uses only the observed outputs: the policy error behind Listing 1 (`README.md:19`) and the `.1.5`
  and `.1.6` pins admitting P (`README.md:26-28`).
- Verifier control V3 as pre-registered (`verifier/PREDICTIONS.md:23`) errored because `poc-A.artifact.bin` was not
  among the inputs (`verifier/r3-verifier.log:119-127`, exit 3). It was replaced by a tampered-artifact control
  (`verifier/out/V3_nakverify_B_tampered.txt`, explained in `verifier/README.md:39-42`) that no shipped script or log
  produced. `verifier/README.md:24` nevertheless says all five predictions were confirmed.
- `verifier/` calls `inputs/ownerid_gate.py` and `nak-verify.py`, which this folder does not contain. The gate's
  original sha256 (`fcdf2870...`, `verifier/r3-verifier.log:11`) is the original of
  `unsealed/kind-demo/ownerid_gate.py`; `nak-verify.py` is nak-verify v3 (see R2-linux above).

- `README.md:30-33` and `incluster/CORRECTIONS.md:10-12` attribute the Kyverno denial to a comparison of raw bytes;
  the observed error ("invalid certificate extension 1.3.6.1.4.1.57264.1.17") and Section 6.4 show that Kyverno
  1.18.2 rejects extension keys outside `.1.1` to `.1.6`.

### R3b
- `PREDICTIONS.md:31` pre-registers the median of 50 runs; the benchmark ran 500 (`lab/run.log:83,89`), and
  `README.md:49` reports 500 without noting the change.
- `README.md:55` says "Tokens and private keys were deleted after the run". The token files were deleted, but the same
  lab tokens were still inside `lab/out/req-*.json`; the release replaces them with their sha256, which match
  `lab/out/tokens.sha256`.

### R5
- `r5a-setup.sh` copies the PoC's `setup.sh` and `registry_server.py`, which the folder did not contain. They ship
  in `poc-source/`, listed in `SANITIZATION.tsv`; their hashes were taken from the PoC folder after the run, not at
  run time; `registry_server.py` was last modified on 2026-08-20, before the run.
- `README.md:41` gives the replay command as "`scrip -p -d <log>`... see note"; there is no such note, and the
  command is wrong. The typescripts replay with `scriptreplay -t <name>.tm <name>.log`.

### R8
- Two pre-registered predictions failed and `README.md:22` reports neither: pin locations "same order (2,000–8,000)"
  (`PREDICTIONS.md:12`) against 20,098 observed (`README.md:11`), and distinct pinned identities "same order" as 910
  (`PREDICTIONS.md:13`) against 6,169 (`README.md:12`). The prediction the paper uses (external pins on freed,
  re-registrable identities) was confirmed.
- `harvest.log:1-9` is an aborted first start (eight queries return `err`); the harvest restarted at `harvest.log:10`.
  Nine pages returned `0 0 None` in the middle of a pagination (for example `harvest.log:315`, `harvest.log:774`).
  `README.md` mentions neither.

### R9
- `README.md:13` reads "matched_in_r9 : 4,402 (= the paper's 4,401 owner-level figure)". `aggregate.py:9` matches owner
  names case-insensitively against rows that `exact_san.sql:5` groups by exact-case owner name, so 4,402 counts rows,
  and case variants of one name count separately (the snapshot has 4,389 case-folded names). The paper's 4,401,
  24,064 and 6,860 (Section 5.3) are the exact-case join, in
  `census/data/withheld_input_counts_2026-11-28.json` (`section5_3_exact_san`); 24,066 and 6,862 are the
  case-insensitive figures. The billed-bytes figure (`README.md:5`) has no raw `bq` output in the record.


### census-metrics
- `README.md:16` refers to `false_reject_cost.json`; the shipped file is `census/data/false_reject_cost.summary.json`.

### E3-MIN
- The comment at `workflow-release.yml:2` predicts that the SAN "differs only in the owner name"; the SAN was
  byte-identical (`RESULTS.md:54`).
- `SAFEGUARDS.md:11` gives the free interval as "under three minutes". That bound rests on a 10:40 observation with
  no raw capture; the bound the raw files support is under 4.5 minutes (`RESULTS.md:28-30`).
- `consumer-I.sh:13,19` calls `../consumers/C7-idpin.py` and `../decode_identity.py`, and `RESULTS.md:77,109` and
  `RUNLOG.md:41` cite `ENV.md`; these were in the toolkit folder one level above the run folder. They ship in
  `toolkit/`, listed in `SANITIZATION.tsv` with their original hashes (`C7-idpin.py`'s equals
  the one `RESULTS.md` records). They were not covered by the 2026-11-16 manifest.
- `PREDICTIONS.md:72` refers to "the paper's §7" in the numbering of the paper at the time; the defense is
  Section 8.
- `SAFEGUARDS.md:26` states that the working token used for the run has since expired. The file as written at run
  time said that the token should be revoked; the shipped line records the author's confirmation of 2026-11-30 that
  it expired (the change is listed in `SANITIZATION.tsv`).

### unsealed/kind-demo
- `evidence/ky_deny_unsigned.txt` shows the unsigned pod admitted (`pod/ky-unsigned created`), despite the file name.
