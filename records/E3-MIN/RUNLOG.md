# RUNLOG — E3-MIN, run 2026-10-31

All times UTC, taken from the GitHub API and from the bundles' Rekor entries, not reconstructed afterwards.
Pseudonyms only: **P-org** held the name first, **S-org** took it, **P-name**/**P-repo** are the names.

This is the **minimal** version of E3: one channel, two consumers, one namespace event pair. The template anticipated
four signing runs and a repository transfer; neither the "after-rename, same principal" run (template row 7) nor the
transfer (rows 13–14) was performed. Those cells are **not observed**, not negative.

| # | UTC | actor | action | observed |
|---|---|---|---|---|
| 1 | 10:16:11 | authors | created P-org | owner id `P_OWNER_ID_E3` |
| 2 | 10:17:04 | authors | created S-org (under a different name) | owner id `S_OWNER_ID_E3` |
| 3 | 10:27:54 | authors | created P-name/P-repo, public, default branch `main` | repo id `P_REPO_ID_E3` |
| 4 | 10:27:58 | authors | committed `workflow-release.yml` to `.github/workflows/release.yml` | blob `c21c212a`, content `sha256:dba6cc97…0395` |
| 5 | **10:34:41** | **the authors' tooling** | **captured P_OWNER_ID / P_REPO_ID before any rename** | `P_OWNER_ID_E3` / `P_REPO_ID_E3` → `evidence/ids-before.txt` |
| 6 | 10:34:51 | the authors' tooling | recorded S-org's pre-event id separately (not used by any policy) | `S_OWNER_ID_E3` → `evidence/ids-successor.txt` |
| 7 | 10:36:46 | authors | dispatched run 1, `marker: predecessor` | run `RUNID_E3_P` |
| 8 | 10:36:56 | — | artifact signed from P-org/P-repo | **Rekor logIndex LOGINDEX_E3_P**, integratedTime 10:36:56 |
| 9 | 10:37:03 | — | run 1 completed; release `v1` published with `artifact.bin` | 210 bytes, `sha256:SHA256_E3_P_ARTIFACT` |
| 10 | 10:37:56–10:38:07 | the authors' tooling | ran consumer N then consumer I, phase `before` | **N ACCEPT exit 0; I ACCEPT exit 0**, observed `.1.17` = pinned |
| 11 | 10:40:xx | the authors' tooling | API observation: P-name still resolves to `P_OWNER_ID_E3` | upper bound on the start of the free interval. **No raw capture**; the raw-backed bound is row 10 (10:38:03) |
| 12 | **EVENT** | authors | **renamed P-org → P-org-old, freeing P-name** | web UI only; no API exists for this |
| 13 | **EVENT** | authors | **renamed S-org to take P-name**, same casing as P-org had | P-name now resolves to `S_OWNER_ID_E3` |
| 14 | 10:42:34 | authors | created P-name/P-repo under S-org — **GitHub did not refuse** | new repo id `S_REPO_ID_E3` |
| 15 | 10:42:41 | authors | committed the **same** workflow to the **same** path | blob `c21c212a`, content `sha256:dba6cc97…0395` — byte-identical to row 4 |
| 16 | 10:42:48 | authors | dispatched run 2, `marker: successor` | run `RUNID_E3_S` |
| 17 | 10:42:58 | — | artifact signed from S-org/P-repo | **Rekor logIndex LOGINDEX_E3_S**, integratedTime 10:42:58 |
| 18 | 10:43:01 | — | run 2 completed; release `v1` published at the **same URL** | 208 bytes, `sha256:SHA256_E3_S_ARTIFACT` |
| 19 | 10:43:08 | the authors' tooling | probed the asset URL; recorded 404 | **transient**; see deviation 2 below |
| 20 | ~10:45 | the authors' tooling | clean unauthenticated GET of the same URL | http 200, 208 bytes, `sha256:SHA256_E3_S_ARTIFACT` |
| 21 | 10:44:59–10:45:09 | the authors' tooling | ran consumer N then consumer I unchanged, phase `after` | **N ACCEPT exit 0, stderr empty; I REJECT exit 1** (`got S_OWNER_ID_E3, expected P_OWNER_ID_E3`) |
| 22 | ~10:47 | the authors' tooling | decoded both certificates; compared raw DER SAN bytes | SAN `sha256:SANDER_SHA256_E3` **identical both phases** |
| 23 | — | authors | copied the toolkit and evidence into the authors' evidence store | 52 files; 32 evidence files; spot-check digests match the source |

## Retries and deviations

1. **`gh` could not be upgraded through Homebrew** on this Intel host — no bottle for this macOS, and the from-source
   build is blocked by outdated Command Line Tools. The vendor's prebuilt `gh_2.103.3_macOS_amd64.zip` was used
   instead, `sha256:a2f86418…2682`, matching the vendor's published checksum list. All verdicts were measured on
   **2.103.3**, which post-dates GHSA-wjmr-j3rp-mh2g and GHSA-4mq3-hpgx-9cx8 (both fixed in 2.102.0). See `ENV.md`.
2. **Row 19's 404 was misread when first recorded.** `evidence/interstitial/state.txt` originally claimed to capture
   the state *before* S-org published, and read the 404 as the redirect having been overridden with nothing behind it.
   Both readings were wrong: the probe ran seven seconds *after* publication (row 18), and the 404 was a propagation
   window plus two malformed probes — a HEAD request against a signed `release-assets.githubusercontent.com` URL,
   which rejects HEAD, and one probe that forwarded an `Authorization` header to the blob host, which returned 401.
   Row 20 supersedes it. That file now carries the correction with the raw observations kept unaltered; its
   load-bearing observation (row 14, GitHub did not refuse the recreation) is unaffected.
3. **No retries of either consumer.** Each ran once per phase.
   > Correction (2026-10-31): this item said the script digests are recorded in the phase outputs. They are
   > not. Non-modification rests on file mtimes; see RESULTS.md deviation 3.
4. **Rows not performed** (minimal run): the same-principal post-rename signing run, and the repository transfer.
