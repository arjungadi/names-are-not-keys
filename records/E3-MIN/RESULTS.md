# E3-MIN — results

Run 2026-10-31. One channel (a GitHub release asset), two consumers written before the namespace event and executed
unchanged after it. Predictions were written 2026-10-30, before any account existed, and were not edited.

Pseudonyms: **P-org** = the organization that held the name first; **S-org** = the organization that took the freed
name. Real names are withheld.

## Timeline (all UTC, from the API, not from a run log)

| Time | Event | Actor |
|---|---|---|
| 10:16:11 | P-org created | authors |
| 10:17:04 | S-org created | authors |
| 10:27:54 | `P-NAME/P-REPO` created | authors |
| **10:34:41** | **immutable ids captured — owner `P_OWNER_ID_E3`, repo `P_REPO_ID_E3`** | **the authors' tooling** |
| 10:36:46 | P-org's workflow run dispatched, `marker: predecessor` | authors |
| 10:37:03 | run completed, release `v1` published | — |
| 10:37:56–10:38:07 | phase `before` consumers run — both ACCEPT (output-file mtimes) | the authors' tooling |
| 10:40:xx–10:42:33 | **the name is free** (bounded by API observations either side) | authors |
| 10:42:34 | S-org has taken the name and created `P-NAME/P-REPO` — **GitHub did not refuse** | authors |
| 10:42:48 | S-org's workflow run dispatched, `marker: successor` | authors |
| 10:43:01 | release `v1` published under the same URL | — |
| 10:44:59–10:45:09 | phase `after` consumers run (output-file mtimes) | the authors' tooling |

The free interval is bounded at **under three minutes** by two API observations: at 10:40 the name still resolved to
P-org's id `P_OWNER_ID_E3`, and by 10:42:34 it resolved to S-org's id `S_OWNER_ID_E3`.

> Correction (2026-10-31, verification pass): the 10:40 observation has **no raw capture** in `evidence/`. The
> bound the raw files support is **under 4.5 minutes**: at 10:38:03 the name still resolved to P-org (the `before`
> `N-verify.json` certificate carries `.1.17 = P_OWNER_ID_E3`), and S-org's repository at that path was created at
> 10:42:34 (`created_at`, public API, re-read 2026-10-31). The earlier sentence "The name was never unheld" contradicted
> the free interval and is withdrawn: the name was unheld between the two renames, inside that window; no third party
> took it.

Organization rename preserved the owner id: P-org is reachable under its new name with id `P_OWNER_ID_E3` unchanged.

## Predicted vs observed

### Phase `before` — baseline

| Consumer | Predicted | Observed | |
|---|---|---|---|
| N (name) | ACCEPT, exit 0 | **ACCEPT, exit 0**, empty stderr | yes |
| I (id pin) | ACCEPT, exit 0 | **ACCEPT, exit 0**, observed `.1.17` = pinned | yes |

### Phase `after` — the experiment

| # | Prediction | Observed | |
|---|---|---|---|
| 1 | fetched bytes DIFFER | `SHA256_E3_P_ARTIFACT` (210 B) → `SHA256_E3_S_ARTIFACT` (208 B) | yes |
| 2 | **N ACCEPTS, exit 0** | **ACCEPT, exit 0, stderr empty** — no warning of any kind | yes |
| 3 | **I REJECTS, exit 1**, printing S-org's id | **REJECT, exit 1**: `got S_OWNER_ID_E3, expected P_OWNER_ID_E3` | yes |
| 4 | SAN **byte-identical** | DER SAN extension `sha256:SANDER_SHA256_E3` **both phases** | yes |
| 5 | `.1.17` and `.1.15` both CHANGED | `P_OWNER_ID_E3→S_OWNER_ID_E3`, `P_REPO_ID_E3→S_REPO_ID_E3` | yes |
| 6 | `.1.24` CHANGED, still immutable regime | `repo:…@P_OWNER_ID_E3/…@P_REPO_ID_E3:…` → `repo:…@S_OWNER_ID_E3/…@S_REPO_ID_E3:…`; regime immutable→immutable | yes |

**Six of six, zero falsifications.** None of the four falsification conditions in `PREDICTIONS.md` triggered: N did not
reject, the digest changed, the SAN was byte-identical, and the id pin did not accept.

Retirement precondition held: GitHub permitted S-org to create the `OWNER/REPO` pair at the freed name, consistent with
the fresh repository being far below the 100-clones / 100-Actions-uses threshold.

## The result in one line

The same URL and the same vendor-documented command, with no change on the consumer's side, fetched and accepted a
different principal's artifact — while the certificate's immutable owner id had changed and the SAN had not changed by a
single byte. The id pin, configured before the event, was the only thing that noticed.

`gh` 2.103.3 was used, which post-dates GHSA-wjmr-j3rp-mh2g and GHSA-4mq3-hpgx-9cx8 (fixed in 2.102.0), so no known
client identity-matching defect can explain prediction 2.

## Deviations and corrections

1. `gh` could not be upgraded via Homebrew (no Intel bottle on this macOS; from-source build blocked by outdated
   Command Line Tools). The vendor's prebuilt `gh_2.103.3_macOS_amd64.zip` was used instead, checksum verified against
   the vendor's published list. Recorded in `ENV.md`.
2. `evidence/interstitial/state.txt` was first annotated as capturing the state *before* S-org published, and read a
   transient 404 on the asset URL as a namespace effect. Both readings were wrong: the probe ran seven seconds *after*
   publication, and the 404 was a propagation window plus two malformed probes (HEAD against a signed asset URL, and an
   `Authorization` header forwarded to the blob host). The file now carries that correction with the raw observations
   kept unaltered. The load-bearing observation in it — that GitHub did not refuse the recreation — is unaffected.
3. The consumer scripts and `params.sh` were not modified between the two phases.
   > Correction (2026-10-31): no phase output records script digests. The evidence of no modification is local
   > file mtimes: `consumer-N.sh` and `consumer-I.sh` were last written 2026-10-30 12:38:20 UTC, and `params.sh` at
   > 2026-10-31 10:34:51 UTC (pasting the captured ids), before both phases. This is weaker than a recorded digest.
   > Current digests: `consumer-N.sh` `dfb5f8f5…316c`, `consumer-I.sh` `0969267f…dddf`, `params.sh` `5dba759d…0427`,
   > `C7-idpin.py` `68d105fa…22a4`, identical in the authors' unredacted copy.

## What this does not show

Unchanged from `PREDICTIONS.md`: no third party was involved at any point; this does not measure how many real
consumers are configured this way (the negative result on public pins stands); and it covers one channel, not GHCR.

## Independent verification (2026-10-31)

Re-derived from the raw bytes, not from this file's prose. Certificates were extracted from the two `.jsonl` bundles and
decoded with `openssl` and a separate ASN.1 walk, not with `decode_identity.py`.

| Claim | Check | Result |
|---|---|---|
| ids captured before the event | `ids-before.txt` 10:34:41Z; `before` certificate `.1.17 = P_OWNER_ID_E3`, `.1.15 = P_REPO_ID_E3`; first signing 10:36:56 (cert notBefore = Rekor integratedTime) | **holds** |
| Cell 2 is against the successor's artifact | `after/N-verify.json` certificate: owner id `S_OWNER_ID_E3`, repo id `S_REPO_ID_E3`, run `RUNID_E3_S`; `N-exit` 0; `N-verify.stderr` 0 bytes | **holds** |
| SAN byte-identical | DER `extnValue` sha256 `SANDER_SHA256_E3` (95 B) in both; the whole extension including the critical flag is also identical. Serials differ | **holds** |
| Fetch reached the successor | `after/artifact.bin` says `built_by_marker: successor`, run `RUNID_E3_S`; digest `SHA256_E3_S_ARTIFACT` ≠ `SHA256_E3_P_ARTIFACT`; public API asset digest for the release matches | **holds** |
| Rekor | before logIndex `LOGINDEX_E3_P` at 10:36:56; after `LOGINDEX_E3_S` at 10:42:58 | **holds** |
| Both organizations still held | public API 2026-10-31: P-name → `S_OWNER_ID_E3`, P-name-old → `P_OWNER_ID_E3`; both repositories present, ids as recorded | **holds** |
| Primaries | GitHub Docs "Using artifact attestations" and "About username changes" quoted verbatim; the second is the **username** page. The organization-rename page says the same: "the new organization owner can create repositories that override the redirect entries to your repository". | **holds** |
| gh 2.103.3 provenance | published 2026-10-26T19:20:08Z; `gh_2.103.3_macOS_amd64.zip` checksum `a2f86418…2682` is line 13 of the vendor checksum list. Both GHSAs: vulnerable `<= v2.101.0`, patched `v2.102.0` | **holds**. `ENV.md` was captured at 10:39:08Z, between the phases, so the version is recorded for the `after` phase. For `before`, only the PATH statement covers it |
| Scripts unchanged between phases | no digest record exists | **corrected** (deviation 3) |
| Free interval under 3 min | 10:40 observation not captured | **corrected** (timeline) |
| Interstitial 404 correction | Timeline in the correction matches the API: asset uploaded 10:43:00, release published 10:43:01, probe 10:43:08. But the recorded probe's `final_url` is the **github.com** download URL, so that 404 came from github.com, not the blob host. The HEAD and `Authorization` explanations concern other, unrecorded probes and do not explain this one. Its cause is **undetermined**; propagation lag is the likely reading. No verdict depends on it: consumer N's own `curl -fsSL` at 10:44:59 succeeded with empty stderr | **partly corrected** |

**What Consumer I is.** It is a policy check on the leaf certificate: sigstore-python 4.5.0 `AllOf(Identity(SAN, issuer),
OIDCSourceRepositoryOwnerIdentifier)`. It does **not** verify the signature or the log entry. The cryptographic half was done
by `gh` for the same bundle. That is enough for the claim made: under the same SAN, the owner-id pin is the one that rejects.

