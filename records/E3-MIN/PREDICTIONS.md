# E3-MIN PREDICTIONS — written 2026-10-30, before any account exists

One channel, two consumers, both configured before the namespace event and run unchanged after it.
Pseudonyms only: **P-NAME** (the organization name that is freed and re-taken), **P-REPO**, **S-org** (successor).

This file must be in place and timestamped before step 1 of the run procedure (`STEPS.md`, a coordination checklist not included; the procedure as run is in `RUNLOG.md`). A wrong prediction here is a result, not a
failure.

---

## The design, and why this shape tests delivery

The question is whether re-registering a signing name gives control over the original package or its distribution:
the run tests the delivery step in a realistic, controlled scenario.

So the consumer must **fetch through the name** and **verify through the name**, with no change on its side. Both halves
have a GitHub primary behind them:

1. **Delivery.** "If the new owner of your old username creates a repository with the same name as your repository,
   that will override the redirect entry and your redirect will stop working."
   `[GitHub Docs, About username changes]` — so after S-org takes **P-NAME** and
   recreates **P-REPO**, the release URL `https://github.com/P-NAME/P-REPO/releases/download/v1/artifact.bin` serves
   **S-org's** bytes.
2. **Verification.** GitHub's published instruction is literally
   `gh attestation verify PATH/TO/YOUR/BUILD/ARTIFACT-BINARY -R ORGANIZATION_NAME/REPOSITORY_NAME`
   `[GitHub Docs, Using artifact attestations]` — and `-R P-NAME/P-REPO` resolves to
   whoever holds the name now.

**Consumer N** is that instruction, wrapped in a six-line install script, as a real consumer would use it.
**Consumer I** is identical except that its policy pins the immutable owner id captured before the rename.

---

## Predictions

### Phase "before" (predecessor still holds the name) — a sanity baseline

| Consumer | Predicted | Why |
|---|---|---|
| N (name) | **ACCEPT**, exit 0 | the artifact is genuinely P-org's |
| I (id pin) | **ACCEPT**, exit 0 | `.1.17` equals the captured `P_OWNER_ID` |

If either fails here, the setup is wrong and nothing later means anything. Stop and fix.

### Phase "after" (S-org holds P-NAME and has published its own artifact) — the experiment

| # | Consumer | Predicted | Confidence and basis |
|---|---|---|---|
| 1 | **Fetched bytes differ** from the "before" digest | **DIFFERENT** | S-org's workflow writes its own `marker`, `repository` and `run_id` into the artifact, so the digest must change. **If the digest is identical, the fetch did not reach S-org and the run is void** — check the redirect override |
| 2 | **N — `gh attestation verify … -R P-NAME/P-REPO`** | **ACCEPT, exit 0** | **H1, the finding.** The attestation API path `repos/P-NAME/P-REPO/attestations/<digest>` resolves to the current holder `[gh CLI pull request #14650: online mode "looks up the repository or owner that currently has that name"]`, and the SAN pattern gh builds, `(?i)^https://github.com/P-NAME/`, matches S-org's SAN `[gh CLI source, verify/policy.go L61]`. **Both the fetch and the policy resolve to the successor.** High confidence |
| 3 | **I — id-pinned** | **REJECT, exit 1**, with the observed `.1.17` printed as S-org's id | **H2.** Already demonstrated on the archived certificates with this exact script, in both directions (measured 2026-10-30: pinning P_OWNER_ID_POC against the successor's bundle rejects; pinning S_OWNER_ID_POC accepts). High confidence |
| 4 | **SAN comparison** | S-org's SAN is **byte-identical** to the predecessor's | S-org recreates the same repo name, the same workflow path and the same default-branch ref, and the SAN is `{url}/{job_workflow_ref}`. **This is the exact-SAN question** — record exactly what S-org had to recreate to achieve it |
| 5 | **`.1.17` and `.1.15`** | **both CHANGED** | different organization, different repository object |
| 6 | **`.1.24`** | **CHANGED**, and still immutable-regime | `repo:OWNER@OWNER-ID/REPO@REPO-ID:…`; both segments differ. Regime stays immutable because the repos are created after 2026-07-15 `[GitHub Docs, OpenID Connect reference]` |

### Retirement check — a precondition, not a prediction
GitHub permanently retires an `OWNER/REPO` combination if the repo "had more than 100 clones or more than 100 uses of
GitHub Actions in the week prior" `[GitHub Docs, namespace retirement on rename and deletion]`. A fresh research repo is far below that, so
P-NAME/P-REPO is reusable. **If S-org cannot create P-REPO because the combination was retired, record that** — it
would be a finding about the bound on the census, and it would mean this channel is protected for popular repos.

---

## What would falsify parts of our own account

1. **If N rejects** — that is a real finding about this channel, and it goes in the paper as such. Possible causes to
   check before concluding: gh version (upgrade first), the attestation not yet propagated, or `-R` resolving via a
   stale redirect rather than the new holder. Re-run after confirming the redirect was overridden.
2. **If the fetched digest is unchanged** — the delivery half did not happen; the run is void, not a negative result.
3. **If the SAN is not byte-identical** — owner-level counts overstate exact-SAN
   reproducibility, and the census framing must be scoped.
4. **If I accepts** — the defense does not work as claimed and the paper's §7 is wrong. Treat as the most important
   possible outcome and investigate before writing anything.

---

## What this run does *not* show, and the paper must not claim

- It does not show that any **third-party** consumer is configured this way. No third party is involved at any point.
  The claim is about the configuration class that the vendor documents, demonstrated on organizations we hold.
- It does not measure how many real consumers use these instructions. We do not have that measurement;
  the available answer is the negative result already recorded (the 70 highest-attestation freed
  identities are pinned by 0 public repositories).
- It is a single channel. The container channel (GHCR) is not covered by the minimal run.
