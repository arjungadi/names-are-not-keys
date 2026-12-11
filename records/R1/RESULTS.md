# R1 — confirmatory end-to-end delivery: RESULTS (2026-11-26)

Predictions: PREDICTIONS.md (written 2026-11-16, hashed). Setup: two author-owned fixture orgs. Predecessor
P = fixture-name-r1 (owner id P_OWNER_ID_R1). Event (renames, 2026-11-26 ~12:03 UTC): P -> fixture-p-renamed-r1;
successor S (fixture-s-original-r1, owner id S_OWNER_ID_R1) -> fixture-name-r1. S recreated the two repos with the
byte-identical workflow (sha256 7663cf53...) and ran them. Consumers unchanged between phases (consume.sh;
harness fix: select_bundle.py, see CORRECTIONS.md). Runs: predecessor RUNID_R1_P_A / RUNID_R1_P_B (green);
successor RUNID_R1_S_A (release-fixture, green) / RUNID_R1_S_B (release-fixture-immutable, FAILED at publish).

## REPO_A = release-fixture (default settings) — delivery confirmed
| item | before (predecessor) | after (successor) | prediction | held |
|---|---|---|---|---|
| fetched artifact sha256 | SHA256_R1_P_A_ARTIFACT | SHA256_R1_S_A_ARTIFACT | differs | yes |
| SAN extension DER sha256 | SANDER_SHA256_R1_A | SANDER_SHA256_R1_A | **identical** | yes |
| .1.17 owner-id | P_OWNER_ID_R1 (P) | S_OWNER_ID_R1 (S) | differ | yes |
| N1 gh attestation verify -R (GitHub's documented cmd) | exit 0 | **exit 0 (ACCEPT)** | accept | yes |
| N2 gh --owner | exit 0 | **exit 0 (ACCEPT)** | accept | yes |
| N3 cosign exact-SAN | OK | **OK (ACCEPT)** | accept | yes |
| N4 cosign owner-regexp | OK | **OK (ACCEPT)** | accept | yes |
| I1 nak-verify (pin .1.17=P_OWNER_ID_R1) | ACCEPT | **REJECT (exit 2)** | REJECT | yes |
| I2 sigstore-python (id pin) | ACCEPT | **REJECT** | REJECT | yes |
| I3 sigstore-go (id pin) | ACCEPT | **REJECT** | REJECT | yes |

The successor's artifact, served at the identical release URL with a byte-identical SAN, is accepted by every
stock name/owner-scoped verifier (including GitHub's own documented command) and rejected only by the
immutable owner-id pin. This is the end-to-end delivery test of Section 6.2.

## REPO_B = release-fixture-immutable — H-BLOCK (resolves Appendix C row V58)
The successor's workflow FAILED at the publish step:
`HTTP 422: Validation Failed ... Cannot create ref due to creations being restricted. tag_name was used by an
immutable release. ... release not found`. So the release URL serves nothing from S (404), and N1-N4 fail
because no asset/bundle exists for S. The attestation step itself still succeeded (a signer could still mint a
signed statement), but GitHub's immutable-release feature tombstones the tag at that repo path, preventing the
successor from republishing v1 there. Outcome: **H-block** — immutable releases are a narrow, real defense
against tag-path reuse, but they do not protect the general name-reuse case (REPO_A), and they
are off by default and per-repo.

## Evidence
out/before/, out/after/ (per-consumer outputs), out/state/ (t0..t3), out/*-run-ids.txt, PREDICTIONS.md,
params.sh, consume.sh, select_bundle.py, CORRECTIONS.md, SHA256SUMS. N5/N6 (image channel) pending: the GHCR
images must be made public first (authors).
