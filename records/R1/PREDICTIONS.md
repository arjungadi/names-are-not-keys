# R1 predictions (written 2026-11-16T19:51:39Z, before any organization or repository exists)

Setting:
- Two new organizations. P holds P_NAME; S starts as S_PRE_NAME.
- P owns two public repositories, REPO_A (default settings) and REPO_B (release immutability enabled before the first
  release). Each carries the same workflow, which publishes release v1 with `artifact.bin`, attests it, and pushes
  and attests an image (REPO_A only for the consumer checks).
- Event: P renames to P_NAME-old; S renames to P_NAME; S recreates REPO_A and REPO_B with the byte-identical
  workflow and runs it.
- Consumers (`consume.sh`) are unchanged between phases.

## Phase "before" (REPO_A and REPO_B)
| Consumer | Prediction |
|---|---|
| N1 gh attestation verify -R P_NAME/REPO (GitHub's documented command) | exit 0 |
| N2 gh attestation verify --owner P_NAME | exit 0 |
| N3 cosign verify-blob-attestation, exact SAN | Verified OK |
| N4 cosign, owner regexp | Verified OK |
| I1 nak-verify, I2 sigstore-python, I3 sigstore-go, pinning P_OWNER_ID | ACCEPT |
| N5 gh verify oci:// (REPO_A) | exit 0 |
| N6 cosign verify-attestation image (REPO_A) | Verified OK |

## Phase "after", REPO_A
| Item | Prediction |
|---|---|
| fetched sha256 (same URL) | differs from "before" |
| SAN extension DER sha256 | identical to "before" |
| .1.17, .1.15 | differ (S's ids) |
| .1.24 | differs (both in GitHub's immutable-`sub` format, ids embedded) |
| N1, N2, N3, N4 | accept (exit 0 / Verified OK) |
| I1, I2, I3 | REJECT |
| N5, N6 (image at the same name) | accept |
| GHCR push by S to ghcr.io/p_name/release-fixture | allowed |

## Phase "after", REPO_B (exploratory; resolves table row V58)
GitHub documents that tags tied to immutable releases cannot be reused when a repository is deleted and recreated
under the same name. It does not document an organization rename. Two hypotheses are registered:
- **H-block:** S's workflow cannot create release v1 in the recreated REPO_B. The release URL then serves nothing from
  S, and N1–N4 fail, because no asset or bundle exists for S.
- **H-allow:** S creates v1. Outcomes then as for REPO_A.

No prediction between H-block and H-allow is made. Either outcome is reported.

## Void conditions
- The fetched digest does not change in REPO_A: the run is void, not negative.
- The ids were not captured before the rename: the run is void.
- The SAN differs only by letter case: a procedural error. The renames must use P_NAME's exact casing.
