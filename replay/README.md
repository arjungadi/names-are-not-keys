# Replay of the Section 6 demonstration on self-owned accounts

This folder explains how the end-to-end demonstration of Section 6 (run R1) was set up, so that it can be reproduced
on two GitHub organizations **that the replayer owns**. The scripts are the ones that ran, kept in the sealed record
(`../records/R1/`).

## Ethics constraints (binding)

- Use only organizations, repositories, and consumers the replayer created. Never register, request, or probe a name
  the replayer did not free; never run a consumer against someone else's release.
- The demonstration needs no third-party system beyond GitHub's ordinary organization features and the public
  Sigstore instance that GitHub Actions uses for attestations.

## Design

Two organizations owned by the replayer play the predecessor P and the successor S.

1. P creates two repositories, the second with GitHub's *immutable releases* setting enabled, each with a release workflow that builds an artifact, attests it with GitHub artifact
   attestations, and publishes it as a release asset. A consumer downloads the asset by URL and verifies it.
2. P renames itself, which frees its old name. S re-registers the freed name, recreates the repository name, the workflow
   path and the ref, and runs the same workflow, which publishes its own artifact at the same release URL.
3. The unchanged consumers run again.

In the second repository, where immutable releases were enabled before P's release, S's publish step is refused (Section 6.2; raw log in `../records/R1-publish-log/`).

## Consumers and what each checks (`../records/R1/consume.sh`)

| Consumer | Check | Expected on S's artifact |
|---|---|---|
| N1 | `gh attestation verify <asset> -R <owner>/<repo>` (GitHub's documented command) | accept |
| N2 | `gh attestation verify --owner <owner>` | accept |
| N3 | `cosign verify-blob-attestation --certificate-identity <exact SAN>` | accept |
| N4 | `cosign ... --certificate-identity-regexp ^https://github.com/<owner>/` | accept |
| I1 | owner-identifier pin (nak-verify v3, the earlier prototype verifier) | reject |
| I2 | sigstore-python `Identity` + `OIDCSourceRepositoryOwnerIdentifier` | reject |
| I3 | sigstore-go `CertificateIdentity` with `SourceRepositoryOwnerIdentifier` | reject |

`../records/R1/select_bundle.py` picks the build-provenance attestation from `gh attestation download` output (see
`../records/R1/CORRECTIONS.md`). The stock-verifier drivers for I2/I3 are in `../records/R2/harness/`.
The reference verifier (`../verifier/`) gives the same verdicts on the real bundles (its tests
`test_real_bundles.py` and `test_differential.py`).

## Recorded outcome

See `../records/R1/RESULTS.md` (labels P and S) and the per-consumer transcripts under `../records/R1/out/`. In brief:
the SAN extension of S's certificate is byte-identical to P's, the owner identifier differs, every name-based
consumer accepted S's artifact, and every identifier pin rejected it.
