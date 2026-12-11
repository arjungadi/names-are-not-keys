# R2: verifier matrix on current releases (offline)

Date: 2026-11-16 18:36–18:39 UTC. Host: macOS 15 (Darwin 24.4.0, x86_64).

## What was run
Every verifier was run against archived Sigstore bundles under each policy, with no network
verification. All tools used the pinned trusted root in `inputs/trusted_root.json`. No new signature
was created and no log entry was written.

## Inputs (`inputs/`)
| File | Origin | Rekor log index |
|---|---|---|
| poc-A.bundle.jsonl | PoC bundle attestation_A.json (bundle field; withheld) | LOGINDEX_POC_A |
| poc-B.bundle.jsonl, poc-B.artifact.bin | PoC bundle attestation_B.json; artifact_b.bin (both withheld) | LOGINDEX_POC_B |
| e3-P.bundle.jsonl, e3-P.artifact.bin | E3-MIN evidence/before | LOGINDEX_E3_P |
| e3-S.bundle.jsonl, e3-S.artifact.bin | E3-MIN evidence/after | LOGINDEX_E3_S |
| trusted_root.json | the pinned public Sigstore trust root (identical to the copy fetched from sigstore/root-signing) | — |

- **P / A:** the original holder of the name.
- **S / B:** the account that later held the same name.
- **Predecessor pin:** the predecessor's `.1.17` owner id, i.e. P_OWNER_ID_POC for the PoC pair and P_OWNER_ID_E3 for the E3
  pair.

## Tools (`tools/`)
- **gh 2.104.0** (release zip; its sha256 matches `gh_2.104.0_checksums.txt`).
- **cosign 3.1.4** (binary sha256 matches `cosign_v3.1.4_checksums.txt`).
- **slsa-verifier 2.7.1.**
- **sigstore-python 4.5.1** (`sigstore-python-freeze.txt`).
- **@sigstore/verify 4.1.3** (from sigstore-js 5.0.1).
- **sigstore-go 1.4.0** (`harness/go_verify/go.mod`).
- **nak-verify v3** (the earlier reference verifier, nak-verify.py).

## Files
- `run.sh`: the driver.
- `run.log`: the console output.
- `session.script`: a BSD `script -r` recording with timing; replay it with `script -p -d session.script`.
- `out/<case>.<tool>.<policy>.txt`: the exact command, the raw output and the exit code.
- `run1/`: the first run, kept unchanged. `CHANGES.txt` lists the harness differences.
- `SHA256SUMS`: hashes of every file in this folder.

## Result (from run.log)
| Verifier and policy | poc-B (successor) | e3-S (successor) | e3-P (predecessor) | poc-A (predecessor) |
|---|---|---|---|---|
| gh attestation verify --owner | exit 0 | exit 0 | exit 0 | n/a (no artifact) |
| gh attestation verify --repo | exit 0 | exit 0 | exit 0 | n/a |
| gh --owner --cert-identity <SAN> | exit 0 | exit 0 | exit 0 | n/a |
| cosign verify-blob-attestation --certificate-identity <SAN> | Verified OK | Verified OK | Verified OK | n/a |
| cosign --certificate-identity-regexp ^https://github.com/<owner>/ | Verified OK | Verified OK | Verified OK | n/a |
| slsa-verifier verify-artifact | FAILED before identity (untrusted builder) | same | same | n/a |
| sigstore-python, sigstore-go, sigstore-js: SAN + issuer | ACCEPT | ACCEPT | ACCEPT | ACCEPT |
| the same + predecessor `.1.17` pin | REJECT | REJECT | ACCEPT | ACCEPT |
| nak-verify v3 (predecessor `.1.17` pin) | REJECT (exit 2) | REJECT (exit 2) | ACCEPT (exit 0) | n/a |

Flag inventory (`out/flags.gh.txt`, `out/flags.cosign.txt`): neither CLI has an owner-id or repository-id flag. gh
reports the successor's owner id in its JSON output (e.g. `out/e3-S.gh.owner.txt`: sourceRepositoryOwnerIdentifier
S_OWNER_ID_E3) and still exits 0.
