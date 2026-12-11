# R2-linux — verifier matrix on Linux (offline cross-platform confirmation)

Date: 2026-11-25. Host: author-owned AWS EC2, Ubuntu 24.04.5, x86_64. Confirms the 2026-11-16 macOS R2
result on Linux. Zero network at verify time; pinned trust root trusted_root.json (sha256 6494e21e…).
Tools: gh 2.104.0, cosign 3.1.4, slsa-verifier 2.7.1, sigstore-python 4.5.1, nak-verify v3 (all amd64).

## Result (out/<case>.<tool>.<policy>.txt)
For the two successor artifacts (poc-B, e3-S) whose SAN is byte-identical to their predecessor:
- `gh attestation verify --owner` / `--cert-identity` (name pins): exit 0 (accept).
- `cosign verify-blob-attestation --certificate-identity` (name pin): Verified OK.
- `sigstore-python` name pin: ACCEPT.
- `nak-verify` with the predecessor owner-id pin (.1.17): REJECT (exit 2); with the artifact's
  own owner-id: ACCEPT. `sigstore-python` with the predecessor id likewise REJECTs.
For the predecessor artifacts (e3-P), the predecessor id pin ACCEPTs.

Flag inventory: `gh attestation verify` has no owner-id/repository-id flag; `cosign
verify-blob-attestation` has no owner-id/repository-id flag. Only the library (nak-verify), which
decodes .1.17, can pin the immutable owner-id. This matches the macOS run and the R3 in-cluster run.

## Notes / caveats
- `slsa-verifier verify-artifact --source-uri` returns exit 1 on these bundles (same as the macOS run);
  these are attestation bundles, not the artifact+provenance pair slsa-verifier expects via that path.
- `poc-A` has no archived artifact (only its bundle), so artifact-binding verifiers were skipped and the
  sigstore-python no-artifact path REJECTs; poc-A is the predecessor's own attestation and is not part
  of the successor-acceptance claim. The headline (stock name pins accept the successor; only the id pin
  rejects; no stock CLI has an id flag) is unaffected.
- The go (sigstore-go) and js (@sigstore/verify) verifiers from the macOS matrix were not rebuilt on the
  VM (node/go-build, lower-value cross-platform confirmation); the macOS run covers them.

## Files
r2lin-run.sh (driver), r2lin-run.log (+.tm), out/ (per-case/tool outputs, flag inventories), SHA256SUMS.
