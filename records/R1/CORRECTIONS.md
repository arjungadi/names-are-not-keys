# R1 harness correction (2026-11-26)
consume.sh originally did `head -1` on the `gh attestation download` output to pick the bundle. GitHub now
returns a multi-attestation file (line 0 = release/source attestation, sha1 subject, no tlogEntries; line 1 =
SLSA build-provenance of artifact.bin, sha256 subject, with tlogEntries). head -1 grabbed line 0, so cosign
("0 < 1 log entries") and nak-verify ("tlogEntries field required") rejected while gh (which checks all
attestations) accepted. Fix: `select_bundle.py` picks the slsa-provenance line with tlogEntries. After the fix all
blob consumers (N1-N4, I1-I3) accept in the before phase for both repos. Tool paths were also re-pointed from a
temporary tool directory to `$HOME/nak-tools` (as in consume.sh; venv sigstore 4.5.1, go_verify built with go 1.26.4).
