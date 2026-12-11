# R3 verifier-level (offline) — the Listing-1 logic on the real A/B material

Date: 2026-11-25. Host: author-owned AWS EC2, Ubuntu 24.04.5, x86_64. Supports Listing 1.
Zero network at verify time; pinned public Sigstore trust root (trusted_root.json sha256 6494e21e…).

## What this shows (real data, fully offline)
The authors' own A (predecessor) and B (successor) signing material: byte-identical SAN, owner-id
(.1.17) P_OWNER_ID_POC (A) vs S_OWNER_ID_POC (B).

- `ownerid_gate.py` (the library id-check the stock controllers cannot express as a CLI flag):
  - cert_A -> name-pin (SAN+issuer) match True, .1.17 matches -> ADMIT (exit 0).
  - cert_B -> name-pin match **True** (SAN byte-identical to A), but .1.17 differs -> REJECT (exit 1).
  This is the Listing-1 point: the name pin that policy-controller/Kyverno express accepts the
  successor; only the owner-id continuity check separates B from A.
- `nak-verify verify` (full OFFLINE Sigstore verification + owner-id pin) on B's bundle:
  - trusted owner = A (P_OWNER_ID_POC): REJECT (exit 2). The check list that PASSES first —
    fulcio-chain, sct, rekor-inclusion-proof+checkpoint, rekor-set, cert-validity-window (at the
    signing time recovered from the bundle, so the long-expired short-lived cert verifies), dsse,
    log-entry-consistency — then owner-id continuity fails (got S_OWNER_ID_POC, expected P_OWNER_ID_POC).
  - trusted owner = B (S_OWNER_ID_POC): ACCEPT (exit 0). Same bundle; proves it is otherwise fully valid,
    so the rejection above is solely the owner-id, not a broken bundle.
  - control: B's bundle presented with a tampered artifact -> REJECT (subject-digest binding).

All five predictions in PREDICTIONS.md held (PREDICTIONS.sha256 hashed before the run).

## Relationship to the in-cluster capture
The in-cluster Kyverno admission ordering (apply succeeds -> pod admission denied with the .1.17
error) is in `../incluster/` (a fully-local keyless reproduction) and in the archived 2026-08-02 run
(`../../unsealed/kind-demo/evidence/`). This verifier-level run establishes the same
accept/reject logic on the real A/B data with no third-party contact.

## Files
- PREDICTIONS.md / .sha256 / .hashed-at.txt
- r3-verifier.sh (driver), r3-verifier.log (+.tm timing)
- out/G1..G2 (ownerid_gate), out/V1..V3 (nak-verify), inputs hashes in the log
- SHA256SUMS

## Correction
V3 was pre-registered to present B's bundle with poc-A.artifact.bin, which is not among the archived
R2 inputs (only poc-A.bundle.jsonl is). V3 was run instead with a tampered copy of poc-B.artifact.bin
(one appended byte); the control's purpose — the subject-digest binding rejects a mismatched artifact
— is unchanged. See out/V3_nakverify_B_tampered.txt.
