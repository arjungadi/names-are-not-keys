# R3b: owner-change admission rules and predecessor-signed handover

Date: 2026-11-16 18:40–18:43 UTC. Host: macOS 15 (Darwin 24.4.0, x86_64). The predictions in `PREDICTIONS.md`
(sha256 in `PREDICTIONS.sha256`) were written before any R3b code ran.

## Part 1: rules executed on real bundles (`rules/`)
`rules/admission.py` verifies the predecessor and candidate bundles offline with sigstore-python 4.5.1 against the
pinned trusted root, under the stock name policy (SAN + issuer). It then applies each rule to the candidate's owner id
(.1.17).

Signing times are the Rekor integrated times in the bundles:
- PoC pair: logs LOGINDEX_POC_A and LOGINDEX_POC_B;
- E3 pair: logs LOGINDEX_E3_P and LOGINDEX_E3_S.

The current-holder inputs for P3 are taken from recorded evidence: the PoC from
the PoC rename record `rename_transition_evidence.json` (not released) (2026-07-31), E3 from E3-MIN `ids-successor.txt`.

| Rule | PoC A then B (gap 1,048 s) | E3 P then S (gap 362 s) | Same-owner control |
|---|---|---|---|
| P0 reject any owner-id change | REJECT | REJECT | ACCEPT |
| P1 exempt overlapping signing windows | REJECT | REJECT | ACCEPT |
| P2 exempt if freeing gap < 0.02 / 0.1 / 1 / 7 / 30 / 90 / 180 d | ACCEPT at every threshold | ACCEPT at every threshold | ACCEPT |
| P3 exempt if candidate holds the name now | ACCEPT | ACCEPT | ACCEPT |

## Part 2: handover protocol in a local lab (`lab/`)
- **Lab components:**
  - Fulcio built from sigstore/fulcio aef42c7, ephemeral CA, no CT log;
  - a local issuer (`issuer.py`) emitting GitHub-Actions-shaped tokens;
  - `fulcio-config.yaml`, which is the Fulcio identity configuration with one local issuer of type `github-workflow`.
- **Principals** (placeholders, local only): P (owner id 1001), Pr (P after a rename, same ids), S (P's old name, owner
  id 1002) and X (unrelated, 1003).
- **Hand-off statement:** JSON naming `from_owner_id`, `to_owner_id` and the issuer, signed with the key in P's Fulcio
  certificate.
- **Verifier:** `handover_verify.py` checks the chain to the lab CA, the issuer extension and the ECDSA signature, then
  applies a policy.

| Case | Stock name pin (SAN of P) | PH: pin owner id 1001, admit others only by P-signed hand-off |
|---|---|---|
| P | ACCEPT | ACCEPT |
| Pr (renamed, same id) | REJECT | ACCEPT |
| S, no hand-off | ACCEPT | REJECT |
| S, hand-off P → 1002 | — | ACCEPT |
| S, hand-off signed by S | — | REJECT |
| S, hand-off P → 1003 | — | REJECT |
| X with hand-off P → 1002 | REJECT | REJECT |

Overhead (from `lab/run.log`):
- **Size:** the hand-off material is 2,317 bytes (statement 158, signature 70, certificate 2,089 PEM).
- **Time:** median verification time over 500 runs was 675.5 µs without a hand-off and 1,277.7 µs with one (p90 1,238.8
  and 2,353.0 µs).
- **Operator actions per legitimate ownership change:** one signature by the predecessor and one pin update by each
  consumer. A rename needs none, because the ids do not change; GitHub's organization rename kept owner id P_OWNER_ID_E3
  in E3-MIN (`../E3-MIN/RESULTS.md`).

Tokens and private keys were deleted after the run; `lab/out/tokens.sha256` holds the token hashes. The lab has no
transparency log, so the lab verifier checks no log inclusion. The `UserWarning` lines in `lab/run.log` come from the
cryptography library parsing the ephemeral CA's subject name and do not affect verification.

## Files
- `rules/`: admission.py, run.sh, run.log, session.script.
- `lab/`: issuer.py, fulcio-config.yaml, handover_verify.py, run.sh, run.log, session.script, out/.
- `SHA256SUMS`.
