# R3b predictions (written before any R3b code was run)

Written: 2026-11-16T18:39:45Z

## Part 1: automatic admission rules executed as verifiers on archived bundles
Pinned record = predecessor owner id + predecessor's last signing time (Rekor integratedTime).
Candidate = successor bundle, verified offline with sigstore-python against inputs/trusted_root.json.

| Rule | PoC pair (A then B) | E3 pair (P then S) |
|---|---|---|
| P0 reject any owner-id change | REJECT | REJECT |
| P1 exempt overlapping signing windows | REJECT (no overlap) | REJECT (no overlap) |
| P2 exempt if freeing gap < 1 d (and 7, 30, 90, 180 d) | ACCEPT at every threshold | ACCEPT at every threshold |
| P3 exempt if the successor holds the name now | ACCEPT | ACCEPT |
| Control: predecessor bundle under each rule | ACCEPT | ACCEPT |

## Part 2: predecessor-signed handover, local lab (local Fulcio, self-made GitHub-shaped issuer)
Principals: P (owner id 1001), P renamed (owner id 1001, new owner name), S (owner id 1002, P's old name),
X (owner id 1003, unrelated).

| Case | Rule PH: pin owner id; admit a new id only with a hand-off signed under the pinned id |
|---|---|
| P signs artifact | ACCEPT |
| P renamed signs artifact (same id, new name) | ACCEPT, no hand-off needed |
| S signs artifact, no hand-off | REJECT |
| S signs artifact, hand-off signed by P naming 1002 | ACCEPT |
| S signs artifact, hand-off signed by S itself | REJECT |
| S signs artifact, hand-off signed by P naming 1003 (X) | REJECT |
| X signs artifact, presenting P's hand-off for 1002 | REJECT |

Overhead to be measured: hand-off statement size, extra verification time per artifact (median of 50 runs),
number of operator actions per legitimate ownership change.
