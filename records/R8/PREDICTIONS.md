# R8 predictions (written 2026-11-16T19:52:27Z, before any query)

Definitions:
- **Pin location:** (repository, file, pinned owner) found by code search.
- **Self-pin by id:** the pinning repository's owner id is one of the pinned identity's historical owner ids
  (timeline.csv).
- **External pin:** any other pin.
- Freed and re-registrable status is taken from the 2026-08-01 claimability snapshot. No live check of any name is made.

| Quantity | August harvest (name-based) | Prediction for R8 |
|---|---|---|
| Pin locations | 4,617 | same order (2,000–8,000); code-search caps make it a lower bound |
| Distinct pinned identities | 910 | same order |
| Externally pinned (by name in August) | 211 | by id: fewer than by name, because renamed self-pins move from "external" to "self" |
| External pins on freed, re-registrable identities | 3 by name, all self-pins on inspection | by id: 0 to 3 |

The question R8 answers for shepherd S2c: does any independent third party pin a freed, re-registrable signing
identity? The prediction is that few or none do.
