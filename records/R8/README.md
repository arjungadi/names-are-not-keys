# R8 — self-pins vs external pins on freed signing identities (Section 5.4)

Date: 2026-11-26. Read-only GitHub code search via the authors' gh session (one request / 7 s; 169 query
combinations over queries.txt × suffixes.txt; harvest.log). Raw pages (gated/pages/) and the per-pin
classification (gated/pins.jsonl) are per-identity and not released. Only aggregates are published (r8-aggregate.json).
Classification joins pins to the census timeline (owner ids) and the 2026-08-01 claimability snapshot, by
**owner id** (not name), so renamed self-pins are counted as self, not external.

## Result (r8-aggregate.json)
```
pin_locations                                   : 20,098
distinct_pinned_owners                          : 6,169
pinned_owners_that_are_census_signing_identities: 2,768
  of_which_externally_pinned_by_id              : 603
pinned_signing_identities_freed_2026_08_01      : 9
  of_which_reregistrable                        : 7
freed_reregistrable_pinned_externally_by_id     : 0
freed_reregistrable_pinned_only_by_self_by_id   : 7
```

## What it establishes
Pre-registered prediction (PREDICTIONS.md, hashed before the run): external pins on freed, re-registrable
identities "0 to 3". **Observed: 0.** External pins on signing identities exist in general (603), but **no
independent third party pins a freed, re-registrable signing identity** — the 7 such pinned identities are all
self-pins. This resolves the paper's self-vs-external wording (Section 5.4) by owner id, and gives the
"potentially exposed vs demonstrably vulnerable consumer" separation: exposure is broad,
but a demonstrably-exposed independent third-party consumer of a *freed* identity was not found.

## Files
harvest.sh, queries.txt, suffixes.txt (instrument); harvest.log; classify.py; PREDICTIONS.md(+.sha256);
r8-aggregate.json; gated/ (raw pages and pins.jsonl; per-identity, not released); SHA256SUMS.
