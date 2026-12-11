# Census metrics recomputed from the census timeline (timeline.csv, not released)

Script: `timeline_metrics.py`. Output: `timeline_metrics.log`, which contains the input hash. Aggregates only.

| Quantity | Exact-case names | Case-folded names |
|---|---|---|
| Distinct names (SAN owners) | 208,432 | 208,125 |
| Names signed by two or more owner ids | 86 (83 by two, 1 by three, 2 by four) | 94 (91 by two, 1 by three, 2 by four) |
| Owner-id changes (sum of k−1) | 91 | 99 |
| Owner ids seen under two or more names | 2,101 | 1,817 |
| Rename transitions (sum of k−1) | 2,219 | 1,920 |
| Renames per 1,000 names per year | 4.172 | 3.610 |
| Owner-id changes per 1,000 names per year | 0.171 | 0.186 |
| Ratio renames : owner-id changes | 24.4 | 19.4 |

The denominator (208,432 names) and the window (2.552 years) are those of `false_reject_cost.json`, `corpus`.

With one convention throughout, the ratio of renames to owner-id changes is 19.4 (case-folded) or 24.4 (exact-case).
