# Defense cost and hand-off overhead (Sections 8.3-8.4)

    python3 defense-cost/derive.py [--json defense-cost/derived.json]

Re-derives, from shipped files only: 731 approval events = 91 realized identifier changes + 640 latent
discontinuities over 208,432 owners with self-signed history and 932 days (2.552 years), i.e. 1.37 approvals per
1,000 owners per year (about one per 730 owners); the false-reject share without hand-off, 1,413,225 of 310,211,902
self-signed entries (0.456%), 97.5% of them in one organization's cluster (1,377,476); 11 of 60 hand-labelled latent
changes with a public handover notice (18.3%, Wilson 95% 10.6-29.9%); the hand-off size, 2,317 bytes (statement
158, signature 70, certificate 2,089 PEM); and the median verification times of the sealed R3b prototype
(0.68 / 1.28 ms) and of the reference verifier (`../verifier/bench/results.json`).

Inputs: `../census/data/false_reject_cost.summary.json` (aggregate; the per-identity timeline is not released),
`../verifier/tests/fixtures/r3b/` (sealed R3b hand-off material), `../records/R3b/lab/run.log`,
`../verifier/bench/results.json`. The admission-rule comparison (P0-P3) is in `../records/R3b/rules/run.log`.
`derived.json` is the output of the command above.
