-- Fulcio certificate issuance by calendar quarter, for the issuance figures of Section 6.5 (402.0 million
-- certificates in 2026-Q1 and 797.0 million in 2026-Q2). The shipped data/fulcio_issuance.json also records
-- the two earlier complete quarters and the partial quarter 2026-07-01 to 2026-08-03.
--
-- The query reads the same public dataset and issuance-time field (NotBefore) as sql/census.sql, but it is
-- not restricted to the GitHub workflow SAN front: Section 6.5 reports the total Fulcio issuance across all
-- SANs. Each row of rekor.Identities is one Fulcio certificate (Fulcio emits one SAN URI per certificate; see
-- the census.sql header). NotBefore is the issuance time, and Fulcio certificates are valid for about 10
-- minutes, so the issuance quarter is unambiguous. Rows without a certificate (Rekor entry types other than
-- Fulcio) have a null NotBefore and are excluded.
--
-- To reproduce data/fulcio_issuance.json, run this query against the public dataset. The shipped JSON
-- stores the complete quarters rounded to 0.1 million, as the paper reports them, and the partial quarter
-- exactly; the query returns the exact counts.
SELECT
  EXTRACT(YEAR    FROM NotBefore) AS year,
  EXTRACT(QUARTER FROM NotBefore) AS quarter,
  COUNT(*)                        AS fulcio_certificates
FROM `bigquery-public-data.rekor.Identities`
WHERE NotBefore IS NOT NULL
GROUP BY year, quarter
ORDER BY year, quarter;
