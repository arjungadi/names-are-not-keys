-- R9: for every GitHub-front SAN owner in the public Rekor dataset, count distinct exact SANs and distinct
-- repositories. Same table and SAN filter as census/sql/census.sql. The result is per owner and is stored
-- gated; only aggregates over the 4,401 re-registrable owners are published.
SELECT
  REGEXP_EXTRACT(san, r'^https://github\.com/([^/]+)/')       AS owner_name,
  COUNT(DISTINCT san)                                          AS distinct_sans,
  COUNT(DISTINCT REGEXP_EXTRACT(san, r'^https://github\.com/[^/]+/([^/]+)/')) AS distinct_repos,
  COUNT(*)                                                     AS entries
FROM `bigquery-public-data.rekor.Identities`, UNNEST(SANExtensionURIs) AS san
WHERE san LIKE 'https://github.com/%'
GROUP BY owner_name
