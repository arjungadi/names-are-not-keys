WITH gh AS (
  SELECT REGEXP_EXTRACT(san, r'^https://github\.com/([^/]+)/') AS owner_name,
    (SELECT SAFE_CONVERT_BYTES_TO_STRING(FROM_BASE64(e.Value))
       FROM UNNEST(FulcioExtensions) e WHERE e.Key = '1.3.6.1.4.1.57264.1.17' LIMIT 1) AS owner_id
  FROM `bigquery-public-data.rekor.Identities`, UNNEST(SANExtensionURIs) AS san
  WHERE san LIKE 'https://github.com/%')
SELECT owner_name,
  COUNT(DISTINCT owner_id) AS distinct_owner_ids,
  ARRAY_TO_STRING(ARRAY_AGG(DISTINCT owner_id IGNORE NULLS ORDER BY owner_id), '|') AS owner_ids
FROM gh GROUP BY owner_name
