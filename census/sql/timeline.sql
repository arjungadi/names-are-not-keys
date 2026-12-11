WITH gh AS (
  SELECT
    REGEXP_EXTRACT(san, r'^https://github\.com/([^/]+)/') AS san_owner,
    (SELECT REGEXP_EXTRACT(SAFE_CONVERT_BYTES_TO_STRING(FROM_BASE64(e.Value)), r'github\.com/([^/]+)$')
       FROM UNNEST(FulcioExtensions) e WHERE e.Key='1.3.6.1.4.1.57264.1.16' LIMIT 1) AS src_owner,
    (SELECT SAFE_CONVERT_BYTES_TO_STRING(FROM_BASE64(e.Value))
       FROM UNNEST(FulcioExtensions) e WHERE e.Key='1.3.6.1.4.1.57264.1.17' LIMIT 1) AS src_owner_id,
    NotBefore
  FROM `bigquery-public-data.rekor.Identities`, UNNEST(SANExtensionURIs) AS san
  WHERE san LIKE 'https://github.com/%')
SELECT san_owner, src_owner_id, COUNT(*) AS entries,
  MIN(NotBefore) AS first_sign, MAX(NotBefore) AS last_sign
FROM gh
WHERE src_owner = san_owner AND src_owner_id IS NOT NULL
GROUP BY san_owner, src_owner_id
