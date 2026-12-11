SELECT LOWER(SPLIT(email,'@')[SAFE_OFFSET(1)]) AS domain,
  COUNT(DISTINCT email) AS signers, COUNT(*) AS entries
FROM `bigquery-public-data.rekor.Identities`, UNNEST(SANExtensionEmailAddresses) AS email
WHERE email LIKE '%@%'
GROUP BY domain
