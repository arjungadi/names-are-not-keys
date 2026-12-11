-- Scope: a complete enumeration of the GitHub Actions front of the public Rekor log, that is, every
-- certificate whose SAN URI is a https://github.com/... workflow URI, which is one part of the log.
-- Fulcio builds that SAN from a fixed template whose host is a configuration literal, and both enrolled
-- GitHub issuers share it, so the filter selects the whole front.
-- `last_seen` is MAX(NotAfter), the latest certificate expiry; the last signature time is MAX(NotBefore),
-- from timeline.sql. Fulcio certificates are valid for about 10 minutes, so the two agree to within that
-- window, although the column name suggests the last signature.
-- COUNT(*) after UNNEST counts (certificate, SAN URI) pairs; Fulcio's template emits exactly one SAN URI
-- per certificate, so the count equals the number of certificates.
SELECT
  REGEXP_EXTRACT(san, r'^https://github\.com/([^/]+)/') AS owner_name,
  COUNT(*)       AS entries,
  MIN(NotBefore) AS first_seen,
  MAX(NotAfter)  AS last_seen   -- certificate expiry; see header
FROM `bigquery-public-data.rekor.Identities`, UNNEST(SANExtensionURIs) AS san
WHERE san LIKE 'https://github.com/%'
GROUP BY owner_name
