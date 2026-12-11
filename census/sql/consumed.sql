-- Counts deps.dev package versions whose attestation SourceRepository contains the substring
-- 'github.com/'. The LIKE is unanchored and case-sensitive, so the result is an upper bound on
-- GitHub-sourced attestations (a SourceRepository of https://gitlab.example/x/github.com/y matches, and the
-- equally unanchored REGEXP_EXTRACT then takes the wrong path segment) and a lower bound on case-variant
-- spellings ('GitHub.com'), which deps.dev does not normalise.
-- The query has no SnapshotAt predicate: the 2026-07-20 partition is the run-time context of
-- consumed.csv (not included). Running it later reads a later snapshot.
SELECT pv.System,
  REGEXP_EXTRACT(att.SourceRepository, r'github\.com/([^/]+)') AS src_owner,
  COUNT(DISTINCT pv.Name) AS packages, COUNT(*) AS versions
FROM `bigquery-public-data.deps_dev_v1.PackageVersions` pv, UNNEST(pv.Attestations) att
WHERE att.SourceRepository LIKE '%github.com/%'
GROUP BY pv.System, src_owner
