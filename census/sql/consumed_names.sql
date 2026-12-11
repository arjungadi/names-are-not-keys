-- Same scope and caveats as consumed.sql (see its header comment): an unanchored, case-sensitive
-- substring match and no SnapshotAt predicate.
SELECT DISTINCT pv.System, pv.Name,
  REGEXP_EXTRACT(att.SourceRepository, r'github\.com/([^/]+)') AS src_owner
FROM `bigquery-public-data.deps_dev_v1.PackageVersions` pv, UNNEST(pv.Attestations) att
WHERE att.SourceRepository LIKE '%github.com/%'
