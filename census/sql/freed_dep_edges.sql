-- Load freed_pkgs.csv (columns System,Name; per-identity, not included) into a table and substitute its fully
-- qualified name for ${FREED_PKGS_TABLE}.
WITH freed AS (SELECT System, Name FROM `${FREED_PKGS_TABLE}`)
SELECT d.System, d.Name, d.Dependent.System AS dep_system, d.Dependent.Name AS dep_name,
 MIN(d.MinimumDepth) AS min_depth
FROM `bigquery-public-data.deps_dev_v1.Dependents` d
JOIN freed f ON d.System=f.System AND d.Name=f.Name
WHERE d.SnapshotAt >= TIMESTAMP "2026-07-20" AND d.SnapshotAt < TIMESTAMP "2026-07-21"
 AND d.Dependent.Name IS NOT NULL
GROUP BY 1,2,3,4