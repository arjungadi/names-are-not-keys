# Raw log of the successor's failed publish (R1, immutable-releases repository)

Fetched read-only on 2026-11-28 with `gh run view <RUNID_R1_S_B> -R <fixture-name-r1>/release-fixture-immutable
--log-failed` (the successor's run in our fixture repository; recorded as FAILED at publish in
`../R1/RESULTS.md`). Lines 9-18: the publish step's `gh release create` received `HTTP 422: Validation Failed`, then
"Cannot create ref due to creations being restricted." and "tag_name was used by an immutable release"; exit code 1.
The step's token is masked by GitHub (`GH_TOKEN: ***`). This is the source of the Section 6.2 quote.

The fixture organization name, the run id and the release id are replaced by labels; nothing else changed.
