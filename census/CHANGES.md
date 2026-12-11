# census/: labels in the data, and known caveats of the scripts

## Labels

Third-party names and identifiers in the shipped data and scripts are replaced by labels:

- `LFH`: the organisation family of the largest freed owner (the one enterprise of Section 5.6); keys `lfh_*`,
  `*_non_lfh` and `n_lfh_family`.
- `TOP-SIGNER-n` (keys `top_signer*`): the identities with the most entries in the log.
- `TENANT-UUID-n`, `ENTERPRISE-A`, `EKS-CLUSTER-ID-1`: customer tenant, enterprise and cluster identifiers in issuer
  URLs (`data/oid_124_2026-08-03.json`).
- `ID-001` to `ID-012`: owner handles in `data/census.acc.json` (`owner_id_coverage.without_owner_id_names`,
  `exposure.consequential_casefold_only`).
- `GT-NNN`: record index of the labelled set in `data/gt_confusion_2026-08-01.json`; `ORG-GT-NN`: record ids in
  `data/gt_organic_freed_2026-08-09.json`.
- `fixture-name-poc`, `P_OWNER_ID_POC`, `S_OWNER_ID_POC`: the self-owned proof-of-concept account and its two owner
  identifiers.

A `_release_note` in a data file lists the per-record fields that are not included. Scripts that need third-party
names read them from files that are not included (`withheld_names.json`, `lfh_family.json`, `handover_labels.json`;
see `scripts/nak_paths.py`); run with those files, they write the real strings into the labelled fields, with the same
numbers.

## Known issues in the scripts as run (not changed)

None of these affects a number the paper prints.

- `scripts/dharm_malware_join.py`: the malware-set key is `(SYSTEM, name)` as written in `mal_set.tsv`, while the
  provenance key lower-cases the name; the join is exact only if `mal_set.tsv` names are lower case (its builder
  wrote them so; the file is not included).
- `scripts/email_front.py` `classify()`: the third `endswith(CLOUD_GSA[0])` clause also matches a domain that merely
  ends in the same characters without a dot boundary; no such domain occurs in the input.
- `scripts/partition_freed.py --validate` needs the labelled set with names and signup messages, which is not
  included.
- `data/both_axes.json` `exact_case_variant`: case variants of one name count separately, so the exact-case owner count
  can exceed the case-folded one.
