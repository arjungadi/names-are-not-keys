#!/bin/bash
# Part 1: admission rules on archived bundle pairs. Current-holder inputs come from recorded evidence:
#   PoC: rename_transition_evidence.json, not released (fixture-name-poc -> S_OWNER_ID_POC, 2026-07-31)
#   E3:  ../E3-MIN/evidence/ids-successor.txt (S_OWNER_ID=S_OWNER_ID_E3) and RESULTS timeline 10:42:34Z
cd "$(dirname "$0")/../.."
PY=<python env>/bin/python; TR=R2/inputs/trusted_root.json
echo "== start $(date -u +%Y-%m-%dT%H:%M:%SZ)"; shasum -a 256 R3b-handover/rules/admission.py R2-verifier-matrix/inputs/poc-A.bundle.jsonl R2-verifier-matrix/inputs/poc-B.bundle.jsonl R2-verifier-matrix/inputs/e3-P.bundle.jsonl R2-verifier-matrix/inputs/e3-S.bundle.jsonl
for pair in "poc-A poc-B S_OWNER_ID_POC" "e3-P e3-S S_OWNER_ID_E3" "poc-A poc-A P_OWNER_ID_POC" "e3-P e3-P P_OWNER_ID_E3"; do
  set -- $pair; eval "$($PY R2-verifier-matrix/inputs/../harness/cases.py R2-verifier-matrix/inputs/$2.bundle.jsonl)"
  echo "== predecessor=$1 candidate=$2"
  $PY R3b-handover/rules/admission.py $TR R2-verifier-matrix/inputs/$1.bundle.jsonl R2-verifier-matrix/inputs/$2.bundle.jsonl "$SAN" "$ISSUER" $3
done
echo "== end $(date -u +%Y-%m-%dT%H:%M:%SZ)"
