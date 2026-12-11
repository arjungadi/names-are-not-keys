#!/usr/bin/env bash
# Run BEFORE the rename. Needs a token with read access to your own org.
set -euo pipefail; source "$(dirname "$0")/params.sh"
mkdir -p evidence
OWNER_ID=$(gh api "/orgs/${P_NAME}" --jq .id)
REPO_ID=$(gh api "/repos/${P_NAME}/${P_REPO}" --jq .id)
{ echo "captured_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "P_OWNER_ID=${OWNER_ID}"
  echo "P_REPO_ID=${REPO_ID}"; } | tee evidence/ids-before.txt
echo
echo ">>> paste these two values into params.sh now, then do not touch it again."
