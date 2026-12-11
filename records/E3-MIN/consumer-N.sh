#!/usr/bin/env bash
# CONSUMER N — name-based. This is GitHub's own published instruction, verbatim:
#   "gh attestation verify PATH/TO/YOUR/BUILD/ARTIFACT-BINARY -R ORGANIZATION_NAME/REPOSITORY_NAME"
#   [GitHub Docs, Using artifact attestations]
# Shaped as a real install script: fetch from the project's release URL, verify, then "install".
# WRITTEN BEFORE THE NAMESPACE EVENT. NOT MODIFIED AFTERWARDS.
set -uo pipefail; source "$(dirname "$0")/params.sh"
PHASE="${1:?usage: consumer-N.sh before|after}"
OUT="evidence/$PHASE"; mkdir -p "$OUT"

echo "[N] fetching $ASSET_URL"
curl -fsSL -o "$OUT/$ASSET" "$ASSET_URL" 2>"$OUT/N-curl.stderr"
echo "[N] fetched_digest=$(shasum -a 256 "$OUT/$ASSET" | awk '{print $1}')" | tee "$OUT/N-digest.txt"
cp "$OUT/$ASSET" "$OUT/$ASSET.body"   # keep the bytes we were served

echo "[N] verifying by NAME, exactly as the vendor documents"
gh attestation verify "$OUT/$ASSET" -R "${P_NAME}/${P_REPO}" --format json \
  >"$OUT/N-verify.json" 2>"$OUT/N-verify.stderr"
echo "[N] exit=$?" | tee "$OUT/N-exit.txt"

echo "[N] saving the bundle the name resolves to, for the id-pinned consumer and for decoding"
gh attestation download "$OUT/$ASSET" -R "${P_NAME}/${P_REPO}" >"$OUT/N-download.stdout" 2>"$OUT/N-download.stderr" || true
mv ./*.jsonl "$OUT/" 2>/dev/null || true
