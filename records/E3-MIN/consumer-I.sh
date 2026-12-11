#!/usr/bin/env bash
# CONSUMER I — id-pinned. Same artifact, same fetch, but the policy pins the
# IMMUTABLE owner id captured before the rename. No CLI can express this,
# so it uses the library policy directly.
# WRITTEN BEFORE THE NAMESPACE EVENT. NOT MODIFIED AFTERWARDS.
set -uo pipefail; source "$(dirname "$0")/params.sh"
PHASE="${1:?usage: consumer-I.sh before|after}"
OUT="evidence/$PHASE"; mkdir -p "$OUT"
BUNDLE=$(ls "$OUT"/*.jsonl 2>/dev/null | head -1)
[ -n "$BUNDLE" ] || { echo "[I] no bundle in $OUT — run consumer-N.sh $PHASE first" >&2; exit 2; }

echo "[I] pinning (issuer, .1.17=$P_OWNER_ID) against $BUNDLE"
python3 ../consumers/C7-idpin.py "$BUNDLE" "$P_OWNER_ID" "$EXACT_SAN" "$ISSUER" \
  >"$OUT/I-verdict.txt" 2>"$OUT/I-verdict.stderr"
echo "[I] exit=$?" | tee "$OUT/I-exit.txt"
cat "$OUT/I-verdict.txt"

echo "[I] decoding every identity field for the record"
python3 ../decode_identity.py "$BUNDLE" | tee "$OUT/I-fields.txt"
