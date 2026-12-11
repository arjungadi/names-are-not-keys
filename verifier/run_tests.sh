#!/usr/bin/env bash
# Runs the full suite with branch coverage. Writes RESULTS.json (counts) and COVERAGE.txt into $NAKVERIFY_OUT
# (default: a new temporary directory, so the recorded results in tests/ are not overwritten).
# Optional: NAKVERIFY_ORIGINALS=<root of the real bundles, default the artifact root>, NAKVERIFY_GO_VERIFY=<sigstore-go driver binary>.
set -u
cd "$(dirname "$0")"
OUT="${NAKVERIFY_OUT:-$(mktemp -d)}"
mkdir -p "$OUT"
NAKVERIFY_RESULTS="$OUT/RESULTS.json" python3 -m pytest -q -p no:cacheprovider --cov=nakverify --cov-branch \
  --cov-report=term > "$OUT/COVERAGE.txt" 2>&1
rc=$?
rm -f .coverage
tail -15 "$OUT/COVERAGE.txt"
echo "results: $OUT/RESULTS.json  coverage: $OUT/COVERAGE.txt"
exit $rc
