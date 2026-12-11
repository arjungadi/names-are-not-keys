#!/usr/bin/env bash
# Read-only GitHub code search using the authors' gh session. Raw pages go to $GATED (mode 700).
# Rate: one request every 7 s (code search allows 10 per minute when authenticated).
set -uo pipefail; cd "$(dirname "$0")"
GH=${GH:-../R2/tools/gh_2.104.0_macOS_amd64/bin/gh}
GATED=${GATED:-gated}; mkdir -p "$GATED/pages"; chmod 700 "$GATED"
LOG=harvest.log; echo "== start $(date -u +%Y-%m-%dT%H:%M:%SZ) gh $($GH --version | head -1)" | tee -a $LOG
q_id=0
search() {  # $1 = query string
  local q="$1"; local page=1; q_id=$((q_id+1))
  while :; do
    local f="$GATED/pages/q$(printf %03d $q_id)-p$(printf %02d $page).json"
    $GH api -X GET search/code -f q="$q" -f per_page=100 -f page=$page \
      -H 'Accept: application/vnd.github.text-match+json' > "$f" 2> "$f.stderr"
    local n=$(python3 -I -c "import json,sys;d=json.load(open(sys.argv[1]));print(len(d.get('items',[])),d.get('total_count',0),d.get('incomplete_results'))" "$f" 2>/dev/null || echo "0 0 err")
    echo "q$(printf %03d $q_id) page $page items/total/incomplete $n | $q" | tee -a $LOG
    set -- $n; sleep 7
    [ "${1:-0}" -lt 100 ] && break; page=$((page+1)); [ $page -gt 10 ] && break
  done
}
while IFS= read -r q; do
  case "$q" in ''|\#*) continue;; esac
  search "$q"
  total=$(python3 -I -c "import json,sys;print(json.load(open(sys.argv[1])).get('total_count',0))" "$GATED/pages/q$(printf %03d $q_id)-p01.json" 2>/dev/null || echo 0)
  if [ "$total" -gt 1000 ]; then while IFS= read -r s; do search "$q $s"; done < suffixes.txt; fi
done < queries.txt
echo "== end $(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a $LOG
