#!/bin/bash
set -uo pipefail
NB=/home/nak/tofu-poc
DIST=$NB/registry/dist
STATE=$NB/registry/registry_state.json
CONS=$NB/consumer
OUT=/home/ubuntu/nak/R5/out; mkdir -p "$OUT"
TOFU=/usr/local/bin/tofu
log(){ echo "[$(date -u +%H:%M:%SZ)] $*"; }

echo "===== R5 PHASES ====="; date -u +%Y-%m-%dT%H:%M:%SZ; uname -srm
$TOFU version | head -1
echo "--- predictions hash (pre-registered) ---"; sha256sum /home/ubuntu/nak/R5/PREDICTIONS.md
echo "--- initial registry state ---"; sudo cat "$STATE"
echo "--- provider zip hashes (baseline) ---"; sudo sha256sum "$DIST"/*.zip

log "start registry server (127.0.0.1:443)"
sudo pkill -f registry_server.py 2>/dev/null; sleep 1
sudo nohup python3 /home/nak/registry_server.py >"$OUT/server_stdout.log" 2>&1 &
sleep 2
for i in $(seq 1 20); do curl -sk https://registry.nak.local/.well-known/terraform.json >/dev/null 2>&1 && break; sleep 1; done
echo "--- service discovery ---"; curl -sk https://registry.nak.local/.well-known/terraform.json; echo

runtofu(){ sudo -u nak env HOME=/home/nak PATH=/usr/local/bin:/usr/bin:/bin bash -lc "cd $CONS && $*"; }

### PHASE 1 — baseline
log "PHASE 1 baseline init"
sudo -u nak bash -lc "cd $CONS && rm -rf .terraform .terraform.lock.hcl"
runtofu "$TOFU init -no-color" > "$OUT/transcript_1_baseline_init.txt" 2>&1
echo "phase1 exit=$?" | tee -a "$OUT/exits.txt"
sudo cp "$CONS/.terraform.lock.hcl" "$OUT/lockfile_after_baseline.hcl"
sudo cp "$CONS/.terraform.lock.hcl" /home/nak/baseline.lock
sudo cp "$STATE" "$OUT/state_phase1.json"

### PHASE 2 — key substitution on upgrade (publish 1.0.1 signed by Y)
log "PHASE 2 upgrade (registry now also serves 1.0.1 signed by Y)"
echo '{ "versions": { "1.0.0": { "key": "X" }, "1.0.1": { "key": "Y" } } }' | sudo tee "$STATE" >/dev/null
runtofu "$TOFU init -upgrade -no-color" > "$OUT/transcript_2_attack_upgrade.txt" 2>&1
echo "phase2 exit=$?" | tee -a "$OUT/exits.txt"
sudo cp "$CONS/.terraform.lock.hcl" "$OUT/lockfile_after_attack.hcl"
sudo cp "$STATE" "$OUT/state_phase2.json"

### PHASE 3 — same content, substituted signing key
log "PHASE 3 samecontent (restore baseline lock; 1.0.0 now signed by Y, identical content)"
sudo cp /home/nak/baseline.lock "$CONS/.terraform.lock.hcl"; sudo chown nak:nak "$CONS/.terraform.lock.hcl"
sudo -u nak bash -lc "cd $CONS && rm -rf .terraform"
# Namespace re-registration: Y re-signs SHA256SUMS for the UNCHANGED v1.0.0 content with Y's key.
sudo -u nak bash -lc '''set -e; B=~/tofu-poc; D=$B/registry/dist; GY=$B/gpg/Y; GNUPGHOME="$GY" gpg --batch --yes --detach-sign --output "$D/SHA256SUMS_1.0.0.sig" "$D/SHA256SUMS_1.0.0"; echo "re-signed SHA256SUMS_1.0.0 with Y (content unchanged)"'''
echo '{ "versions": { "1.0.0": { "key": "Y" } } }' | sudo tee "$STATE" >/dev/null
runtofu "$TOFU init -no-color" > "$OUT/transcript_3_attack_samecontent.txt" 2>&1
echo "phase3 exit=$?" | tee -a "$OUT/exits.txt"
sudo cp "$CONS/.terraform.lock.hcl" "$OUT/lockfile_after_samecontent.hcl"
sudo cp "$STATE" "$OUT/state_phase3.json"

### PHASE 4 — content tamper blocked by lockfile
log "PHASE 4 content-tamper (restore baseline lock; 1.0.0 tampered content, re-signed by Y)"
sudo cp /home/nak/baseline.lock "$CONS/.terraform.lock.hcl"; sudo chown nak:nak "$CONS/.terraform.lock.hcl"
sudo -u nak bash -lc "cd $CONS && rm -rf .terraform"
sudo -u nak bash -lc '
set -e
B=~/tofu-poc; D=$B/registry/dist; GY=$B/gpg/Y
TMP=$(mktemp -d)
printf "#!/bin/sh\necho \"tampered provider\"\n" > "$TMP/terraform-provider-demo_v1.0.0"
printf "TAMPERED-BY-Y\n" > "$TMP/TAMPERED.txt"
rm -f "$D/terraform-provider-demo_1.0.0_linux_amd64.zip"
( cd "$TMP" && zip -q "$D/terraform-provider-demo_1.0.0_linux_amd64.zip" ./* )
( cd "$D" && sha256sum terraform-provider-demo_1.0.0_linux_amd64.zip > SHA256SUMS_1.0.0 )
( cd "$D" && sha256sum terraform-provider-demo_1.0.0_linux_amd64.zip | awk "{print \$1}" > terraform-provider-demo_1.0.0_linux_amd64.zip.sha256 )
GNUPGHOME="$GY" gpg --batch --yes --detach-sign --output "$D/SHA256SUMS_1.0.0.sig" "$D/SHA256SUMS_1.0.0"
echo "tampered zip sha256: $(sha256sum "$D/terraform-provider-demo_1.0.0_linux_amd64.zip" | awk "{print \$1}")"
'
echo '{ "versions": { "1.0.0": { "key": "Y" } } }' | sudo tee "$STATE" >/dev/null
runtofu "$TOFU init -no-color" > "$OUT/transcript_4_lockfile_blocks_content_tamper.txt" 2>&1
echo "phase4 exit=$?" | tee -a "$OUT/exits.txt"
sudo cp "$STATE" "$OUT/state_phase4.json"

log "stop registry server"
sudo pkill -f registry_server.py 2>/dev/null
sudo cp "$NB/evidence/registry_access.log" "$OUT/registry_access.log" 2>/dev/null || true
sudo chown -R ubuntu:ubuntu "$OUT"

echo "===== PHASE EXITS ====="; cat "$OUT/exits.txt"
echo "===== KEY-ID LINES (grep) ====="
grep -h "key ID" "$OUT"/transcript_*.txt || true
echo "===== PHASE4 error (grep) ====="
grep -h "checksums previously recorded\|Error" "$OUT/transcript_4_lockfile_blocks_content_tamper.txt" || true
echo "===== R5 PHASES DONE ====="; date -u +%Y-%m-%dT%H:%M:%SZ
