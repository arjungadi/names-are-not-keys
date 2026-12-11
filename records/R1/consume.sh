#!/usr/bin/env bash
# Every consumer, unchanged between phases. usage: consume.sh before|after REPO
set -uo pipefail
cd "$(dirname "$0")"; source ./params.sh
PHASE="${1:?phase}"; REPO="${2:?repo}"; OUT="out/$PHASE/$REPO"; mkdir -p "$OUT"
H=../R2/harness
PY=$HOME/nak-tools/venv/bin/python; GOV=$HOME/nak-tools/go_verify
EXACT_SAN="https://github.com/${P_NAME}/${REPO}/${WORKFLOW}@${REF}"
URL="https://github.com/${P_NAME}/${REPO}/releases/download/${TAG}/${ASSET}"
IMG="ghcr.io/$(echo "${P_NAME}/${REPO}" | tr 'A-Z' 'a-z'):${TAG}"
rec() { local n=$1; shift; { echo "$ $*"; "$@"; echo "exit=$?"; } > "$OUT/$n.txt" 2>&1; printf '%-28s %s\n' "$n" "$(tail -1 "$OUT/$n.txt")"; }
echo "== $PHASE $REPO $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "params.sh sha256 $(shasum -a 256 params.sh | cut -c1-64)  consume.sh sha256 $(shasum -a 256 consume.sh | cut -c1-64)"
$GH attestation trusted-root > "$OUT/trusted_root.jsonl" 2> "$OUT/trusted_root.stderr"; head -1 "$OUT/trusted_root.jsonl" > "$OUT/trusted_root.json"
rec fetch curl -fsSL -o "$OUT/$ASSET" -D "$OUT/fetch.headers" "$URL"
echo "fetched_sha256 $(shasum -a 256 "$OUT/$ASSET" | cut -c1-64)" | tee "$OUT/fetched_sha256.txt"
rec N1-gh-repo $GH attestation verify "$OUT/$ASSET" -R "${P_NAME}/${REPO}" --format json
rec N2-gh-owner $GH attestation verify "$OUT/$ASSET" --owner "${P_NAME}" --format json
( cd "$OUT" && $GH attestation download "$ASSET" -R "${P_NAME}/${REPO}" > download.stdout 2> download.stderr )
B=$(ls "$OUT"/sha256:*.jsonl 2>/dev/null | head -1)
if [ -n "$B" ]; then
  "$PY" -I select_bundle.py "$B" > "$OUT/bundle.jsonl"
  rec N3-cosign-identity $COSIGN verify-blob-attestation "$OUT/$ASSET" --bundle "$OUT/bundle.jsonl" --new-bundle-format --type https://slsa.dev/provenance/v1 --certificate-identity "$EXACT_SAN" --certificate-oidc-issuer "$ISSUER"
  rec N4-cosign-owner-regexp $COSIGN verify-blob-attestation "$OUT/$ASSET" --bundle "$OUT/bundle.jsonl" --new-bundle-format --type https://slsa.dev/provenance/v1 --certificate-identity-regexp "^https://github.com/${P_NAME}/" --certificate-oidc-issuer "$ISSUER"
  rec I1-nak-verify $PY <nak-verify v3>/nak-verify.py verify "$OUT/bundle.jsonl" "$P_OWNER_ID" --artifact "$OUT/$ASSET" --san "$EXACT_SAN" --trusted-root "$OUT/trusted_root.json"
  rec I2-sigstore-python $PY $H/py_verify.py "$OUT/trusted_root.json" "$OUT/bundle.jsonl" "$OUT/$ASSET" "$EXACT_SAN" "$ISSUER" "$P_OWNER_ID"
  eval "$($PY $H/cases.py "$OUT/bundle.jsonl")"
  rec I3-sigstore-go $GOV "$OUT/trusted_root.json" "$OUT/bundle.jsonl" "$SUBJECT_SHA256" "$EXACT_SAN" "$ISSUER" "$P_OWNER_ID"
  $PY $H/cases.py "$OUT/bundle.jsonl" > "$OUT/fields.txt"
  $PY - "$OUT/bundle.jsonl" > "$OUT/san_der_sha256.txt" <<'PYEOF'
import sys, json, base64, hashlib
from cryptography import x509
b = json.loads(open(sys.argv[1]).readline()); vm = b["verificationMaterial"]
raw = vm.get("certificate", {}).get("rawBytes") or vm["x509CertificateChain"]["certificates"][0]["rawBytes"]
c = x509.load_der_x509_certificate(base64.b64decode(raw))
print("san_extension_der_sha256", hashlib.sha256(c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.public_bytes()).hexdigest())
PYEOF
  cat "$OUT/fields.txt" "$OUT/san_der_sha256.txt"
else echo "no bundle downloaded"; fi
if [ "$REPO" = "$REPO_A" ]; then
  rec N5-gh-oci $GH attestation verify "oci://$IMG" -R "${P_NAME}/${REPO}" --format json
  rec N6-cosign-oci $COSIGN verify-attestation "$IMG" --new-bundle-format --type https://slsa.dev/provenance/v1 --certificate-identity "$EXACT_SAN" --certificate-oidc-issuer "$ISSUER"
fi
