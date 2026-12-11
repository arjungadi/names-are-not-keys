#!/bin/bash
export PATH=/home/ubuntu/nak/bin:$PATH
set -uo pipefail
cd ~/nak/R3
REG="$(cat regip.txt):5000"
echo "REG=$REG"
echo "--- docker save -> skopeo docker-archive -> registry (insecure http) ---"
docker save $REG/pkg:p -o build/p.tar
docker save $REG/pkg:s -o build/s.tar
skopeo copy --dest-tls-verify=false docker-archive:build/p.tar docker://$REG/pkg:p 2>&1 | tail -1
skopeo copy --dest-tls-verify=false docker-archive:build/s.tar docker://$REG/pkg:s 2>&1 | tail -1
DP=$(skopeo inspect --tls-verify=false docker://$REG/pkg:p 2>/dev/null | jq -r .Digest)
DS=$(skopeo inspect --tls-verify=false docker://$REG/pkg:s 2>/dev/null | jq -r .Digest)
echo "digest P=$DP"; echo "digest S=$DS"
echo "$REG/pkg@$DP" > imgP.txt; echo "$REG/pkg@$DS" > imgS.txt
echo "--- cosign keyless sign each image (local Fulcio; no CT, no tlog) ---"
COSIGN_EXPERIMENTAL=1 cosign2 sign --fulcio-url=http://127.0.0.1:8080 --allow-insecure-registry=true \
  --identity-token="$(cat tokens/token-P.jwt)" --tlog-upload=false --insecure-skip-verify=true --yes "$REG/pkg@$DP" 2>&1 | tail -2
COSIGN_EXPERIMENTAL=1 cosign2 sign --fulcio-url=http://127.0.0.1:8080 --allow-insecure-registry=true \
  --identity-token="$(cat tokens/token-S.jwt)" --tlog-upload=false --insecure-skip-verify=true --yes "$REG/pkg@$DS" 2>&1 | tail -2
echo "--- sig tags present ---"
skopeo list-tags --tls-verify=false docker://$REG/pkg 2>/dev/null | jq -r '.Tags[]'
echo "--- verify locally with cosign2 (name pin) that P-image accepts, offline ---"
COSIGN_EXPERIMENTAL=1 cosign2 verify --allow-insecure-registry=true --insecure-ignore-tlog=true --insecure-ignore-sct=true \
  --certificate-identity="https://github.com/nak-demo/pkg/.github/workflows/attest.yml@refs/heads/main" \
  --certificate-oidc-issuer="http://127.0.0.1:8100" \
  --cert-chain=fulcio-root.pem "$REG/pkg@$DP" 2>&1 | tail -4
