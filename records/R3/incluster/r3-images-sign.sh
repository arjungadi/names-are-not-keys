#!/bin/bash
export PATH=/home/ubuntu/nak/bin:$PATH
set -uo pipefail
cd ~/nak/R3
echo "===== R3 LOCAL REGISTRY + IMAGES + KEYLESS SIGNING ====="; date -u +%Y-%m-%dT%H:%M:%SZ
echo "--- start local registry on kind network ---"
docker rm -f nak-registry >/dev/null 2>&1 || true
docker run -d --restart=always --name nak-registry registry:2 >/dev/null
docker network connect kind nak-registry 2>/dev/null || true
REGIP=$(docker inspect nak-registry --format '{{range .NetworkSettings.Networks}}{{if .IPAddress}}{{.IPAddress}} {{end}}{{end}}' | tr ' ' '\n' | grep -E '^172\.18\.' | head -1)
[ -z "$REGIP" ] && REGIP=$(docker inspect nak-registry -f '{{.NetworkSettings.Networks.kind.IPAddress}}')
echo "REGIP=$REGIP"
echo "$REGIP" > ~/nak/R3/regip.txt
REG="$REGIP:5000"
echo "--- build two tiny images (different content -> different digests) ---"
rm -rf build && mkdir -p build/p build/s
printf 'predecessor P owner 100001\n' > build/p/marker.txt
printf 'successor   S owner 100002\n' > build/s/marker.txt
cat > build/p/Dockerfile <<D
FROM scratch
COPY marker.txt /marker.txt
D
cp build/p/Dockerfile build/s/Dockerfile
docker build -q -t $REG/pkg:p build/p >/dev/null
docker build -q -t $REG/pkg:s build/s >/dev/null
echo "--- push to local registry (insecure http) ---"
# allow insecure push via skopeo
skopeo copy --dest-tls-verify=false docker-daemon:$REG/pkg:p docker://$REG/pkg:p 2>&1 | tail -1
skopeo copy --dest-tls-verify=false docker-daemon:$REG/pkg:s docker://$REG/pkg:s 2>&1 | tail -1
DP=$(skopeo inspect --tls-verify=false docker://$REG/pkg:p 2>/dev/null | jq -r .Digest)
DS=$(skopeo inspect --tls-verify=false docker://$REG/pkg:s 2>/dev/null | jq -r .Digest)
echo "digest P=$DP"; echo "digest S=$DS"
echo "$REG/pkg@$DP" > imgP.txt; echo "$REG/pkg@$DS" > imgS.txt
echo "--- cosign keyless sign each image with matching identity (local Fulcio; no CT, no tlog) ---"
COSIGN_EXPERIMENTAL=1 cosign2 sign --fulcio-url=http://127.0.0.1:8080 --allow-insecure-registry=true \
  --identity-token="$(cat tokens/token-P.jwt)" --tlog-upload=false --insecure-skip-verify=true --yes "$REG/pkg@$DP" 2>&1 | tail -2
COSIGN_EXPERIMENTAL=1 cosign2 sign --fulcio-url=http://127.0.0.1:8080 --allow-insecure-registry=true \
  --identity-token="$(cat tokens/token-S.jwt)" --tlog-upload=false --insecure-skip-verify=true --yes "$REG/pkg@$DS" 2>&1 | tail -2
echo "--- confirm signatures present in registry ---"
skopeo list-tags --tls-verify=false docker://$REG/pkg 2>/dev/null | jq -r '.Tags[]' | grep -E 'sig$' || echo "(sig tags via triangulate)"
echo "--- export local Fulcio root cert (for Kyverno keyless roots) ---"
curl -s http://127.0.0.1:8080/api/v1/rootCert -o fulcio-root.pem
head -1 fulcio-root.pem; echo "fulcio-root.pem bytes: $(wc -c < fulcio-root.pem)"
echo "===== DONE ====="; date -u +%Y-%m-%dT%H:%M:%SZ
