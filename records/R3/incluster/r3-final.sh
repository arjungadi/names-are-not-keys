#!/bin/bash
export PATH=/home/ubuntu/nak/bin:$PATH
cd ~/nak/R3
OUT=~/nak/R3/incluster-final; rm -rf "$OUT"; mkdir -p "$OUT"
REG="$(cat regip.txt):5000"; IMGP="$(cat imgP.txt)"; IMGS="$(cat imgS.txt)"
DU="$REG/pkg@$(skopeo inspect --tls-verify=false docker://$REG/pkg:u 2>/dev/null | jq -r .Digest)"
ROOT_INDENT=$(sed 's/^/              /' fulcio-root.pem)
SAN="https://github.com/nak-demo/pkg/.github/workflows/attest.yml@refs/heads/main"; ISS="http://127.0.0.1:8100"
log(){ echo "[$(date -u +%H:%M:%SZ)] $*"; }
echo "===== R3 IN-CLUSTER CANONICAL CAPTURE ====="; date -u +%Y-%m-%dT%H:%M:%SZ; uname -srm
echo "kyverno: $(kubectl -n kyverno get deploy kyverno-admission-controller -o jsonpath='{.spec.template.spec.containers[0].image}')"
sha256sum PREDICTIONS.md
log "re-sign P and S with FRESH local-Fulcio certs (short-lived; run capture immediately)"
COSIGN_EXPERIMENTAL=1 cosign2 sign --fulcio-url=http://127.0.0.1:8080 --allow-insecure-registry=true --identity-token="$(cat tokens/token-P.jwt)" --tlog-upload=false --insecure-skip-verify=true --yes "$IMGP" 2>&1 | tail -1
COSIGN_EXPERIMENTAL=1 cosign2 sign --fulcio-url=http://127.0.0.1:8080 --allow-insecure-registry=true --identity-token="$(cat tokens/token-S.jwt)" --tlog-upload=false --insecure-skip-verify=true --yes "$IMGS" 2>&1 | tail -1
# record cert validity window
COSIGN_EXPERIMENTAL=1 cosign2 verify --allow-insecure-registry=true --insecure-ignore-tlog=true --insecure-ignore-sct=true --certificate-identity="$SAN" --certificate-oidc-issuer="$ISS" --cert-chain=fulcio-root.pem "$IMGP" >/dev/null 2>"$OUT/_vwin.txt"; echo "cert window recorded"
kubectl delete clusterpolicy --all --ignore-not-found >/dev/null 2>&1; kubectl delete pod -n nak-demo --all --force --grace-period=0 >/dev/null 2>&1; sleep 2
mkpol(){ cat <<YAML
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {name: $1}
spec:
  validationFailureAction: Enforce
  webhookTimeoutSeconds: 30
  rules:
  - name: check
    match: {any: [{resources: {kinds: [Pod], namespaces: [nak-demo]}}]}
    verifyImages:
    - imageReferences: ["$REG/pkg*"]
      attestors: [{entries: [{keyless: {subject: "$2", issuer: "$ISS", roots: "ROOTPLACEHOLDER", rekor: {url: "http://127.0.0.1:1", ignoreTlog: true}, ctlog: {ignoreSCT: true}$3}}]}]
YAML
}
applypol(){ # $1 name $2 subject $3 extra
  mkpol "$1" "$2" "$3" | python3 -c '
import sys
t=sys.stdin.read()
root=open("fulcio-root.pem").read()
ind="\n".join("              "+l for l in root.splitlines())
t=t.replace("roots: \"ROOTPLACEHOLDER\"","roots: |\n"+ind+"\n           ")
# simpler: write roots via block; but YAML flow map cant hold block scalar -> use file approach
print(t)' > /tmp/pol.yaml 2>/dev/null
}
# Flow-map cannot hold a block scalar; build policies with a here-doc block form instead:
POL(){ local name=$1 subj=$2; shift 2; cat > /tmp/$name.yaml <<YAML
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {name: $name}
spec:
  validationFailureAction: Enforce
  webhookTimeoutSeconds: 30
  rules:
  - name: check
    match: {any: [{resources: {kinds: [Pod], namespaces: [nak-demo]}}]}
    verifyImages:
    - imageReferences: ["$REG/pkg*"]
      attestors:
      - entries:
        - keyless:
            subject: "$subj"
            issuer: "$ISS"
            roots: |
$ROOT_INDENT
            rekor: {url: "http://127.0.0.1:1", ignoreTlog: true}
            ctlog: {ignoreSCT: true}
$@
YAML
}
pod(){ cat <<YAML | kubectl apply -f - 2>&1
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: nak-demo}
spec: {restartPolicy: Never, containers: [{name: c, image: "$2", command: ["sleep","1"]}]}
YAML
}
clr(){ kubectl delete clusterpolicy --all --ignore-not-found >/dev/null 2>&1; kubectl delete pod -n nak-demo --all --force --grace-period=0 >/dev/null 2>&1; sleep 2; }

echo; echo "########## N: NAME PIN ##########"; clr
log "N1 apply name-pin"; POL nak-namepin "$SAN"; kubectl apply -f /tmp/nak-namepin.yaml 2>&1 | tee "$OUT/N1_apply_namepin.txt"; sleep 3
log "N2 pod S (successor) -> ADMIT"; pod s-namepin "$IMGS" | tee "$OUT/N2_podS_namepin.txt"
log "N3 pod P (predecessor) -> ADMIT"; pod p-namepin "$IMGP" | tee "$OUT/N3_podP_namepin.txt"

echo; echo "########## O: OWNER-ID PIN (.1.17=100001) ##########"; clr
OWN=$'            additionalExtensions:\n              "1.3.6.1.4.1.57264.1.17": "100001"'
log "O1 apply owner-id policy -> APPLY SUCCEEDS"; POL nak-ownerid "$SAN" "$OWN"; kubectl apply -f /tmp/nak-ownerid.yaml 2>&1 | tee "$OUT/O1_apply_ownerid.txt"; cp /tmp/nak-ownerid.yaml "$OUT/O1_ownerid_policy.yaml"; sleep 3
log "O2 pod S (successor) -> DENY (.1.17 mismatch error)"; pod s-ownerid "$IMGS" | tee "$OUT/O2_podS_ownerid.txt"
log "O3 pod P (predecessor) -> (naive) expect ADMIT; see DIAG"; pod p-ownerid "$IMGP" | tee "$OUT/O3_podP_ownerid.txt"

echo; echo "########## DIAG: legacy string OID pinnable, DER .1.17 not ##########"; clr
log "D1 pin .1.5 (repository, legacy string)=nak-demo/pkg on P -> ADMIT"; POL diag-repo "$SAN" $'            additionalExtensions:\n              "1.3.6.1.4.1.57264.1.5": "nak-demo/pkg"'; kubectl apply -f /tmp/diag-repo.yaml >/dev/null 2>&1; sleep 2; pod p-d-repo "$IMGP" | tee "$OUT/D1_pin_1_5_repo_P.txt"; clr
log "D2 pin .1.17 (owner-id, DER)=100001 on P (P's .1.17==100001) -> DENY (not pinnable)"; POL diag-own "$SAN" $'            additionalExtensions:\n              "1.3.6.1.4.1.57264.1.17": "100001"'; kubectl apply -f /tmp/diag-own.yaml >/dev/null 2>&1; sleep 2; pod p-d-own "$IMGP" | tee "$OUT/D2_pin_1_17_owner_P.txt"; clr
log "D3 pin .1.6 (ref, legacy string)=refs/heads/main on P -> ADMIT"; POL diag-ref "$SAN" $'            additionalExtensions:\n              "1.3.6.1.4.1.57264.1.6": "refs/heads/main"'; kubectl apply -f /tmp/diag-ref.yaml >/dev/null 2>&1; sleep 2; pod p-d-ref "$IMGP" | tee "$OUT/D3_pin_1_6_ref_P.txt"

echo; echo "########## CONTROLS ##########"; clr
log "C1 unsigned image under name-pin -> DENY (no signatures)"; POL c1 "$SAN"; kubectl apply -f /tmp/c1.yaml >/dev/null 2>&1; sleep 2; pod c1-unsigned "$DU" | tee "$OUT/C1_unsigned.txt"; clr
log "C2 wrong-subject pin on signed S -> DENY (subject mismatch)"; POL c2 "https://github.com/OTHER-OWNER/pkg/.github/workflows/attest.yml@refs/heads/main"; kubectl apply -f /tmp/c2.yaml >/dev/null 2>&1; sleep 2; pod c2-wrongsubj "$IMGS" | tee "$OUT/C2_wrongsubject.txt"

echo; echo "---- evidence collection ----"
kubectl -n kyverno logs deploy/kyverno-admission-controller --since=180s 2>/dev/null > "$OUT/admission_logs_full.txt"
grep -iE "1.17|extension|succeeded|no signatures|no matching|verifiedCount|subject" "$OUT/admission_logs_full.txt" | tail -40 > "$OUT/admission_logs_grep.txt"
cat "$OUT/_vwin.txt" | grep -iE "not valid|expire|GitHubWorkflow|Subject" | head > "$OUT/cert_window.txt" 2>/dev/null || true
~/nak/venv/bin/python - <<PY > "$OUT/cert_validity.txt" 2>&1
from cryptography import x509
import json,base64,subprocess
# decode the current P sig cert window via cosign triangulate not needed; use apicert fresh
PY
echo "===== DONE ====="; date -u +%Y-%m-%dT%H:%M:%SZ
