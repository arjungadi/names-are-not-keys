#!/bin/bash
export PATH=/home/ubuntu/nak/bin:$PATH
cd ~/nak/R3
OUT=~/nak/R3/incluster-out; mkdir -p "$OUT"
REG="$(cat regip.txt):5000"
IMGP="$(cat imgP.txt)"; IMGS="$(cat imgS.txt)"
ROOT_INDENT=$(sed 's/^/              /' fulcio-root.pem)
SAN="https://github.com/nak-demo/pkg/.github/workflows/attest.yml@refs/heads/main"
ISS="http://127.0.0.1:8100"
log(){ echo "[$(date -u +%H:%M:%SZ)] $*"; }
echo "===== R3 IN-CLUSTER ORDERED CAPTURE ====="; date -u +%Y-%m-%dT%H:%M:%SZ; uname -srm
echo "kyverno: $(kubectl -n kyverno get deploy kyverno-admission-controller -o jsonpath='{.spec.template.spec.containers[0].image}')"
echo "predictions sha256:"; sha256sum PREDICTIONS.md
echo "imgP=$IMGP"; echo "imgS=$IMGS"
kubectl create ns nak-demo --dry-run=client -o yaml | kubectl apply -f - >/dev/null

mkpol(){ # $1=name  $2=extra(ownerid block or empty)
cat <<YAML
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
      attestors:
      - entries:
        - keyless:
            subject: "$SAN"
            issuer: "$ISS"
            roots: |
$ROOT_INDENT
            rekor: {url: "http://127.0.0.1:1", ignoreTlog: true}
            ctlog: {ignoreSCT: true}
$2
YAML
}
pod(){ # $1=name $2=image
cat <<YAML | kubectl apply -f - 2>&1
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: nak-demo}
spec:
  restartPolicy: Never
  containers: [{name: c, image: "$2", command: ["sleep","1"]}]
YAML
}
clearpols(){ kubectl delete clusterpolicy --all --ignore-not-found >/dev/null 2>&1; sleep 2; }
clearpods(){ kubectl delete pod -n nak-demo --all --ignore-not-found --force --grace-period=0 >/dev/null 2>&1; sleep 1; }

echo; echo "############ PHASE N: NAME PIN (SAN+issuer only) ############"
clearpols
log "N1: apply name-pin policy"
mkpol nak-namepin "" | kubectl apply -f - 2>&1 | tee "$OUT/N1_apply_namepin.txt"
sleep 3
log "N2: create pod S (successor) under name-pin  -> expect ADMIT"
pod s-namepin "$IMGS" | tee "$OUT/N2_podS_namepin.txt"
log "N3: create pod P (predecessor) under name-pin -> expect ADMIT"
pod p-namepin "$IMGP" | tee "$OUT/N3_podP_namepin.txt"
clearpods

echo; echo "############ PHASE O: OWNER-ID PIN (.1.17 == 100001 = P) ############"
clearpols
OWN='              additionalExtensions: {"1.3.6.1.4.1.57264.1.17": "100001"}'
# place additionalExtensions under keyless (same indent as subject/issuer)
log "O1: apply owner-id policy  -> expect APPLY SUCCEEDS (the Listing-1 correction)"
mkpol nak-ownerid "$(printf '%s' '            additionalExtensions:
              "1.3.6.1.4.1.57264.1.17": "100001"')" | tee "$OUT/O1_ownerid_policy.yaml" | kubectl apply -f - 2>&1 | tee "$OUT/O1_apply_ownerid.txt"
sleep 3
log "O2: create pod S (successor) under owner-id  -> expect DENY at admission (.1.17 mismatch)"
pod s-ownerid "$IMGS" | tee "$OUT/O2_podS_ownerid_DENIED.txt"
log "O3: create pod P (predecessor) under owner-id -> expect ADMIT"
pod p-ownerid "$IMGP" | tee "$OUT/O3_podP_ownerid.txt"

echo; echo "---- evidence: admission logs, policy reports, pod yaml ----"
kubectl -n kyverno logs deploy/kyverno-admission-controller --since=120s 2>/dev/null | grep -iE "pkg|verif|1.17|extension|owner|denied|admit" | tail -30 > "$OUT/admission_logs_grep.txt"
kubectl get clusterpolicy -o wide > "$OUT/clusterpolicies.txt" 2>&1
kubectl -n nak-demo get pods -o wide > "$OUT/pods.txt" 2>&1
kubectl -n nak-demo get policyreport -o yaml > "$OUT/policyreports.yaml" 2>&1 || true
kubectl -n nak-demo get pod p-ownerid -o yaml > "$OUT/podP_ownerid.yaml" 2>&1 || true
echo; echo "===== DONE ====="; date -u +%Y-%m-%dT%H:%M:%SZ
