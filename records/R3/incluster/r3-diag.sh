#!/bin/bash
export PATH=/home/ubuntu/nak/bin:$PATH
cd ~/nak/R3
REG="$(cat regip.txt):5000"; IMGP="$(cat imgP.txt)"
ROOT_INDENT=$(sed 's/^/              /' fulcio-root.pem)
SAN="https://github.com/nak-demo/pkg/.github/workflows/attest.yml@refs/heads/main"; ISS="http://127.0.0.1:8100"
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
      attestors:
      - entries:
        - keyless:
            subject: "$SAN"
            issuer: "$ISS"
            roots: |
$ROOT_INDENT
            rekor: {url: "http://127.0.0.1:1", ignoreTlog: true}
            ctlog: {ignoreSCT: true}
            additionalExtensions:
$2
YAML
}
pod(){ cat <<YAML | kubectl apply -f - 2>&1 | tail -1
apiVersion: v1
kind: Pod
metadata: {name: $1, namespace: nak-demo}
spec: {restartPolicy: Never, containers: [{name: c, image: "$IMGP", command: ["sleep","1"]}]}
YAML
}
echo "=== DIAG 1: pin legacy string OID .1.5 (repository) = nak-demo/pkg  on P (expect ADMIT if mechanism works) ==="
mkpol diag-repo '              "1.3.6.1.4.1.57264.1.5": "nak-demo/pkg"' | kubectl apply -f - >/dev/null 2>&1; sleep 2
pod p-diag-repo
kubectl delete clusterpolicy diag-repo >/dev/null 2>&1; kubectl delete pod -n nak-demo p-diag-repo --force --grace-period=0 >/dev/null 2>&1; sleep 2
echo "=== DIAG 2: pin DER OID .1.17 (owner-id) = 100001 on P (P's .1.17 decodes to 100001; expect ADMIT if .1.17 pinnable) ==="
mkpol diag-owner '              "1.3.6.1.4.1.57264.1.17": "100001"' | kubectl apply -f - >/dev/null 2>&1; sleep 2
pod p-diag-owner
kubectl delete clusterpolicy diag-owner >/dev/null 2>&1; kubectl delete pod -n nak-demo p-diag-owner --force --grace-period=0 >/dev/null 2>&1; sleep 2
echo "=== DIAG 3: pin legacy .1.6 (ref) = refs/heads/main on P (expect ADMIT) ==="
mkpol diag-ref '              "1.3.6.1.4.1.57264.1.6": "refs/heads/main"' | kubectl apply -f - >/dev/null 2>&1; sleep 2
pod p-diag-ref
