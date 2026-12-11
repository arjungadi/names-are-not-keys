#!/bin/bash
export PATH=/home/ubuntu/nak/bin:$PATH
set -uo pipefail
REG="$(cat ~/nak/R3/regip.txt):5000"
echo "===== R3 IN-CLUSTER SETUP ====="; date -u +%Y-%m-%dT%H:%M:%SZ
echo "REG=$REG"
echo "--- enable Kyverno --allowInsecureRegistry=true on admission controller ---"
kubectl -n kyverno patch deploy kyverno-admission-controller --type=json -p='[
 {"op":"replace","path":"/spec/template/spec/containers/0/args","value":[]}]' >/dev/null 2>&1 || true
# instead of blanking, set the specific flag via a strategic merge on the container command args:
kubectl -n kyverno get deploy kyverno-admission-controller -o json | \
  jq '(.spec.template.spec.containers[0].args) |= (map(select(test("allowInsecureRegistry")|not)) + ["--allowInsecureRegistry=true"])' | kubectl apply -f - >/dev/null
kubectl -n kyverno rollout status deploy/kyverno-admission-controller --timeout=150s | tail -1
echo "--- confirm flag ---"
kubectl -n kyverno get deploy kyverno-admission-controller -o jsonpath='{.spec.template.spec.containers[0].args}' | tr ',' '\n' | grep -i insecure
echo "--- configure containerd on kind node for the insecure registry (so admitted pods can pull) ---"
docker exec nak-control-plane bash -c "mkdir -p /etc/containerd/certs.d/$REG && cat > /etc/containerd/certs.d/$REG/hosts.toml <<H
server = \"http://$REG\"
[host.\"http://$REG\"]
  capabilities = [\"pull\",\"resolve\"]
  skip_verify = true
H
grep -q 'config_path' /etc/containerd/config.toml || sed -i '/\[plugins.\"io.containerd.grpc.v1.cri\".registry\]/a\      config_path = \"/etc/containerd/certs.d\"' /etc/containerd/config.toml
systemctl restart containerd" 2>&1 | tail -2
sleep 5
kubectl -n kyverno rollout status deploy/kyverno-admission-controller --timeout=120s | tail -1
kubectl get nodes
echo "===== SETUP DONE ====="; date -u +%Y-%m-%dT%H:%M:%SZ
