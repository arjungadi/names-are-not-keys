#!/bin/bash
export PATH=/home/ubuntu/nak/bin:$PATH
cd ~/nak/R3/verifier
PY=~/nak/venv/bin/python
SAN="https://github.com/fixture-name-poc/pkg/.github/workflows/attest.yml@refs/heads/main"
TR=trust/trusted_root.json
echo "===== R3 VERIFIER-LEVEL (offline) ====="; date -u +%Y-%m-%dT%H:%M:%SZ; uname -srm
echo "--- versions ---"; $PY -c "import sigstore;print('sigstore-python',sigstore.__version__)"; openssl version
echo "--- input hashes ---"; sha256sum inputs/* nak-verify.py trust/trusted_root.json PREDICTIONS.md
echo "--- predictions hash ---"; sha256sum PREDICTIONS.md
rec(){ local n=$1; shift; echo "### $n"; echo "\$ $*"; "$@"; echo "exit=$?"; }

echo; echo "===== G1: ownerid_gate cert_A (expect ADMIT exit0) ====="
rec G1 $PY inputs/ownerid_gate.py inputs/cert_A.pem > out/G1_gate_A.txt 2>&1; cat out/G1_gate_A.txt
echo; echo "===== G2: ownerid_gate cert_B (expect REJECT exit1) ====="
rec G2 $PY inputs/ownerid_gate.py inputs/cert_B.pem > out/G2_gate_B.txt 2>&1; cat out/G2_gate_B.txt

echo; echo "===== V1: nak-verify poc-B, trusted=A id P_OWNER_ID_POC (expect REJECT exit2) ====="
rec V1 $PY nak-verify.py verify inputs/poc-B.bundle.jsonl P_OWNER_ID_POC --artifact inputs/poc-B.artifact.bin --san "$SAN" --trusted-root $TR > out/V1_nakverify_B_trustA.txt 2>&1; cat out/V1_nakverify_B_trustA.txt
echo; echo "===== V2: nak-verify poc-B, trusted=B id S_OWNER_ID_POC (expect ACCEPT exit0) ====="
rec V2 $PY nak-verify.py verify inputs/poc-B.bundle.jsonl S_OWNER_ID_POC --artifact inputs/poc-B.artifact.bin --san "$SAN" --trusted-root $TR > out/V2_nakverify_B_trustB.txt 2>&1; cat out/V2_nakverify_B_trustB.txt
echo; echo "===== V3 control: nak-verify poc-B bundle with A's artifact (expect REJECT: subject binding) ====="
rec V3 $PY nak-verify.py verify inputs/poc-B.bundle.jsonl S_OWNER_ID_POC --artifact inputs/poc-A.artifact.bin --san "$SAN" --trusted-root $TR > out/V3_nakverify_B_wrongartifact.txt 2>&1; cat out/V3_nakverify_B_wrongartifact.txt

echo; echo "===== EXIT SUMMARY ====="
for f in out/G1_gate_A out/G2_gate_B out/V1_nakverify_B_trustA out/V2_nakverify_B_trustB out/V3_nakverify_B_wrongartifact; do
  echo "$(basename $f): $(grep -E '^exit=' $f.txt | tail -1)  $(grep -oE 'VERDICT *: *[A-Z]+|ACCEPT|REJECT' $f.txt | head -1)"
done
echo "===== DONE ====="; date -u +%Y-%m-%dT%H:%M:%SZ
