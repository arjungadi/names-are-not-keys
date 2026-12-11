#!/bin/bash
cd ~/nak/R2lin
GH=~/nak/bin/gh; COSIGN=~/nak/bin/cosign; SLSA=~/nak/bin/slsa-verifier; PY=~/nak/venv/bin/python
TR=inputs/trusted_root.json; TRL=inputs/trusted_root.jsonl
export GH_CONFIG_DIR=$(mktemp -d); unset GH_TOKEN GITHUB_TOKEN
echo "===== R2-linux verifier matrix (offline) ====="; date -u +%Y-%m-%dT%H:%M:%SZ; uname -srm
echo "== tool versions"; $GH --version | head -1; $COSIGN version 2>&1 | grep GitVersion; $SLSA version 2>&1 | grep -i gitversion; $PY -c "import sigstore;print('sigstore-python',sigstore.__version__)"
echo "== tool hashes"; sha256sum $GH $COSIGN $SLSA
echo "== input hashes"; sha256sum inputs/* nak-verify.py harness/*.py
rec(){ local name=$1; shift; local f="out/$name.txt"; { echo "\$ $*"; "$@"; echo "exit=$?"; } > "$f" 2>&1; printf '%-54s %s\n' "$name" "$(grep -m1 -oE 'Verified OK|ACCEPT|REJECT|exit=[0-9]+|Error:.{0,40}|"verdict": "[A-Z]+"' "$f" | head -1) [$(tail -1 "$f")]"; }
for C in poc-B e3-S e3-P poc-A; do
  eval "$($PY harness/cases.py inputs/$C.bundle.jsonl)"
  case $C in poc-*) PRED=P_OWNER_ID_POC;; e3-*) PRED=P_OWNER_ID_E3;; esac
  ART=inputs/$C.artifact.bin
  echo "== case $C  .1.17(own)=$OWNER_ID  predecessor-pin=$PRED  SAN=$SAN"
  if [ -f "$ART" ]; then
    rec $C.gh.owner-namepin $GH attestation verify $ART --bundle inputs/$C.bundle.jsonl --owner $OWNER --custom-trusted-root $TRL --format json
    rec $C.gh.cert-identity-namepin $GH attestation verify $ART --bundle inputs/$C.bundle.jsonl --owner $OWNER --cert-identity "$SAN" --custom-trusted-root $TRL --format json
    rec $C.cosign.identity-namepin $COSIGN verify-blob-attestation $ART --bundle inputs/$C.bundle.jsonl --new-bundle-format --type https://slsa.dev/provenance/v1 --trusted-root $TR --certificate-identity "$SAN" --certificate-oidc-issuer "$ISSUER"
    rec $C.slsa.source-namepin $SLSA verify-artifact $ART --provenance-path inputs/$C.bundle.jsonl --source-uri github.com/$REPO
    rec $C.nak-verify.pred-id $PY nak-verify.py verify inputs/$C.bundle.jsonl $PRED --artifact $ART --san "$SAN" --trusted-root $TR
    rec $C.nak-verify.own-id $PY nak-verify.py verify inputs/$C.bundle.jsonl $OWNER_ID --artifact $ART --san "$SAN" --trusted-root $TR
  fi
  rec $C.sigstore-python.namepin $PY harness/py_verify.py $TR inputs/$C.bundle.jsonl ${ART:-} "$SAN" "$ISSUER"
  rec $C.sigstore-python.pred-id $PY harness/py_verify.py $TR inputs/$C.bundle.jsonl ${ART:-} "$SAN" "$ISSUER" $PRED
done
echo "== flag inventory: can gh/cosign pin the owner-id? =="
$GH attestation verify --help > out/flags.gh.txt 2>&1; grep -niE 'owner-id|repository-id|57264' out/flags.gh.txt || echo "gh: NO owner-id/repository-id flag"
$COSIGN verify-blob-attestation --help > out/flags.cosign.txt 2>&1; grep -niE 'owner-id|repository-id|57264\.1\.1[57]' out/flags.cosign.txt || echo "cosign: NO owner-id/repository-id flag"
echo "===== R2-linux DONE ====="; date -u +%Y-%m-%dT%H:%M:%SZ
