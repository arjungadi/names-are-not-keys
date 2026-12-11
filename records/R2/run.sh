#!/bin/bash
# Verifier matrix re-run, offline. Inputs: archived bundles and artifacts, pinned trusted root.
# Each verifier is run under each policy; stdout+stderr and the exit code are written to out/.
cd "$(dirname "$0")"
GH=tools/gh_2.104.0_macOS_amd64/bin/gh
COSIGN=$HOME/bin/cosign
SLSA=tools/slsa-verifier-darwin-amd64
PY=$SCRATCHDIR/r2/pyenv/bin/python
GOV=$SCRATCHDIR/r2/go/go_verify
JSDIR=$SCRATCHDIR/r2/js
TR=inputs/trusted_root.json; TRL=inputs/trusted_root.jsonl
export GH_CONFIG_DIR=$(mktemp -d); unset GH_TOKEN GITHUB_TOKEN
echo "== start $(date -u +%Y-%m-%dT%H:%M:%SZ) host $(uname -srm)"
echo "== tool versions"; $GH --version | head -1; $COSIGN version 2>&1 | grep GitVersion; $SLSA version 2>&1 | grep -i GitVersion; $PY -c "import sigstore;print('sigstore-python',sigstore.__version__)"; (cd $JSDIR && node -e "console.log('@sigstore/verify',require('@sigstore/verify/package.json').version)"); grep 'sigstore-go ' harness/go_verify/go.mod
echo "== tool hashes"; shasum -a 256 $GH $COSIGN $SLSA $GOV
echo "== input hashes"; shasum -a 256 inputs/* harness/*.py harness/*.js harness/go_verify/main.go
rec() { local name=$1; shift; local f="out/$name.txt"; { echo "$ $*"; "$@"; echo "exit=$?"; } > "$f" 2>&1; printf '%-62s %s\n' "$name" "$(tail -1 "$f")  $(grep -m1 -oE '^(ACCEPT|REJECT|Verified OK|Error:.{0,60}|FAILED.{0,60}|PASSED.{0,40})|"verdict": "[A-Z]+"' "$f" | head -1)"; }
for C in poc-B e3-S e3-P poc-A; do
  eval "$($PY harness/cases.py inputs/$C.bundle.jsonl)"
  case $C in poc-*) PRED=P_OWNER_ID_POC;; e3-*) PRED=P_OWNER_ID_E3;; esac
  ART=inputs/$C.artifact.bin
  echo "== case $C  logIndex=$LOG_INDEX  .1.17=$OWNER_ID  predecessor-pin=$PRED"
  if [ -f "$ART" ]; then
    rec $C.gh.owner $GH attestation verify $ART --bundle inputs/$C.bundle.jsonl --owner $OWNER --custom-trusted-root $TRL --format json
    rec $C.gh.repo $GH attestation verify $ART --bundle inputs/$C.bundle.jsonl --repo $REPO --custom-trusted-root $TRL --format json
    rec $C.gh.cert-identity $GH attestation verify $ART --bundle inputs/$C.bundle.jsonl --owner $OWNER --cert-identity "$SAN" --custom-trusted-root $TRL --format json
    rec $C.cosign.identity $COSIGN verify-blob-attestation $ART --bundle inputs/$C.bundle.jsonl --new-bundle-format --type https://slsa.dev/provenance/v1 --trusted-root $TR --certificate-identity "$SAN" --certificate-oidc-issuer "$ISSUER"
    rec $C.cosign.identity-regexp-owner $COSIGN verify-blob-attestation $ART --bundle inputs/$C.bundle.jsonl --new-bundle-format --type https://slsa.dev/provenance/v1 --trusted-root $TR --certificate-identity-regexp "^https://github.com/$OWNER/" --certificate-oidc-issuer "$ISSUER"
    rec $C.slsa-verifier $SLSA verify-artifact $ART --provenance-path inputs/$C.bundle.jsonl --source-uri github.com/$REPO
    rec $C.slsa-verifier.builder-id $SLSA verify-artifact $ART --provenance-path inputs/$C.bundle.jsonl --source-uri github.com/$REPO --builder-id "${SAN%@*}"
    rec $C.nak-verify.pred-id $PY <nak-verify v3>/nak-verify.py verify inputs/$C.bundle.jsonl $PRED --artifact $ART --san "$SAN" --trusted-root $TR
    PYART=$ART
  else PYART=-; fi
  rec $C.sigstore-python.name $PY harness/py_verify.py $TR inputs/$C.bundle.jsonl $PYART "$SAN" "$ISSUER"
  rec $C.sigstore-python.name+pred-id $PY harness/py_verify.py $TR inputs/$C.bundle.jsonl $PYART "$SAN" "$ISSUER" $PRED
  rec $C.sigstore-python.name+own-id $PY harness/py_verify.py $TR inputs/$C.bundle.jsonl $PYART "$SAN" "$ISSUER" $OWNER_ID
  rec $C.sigstore-go.name $GOV $TR inputs/$C.bundle.jsonl $SUBJECT_SHA256 "$SAN" "$ISSUER"
  rec $C.sigstore-go.name+pred-id $GOV $TR inputs/$C.bundle.jsonl $SUBJECT_SHA256 "$SAN" "$ISSUER" $PRED
  rec $C.sigstore-go.name+own-id $GOV $TR inputs/$C.bundle.jsonl $SUBJECT_SHA256 "$SAN" "$ISSUER" $OWNER_ID
  rec $C.sigstore-js.name env NODE_PATH=$JSDIR/node_modules node harness/js_verify.js $TR inputs/$C.bundle.jsonl "$SAN" "$ISSUER"
  rec $C.sigstore-js.name+pred-id-der env NODE_PATH=$JSDIR/node_modules node harness/js_verify.js $TR inputs/$C.bundle.jsonl "$SAN" "$ISSUER" $PRED der
  rec $C.sigstore-js.name+own-id-der env NODE_PATH=$JSDIR/node_modules node harness/js_verify.js $TR inputs/$C.bundle.jsonl "$SAN" "$ISSUER" $OWNER_ID der
done
echo "== flag inventory"
{ $GH attestation verify --help; } > out/flags.gh.txt 2>&1; grep -nE -- '--(owner|repo|cert-identity|signer|source|cert-oidc)' out/flags.gh.txt | grep -i -c 'id\b' ; grep -niE 'owner-id|repository-id|57264' out/flags.gh.txt || echo "gh: no owner-id/repository-id flag"
{ $COSIGN verify-blob-attestation --help; } > out/flags.cosign.txt 2>&1; grep -niE 'owner-id|repository-id|57264\.1\.1[57]' out/flags.cosign.txt || echo "cosign: no owner-id/repository-id flag"
echo "== end $(date -u +%Y-%m-%dT%H:%M:%SZ)"
