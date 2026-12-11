#!/bin/bash
# Handover lab run. Local only: issuer on 127.0.0.1:8098, Fulcio on 127.0.0.1:5565, no CT log, no Rekor.
cd "$(dirname "$0")"; mkdir -p out; O=out
FULCIO=$SCRATCHDIR/lab/fulcio-bin; PY="python3 -I"; ISS=http://127.0.0.1:8098
echo "== start $(date -u +%Y-%m-%dT%H:%M:%SZ) host $(uname -srm)"
echo "== versions"; (cd $SCRATCHDIR/lab/fulcio && git log -1 --format='fulcio %H'); $PY -c "import cryptography,jwt;print('cryptography',cryptography.__version__,'pyjwt',jwt.__version__)"
shasum -a 256 $FULCIO fulcio-config.yaml issuer.py handover_verify.py run.sh ../PREDICTIONS.md
$PY issuer.py $O > $O/issuer.log 2>&1 & IPID=$!
sleep 2
$FULCIO serve --ca ephemeralca --ct-log-url "" --config-path fulcio-config.yaml --host 127.0.0.1 --port 5565 --grpc-host 127.0.0.1 --grpc-port 5566 --metrics-port 5567 > $O/fulcio.log 2>&1 & FPID=$!
sleep 6
for T in P Pr S X; do
  openssl ecparam -name prime256v1 -genkey -noout -out $O/key-$T.pem 2>/dev/null
  openssl ec -in $O/key-$T.pem -pubout -out $O/pub-$T.pem 2>/dev/null
  SUB=$($PY -c "import json,sys;print(json.load(open(sys.argv[1]))['sub'])" $O/claims-$T.json)
  POP=$(printf '%s' "$SUB" | openssl dgst -sha256 -sign $O/key-$T.pem | base64 | tr -d '\n')
  $PY -c "import json,sys;print(json.dumps({'credentials':{'oidcIdentityToken':open(sys.argv[1]).read().strip()},'publicKeyRequest':{'publicKey':{'algorithm':'ECDSA','content':open(sys.argv[2]).read()},'proofOfPossession':sys.argv[3]}}))" $O/token-$T.jwt $O/pub-$T.pem "$POP" > $O/req-$T.json
  curl -s -X POST -H 'Content-Type: application/json' --data @$O/req-$T.json http://127.0.0.1:5565/api/v2/signingCert > $O/resp-$T.json
  $PY -c "
import json,sys
r=json.load(open(sys.argv[1])); k=[x for x in r if x.startswith('signedCertificate')][0]; c=r[k]['chain']['certificates']
open(sys.argv[2],'w').write(c[0]); open(sys.argv[3],'w').write(''.join(c[1:]))" $O/resp-$T.json $O/cert-$T.pem $O/chain.pem
  printf 'lab artifact signed by %s\n' $T > $O/artifact-$T.txt
  openssl dgst -sha256 -sign $O/key-$T.pem -out $O/artifact-$T.sig $O/artifact-$T.txt
done
mk() { printf '{"type":"owner-handover/v1","issuer":"%s","name":"lab-org","from_owner_id":"%s","to_owner_id":"%s","not_before":"%s"}' $ISS $2 $3 "$(date -u +%Y-%m-%dT%H:%M:%SZ)" > $O/handoff-$1.json; openssl dgst -sha256 -sign $O/key-$4.pem -out $O/handoff-$1.sig $O/handoff-$1.json; cp $O/cert-$4.pem $O/handoff-$1.cert.pem; }
mk P-to-1002 1001 1002 P
mk P-to-1003 1001 1003 P
mk S-self 1001 1002 S
echo "== certificates"
for T in P Pr S X; do $PY -c "
from cryptography import x509; import sys
c=x509.load_pem_x509_certificate(open(sys.argv[1],'rb').read())
def e(o):
  for x in c.extensions:
    if x.oid.dotted_string==o: v=x.value.value; return (v[2:] if v[1]<0x80 else v[2+(v[1]&0x7f):]).decode()
san=c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)[0]
print(sys.argv[2], 'SAN', san, '.1.17', e('1.3.6.1.4.1.57264.1.17'), '.1.15', e('1.3.6.1.4.1.57264.1.15'))" $O/cert-$T.pem $T; done
SANP=https://github.com/lab-org/pkg/.github/workflows/release.yml@refs/heads/main
V="$PY handover_verify.py $O/chain.pem $ISS"
run() { printf '%-58s ' "$1"; shift; $V "$@"; }
echo "== stock policy: pinned SAN = $SANP"
for T in P Pr S X; do run "name-pin  $T" $O/artifact-$T.txt $O/artifact-$T.sig $O/cert-$T.pem name $SANP; done
echo "== PH policy: pinned owner id 1001"
run "PH  P" $O/artifact-P.txt $O/artifact-P.sig $O/cert-P.pem ph 1001
run "PH  Pr (renamed, same id)" $O/artifact-Pr.txt $O/artifact-Pr.sig $O/cert-Pr.pem ph 1001
run "PH  S, no hand-off" $O/artifact-S.txt $O/artifact-S.sig $O/cert-S.pem ph 1001
run "PH  S, hand-off P->1002" $O/artifact-S.txt $O/artifact-S.sig $O/cert-S.pem ph 1001 $O/handoff-P-to-1002.json $O/handoff-P-to-1002.sig $O/handoff-P-to-1002.cert.pem
run "PH  S, hand-off signed by S" $O/artifact-S.txt $O/artifact-S.sig $O/cert-S.pem ph 1001 $O/handoff-S-self.json $O/handoff-S-self.sig $O/handoff-S-self.cert.pem
run "PH  S, hand-off P->1003" $O/artifact-S.txt $O/artifact-S.sig $O/cert-S.pem ph 1001 $O/handoff-P-to-1003.json $O/handoff-P-to-1003.sig $O/handoff-P-to-1003.cert.pem
run "PH  X, presenting hand-off P->1002" $O/artifact-X.txt $O/artifact-X.sig $O/cert-X.pem ph 1001 $O/handoff-P-to-1002.json $O/handoff-P-to-1002.sig $O/handoff-P-to-1002.cert.pem
echo "== overhead"
wc -c $O/handoff-P-to-1002.json $O/handoff-P-to-1002.sig $O/handoff-P-to-1002.cert.pem
run "bench PH P (no hand-off needed)" $O/artifact-P.txt $O/artifact-P.sig $O/cert-P.pem ph 1001 --bench 500
run "bench PH S with hand-off" $O/artifact-S.txt $O/artifact-S.sig $O/cert-S.pem ph 1001 $O/handoff-P-to-1002.json $O/handoff-P-to-1002.sig $O/handoff-P-to-1002.cert.pem --bench 500
kill $FPID $IPID; wait 2>/dev/null
shasum -a 256 $O/token-*.jwt > $O/tokens.sha256; rm -f $O/token-*.jwt $O/key-*.pem
echo "tokens and private keys deleted after use (hashes of tokens in out/tokens.sha256)"
echo "== end $(date -u +%Y-%m-%dT%H:%M:%SZ)"
