#!/usr/bin/env bash
# verifier-fix driver. Run from the repo root. Captures every cell into out/. No network.
set -u
cd "$(dirname "$0")"
REPO=../../..
V="python3 nak_idpin.py"
TR="<pinned Sigstore trust root>/trusted_root.json"
ISS="https://token.actions.githubusercontent.com"
BEF="../E3-MIN/evidence/before/sha256:SHA256_E3_P_ARTIFACT.jsonl"
AFT="../E3-MIN/evidence/after/sha256:SHA256_E3_S_ARTIFACT.jsonl"
LAB="<R3b>/lab/out"
LISS="http://127.0.0.1:8098"
CHAIN="$LAB/chain.pem"
mkdir -p out
run(){ local f="out/$1"; shift; echo "\$ $*" >"$f"; "$@" >>"$f" 2>&1; echo "exit=$?" >>"$f"; sed -n '1,40p' "$f"; echo "----"; }

echo "===== A. REAL DATA, END TO END (E3-MIN bundles, public trust root) ====="
run A1-before-idpin.txt   $V bundle "$TR" "$BEF" "$ISS" P_OWNER_ID_E3
run A2-after-idpin.txt     $V bundle "$TR" "$AFT" "$ISS" P_OWNER_ID_E3

echo "===== A3. CONTRAST: stock NAME pin accepts the successor (the attack) ====="
python3 - "$TR" "$BEF" "$AFT" "$ISS" >out/A3-after-namepin.txt 2>&1 <<'PY'
import sys
from sigstore.models import Bundle, TrustedRoot
from sigstore.verify import Verifier, policy
from cryptography import x509
tr,bef,aft,iss=sys.argv[1:5]
v=Verifier(trusted_root=TrustedRoot.from_file(tr))
san=Bundle.from_json(open(bef,"rb").read()).signing_certificate.extensions.get_extension_for_class(
    x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)[0]
print("name pin SAN =", san)
try:
    v.verify_dsse(Bundle.from_json(open(aft,"rb").read()), policy.Identity(identity=san, issuer=iss))
    print("NAME-pin verify_dsse(after) -> ACCEPT  (attack: byte-identical SAN, different owner-id)")
except Exception as e:
    print("NAME-pin after -> REJECT", e)
PY
sed -n '1,10p' out/A3-after-namepin.txt; echo "----"

echo "===== B. CONTROLLED RENAME / RE-REGISTRATION (lab certs, policy only) ====="
run B4-P-idpin.txt   $V cert "$LAB/cert-P.pem"  "$LISS" 1001
run B5-Pr-idpin.txt  $V cert "$LAB/cert-Pr.pem" "$LISS" 1001
run B6-S-idpin.txt   $V cert "$LAB/cert-S.pem"  "$LISS" 1001

echo "===== B7. CONTRAST: name pin false-rejects the rename, accepts the re-registration ====="
python3 - "$LAB" "$LISS" >out/B7-namepin-lab.txt 2>&1 <<'PY'
import sys
from cryptography import x509
lab,iss=sys.argv[1:3]
def san(c): return c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)[0]
P=x509.load_pem_x509_certificate(open(f"{lab}/cert-P.pem","rb").read()); pinned=san(P)
print("name pin SAN =", pinned)
for n in ("Pr","S"):
    c=x509.load_pem_x509_certificate(open(f"{lab}/cert-{n}.pem","rb").read())
    v="ACCEPT" if san(c)==pinned else "REJECT"
    note="(legit rename FALSE-REJECTED)" if n=="Pr" else "(re-registration ACCEPTED = attack)"
    print(f"name-pin cert-{n}: {v} {note}  SAN={san(c)}")
PY
sed -n '1,10p' out/B7-namepin-lab.txt; echo "----"

echo "===== C. SECURE HANDOVER (changed id admitted only by predecessor-signed hand-off) ====="
run C8-S-handoff-P1002.txt  $V cert "$LAB/cert-S.pem" "$LISS" 1001 \
   --handoff "$LAB/handoff-P-to-1002.json" "$LAB/handoff-P-to-1002.sig" "$LAB/handoff-P-to-1002.cert.pem" "$CHAIN"
run C9-S-handoff-Sself.txt  $V cert "$LAB/cert-S.pem" "$LISS" 1001 \
   --handoff "$LAB/handoff-S-self.json" "$LAB/handoff-S-self.sig" "$LAB/handoff-S-self.cert.pem" "$CHAIN"
run C10-S-handoff-P1003.txt $V cert "$LAB/cert-S.pem" "$LISS" 1001 \
   --handoff "$LAB/handoff-P-to-1003.json" "$LAB/handoff-P-to-1003.sig" "$LAB/handoff-P-to-1003.cert.pem" "$CHAIN"

echo "===== D. OVERHEAD (fresh re-run of the sealed R3b benchmark on this host) ====="
HV="<R3b>/lab/handover_verify.py"
{
  echo "hand-off material size (bytes):"
  for f in handoff-P-to-1002.json handoff-P-to-1002.sig handoff-P-to-1002.cert.pem; do
    printf "  %-28s %s\n" "$f" "$(wc -c <"$LAB/$f")"; done
  echo "  (sealed R3b total: 2317 B = statement 158 + signature 70 + certificate 2089 PEM)"
  echo
  echo "verify time, 500 reps, no hand-off:"
  python3 "$HV" "$CHAIN" "$LISS" "$LAB/artifact-S.txt" "$LAB/artifact-S.sig" "$LAB/cert-S.pem" ph 1002 --bench 500 2>/dev/null | tail -1
  echo "verify time, 500 reps, WITH hand-off P->1002:"
  python3 "$HV" "$CHAIN" "$LISS" "$LAB/artifact-S.txt" "$LAB/artifact-S.sig" "$LAB/cert-S.pem" ph 1001 \
    "$LAB/handoff-P-to-1002.json" "$LAB/handoff-P-to-1002.sig" "$LAB/handoff-P-to-1002.cert.pem" --bench 500 2>/dev/null | tail -1
  echo "  (sealed R3b medians: 675.5 us without, 1277.7 us with; p90 1238.8 / 2353.0 us)"
} >out/D-overhead.txt 2>&1
cat out/D-overhead.txt
echo "===== DONE ====="
