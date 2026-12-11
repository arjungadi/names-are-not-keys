#!/usr/bin/env python3
# NAK owner-id continuity gate: the check the native admission controllers cannot express.
# Extracts Fulcio OID 1.3.6.1.4.1.57264.1.17 (SourceRepositoryOwnerIdentifier) from a signing
# cert and enforces continuity against the consumer-trusted owner-id. Name pin (SAN+issuer) is
# ALSO checked to mirror what policy-controller / Kyverno do -- then owner-id is added on top.
import sys, subprocess
OID="1.3.6.1.4.1.57264.1.17"
TRUSTED_OWNER="P_OWNER_ID_POC"                     # A = the principal the consumer trusted
PIN_SAN="https://github.com/fixture-name-poc/pkg/.github/workflows/attest.yml@refs/heads/main"
PIN_ISSUER="https://token.actions.githubusercontent.com"
def field(pem,args):
    return subprocess.run(["openssl","x509","-in",pem,"-noout"]+args,capture_output=True,text=True).stdout
def ownerid(pem):
    txt=subprocess.run(["openssl","x509","-in",pem,"-noout","-text"],capture_output=True,text=True).stdout
    lines=txt.splitlines()
    for i,l in enumerate(lines):
        if OID in l:
            for j in range(i,min(i+3,len(lines))):
                s=lines[j].strip().lstrip(".")
                if s.isdigit(): return s
    return None
pem=sys.argv[1]
san=field(pem,["-ext","subjectAltName"])
san_ok=PIN_SAN in san
iss_ok=PIN_ISSUER in field(pem,["-text"])
oid=ownerid(pem)
name_pin= san_ok and iss_ok
ownerid_ok = (oid==TRUSTED_OWNER)
verdict = "ADMIT" if (name_pin and ownerid_ok) else "REJECT"
print(f"cert={pem}")
print(f"  name-pin (SAN+issuer) match : {name_pin}   (what policy-controller/Kyverno check)")
print(f"  presented .1.17 owner-id    : {oid}")
print(f"  trusted   .1.17 owner-id    : {TRUSTED_OWNER}")
print(f"  owner-id continuity         : {ownerid_ok}")
print(f"  VERDICT                     : {verdict}")
sys.exit(0 if verdict=="ADMIT" else 1)
