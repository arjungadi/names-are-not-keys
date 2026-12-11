#!/usr/bin/env python3
# Print shell assignments describing one bundle: SAN, issuer, owner, repo, .1.17, .1.15, subject digest.
import sys, json, base64
from cryptography import x509
def ext(c, oid):
    for e in c.extensions:
        if e.oid.dotted_string == oid:
            v = e.value.value
            return (v[2:] if v[1] < 0x80 else v[2 + (v[1] & 0x7f):]).decode()
    return ""
b = json.loads(open(sys.argv[1]).readline())
vm = b["verificationMaterial"]
raw = vm.get("certificate", {}).get("rawBytes") or vm["x509CertificateChain"]["certificates"][0]["rawBytes"]
c = x509.load_der_x509_certificate(base64.b64decode(raw))
san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)[0]
stmt = json.loads(base64.b64decode(b["dsseEnvelope"]["payload"]))
owner_uri = ext(c, "1.3.6.1.4.1.57264.1.16"); repo_uri = ext(c, "1.3.6.1.4.1.57264.1.12")
print(f"SAN='{san}'")
print(f"ISSUER='{ext(c, '1.3.6.1.4.1.57264.1.8')}'")
print(f"OWNER='{owner_uri.rsplit('/', 1)[-1]}'")
print(f"REPO='{repo_uri.split('github.com/', 1)[-1]}'")
print(f"OWNER_ID='{ext(c, '1.3.6.1.4.1.57264.1.17')}'")
print(f"REPO_ID='{ext(c, '1.3.6.1.4.1.57264.1.15')}'")
print(f"SUBJECT_SHA256='{stmt['subject'][0]['digest']['sha256']}'")
print(f"LOG_INDEX='{vm['tlogEntries'][0]['logIndex']}'")
